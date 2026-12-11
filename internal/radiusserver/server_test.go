package radiusserver

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2868"
	"layeh.com/radius/rfc2869"

	"github.com/jpxd/ldap-radius/internal/config"
	"github.com/jpxd/ldap-radius/internal/ldapauth"
)

func ptr[T any](v T) *T { return &v }

func TestLookupClientMostSpecificWins(t *testing.T) {
	s, err := New(config.Radius{
		Clients: []config.Client{
			{Name: "wide", CIDR: "10.0.0.0/8", Secret: "a"},
			{Name: "host", CIDR: "10.1.2.3", Secret: "b"},
			{Name: "subnet", CIDR: "10.1.2.0/24", Secret: "c"},
			{Name: "v6", CIDR: "fd00::/64", Secret: "d"},
		},
	}, nil, nil, 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{
		"10.1.2.3":         "host",
		"10.1.2.4":         "subnet",
		"10.9.9.9":         "wide",
		"::ffff:10.1.2.99": "subnet",
		"fd00::1":          "v6",
		"192.168.1.1":      "",
		"fd01::1":          "",
	} {
		c := s.lookupClient(netip.MustParseAddr(addr))
		got := ""
		if c != nil {
			got = c.name
		}
		if got != want {
			t.Errorf("lookupClient(%s) = %q, want %q", addr, got, want)
		}
	}
}

func TestRequireMAOverride(t *testing.T) {
	s, err := New(config.Radius{
		RequireMessageAuthenticator: true,
		Clients: []config.Client{
			{Name: "legacy", CIDR: "10.0.0.1/32", Secret: "a", RequireMessageAuthenticator: ptr(false)},
			{Name: "modern", CIDR: "10.0.0.2/32", Secret: "a"},
		},
	}, nil, nil, 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.lookupClient(netip.MustParseAddr("10.0.0.1")).requireMA {
		t.Error("legacy client should not require MA")
	}
	if !s.lookupClient(netip.MustParseAddr("10.0.0.2")).requireMA {
		t.Error("modern client should require MA")
	}
}

func TestReplyAttributes(t *testing.T) {
	rules := []config.ReplyRule{
		{Group: "cn=staff,ou=groups,dc=example,dc=com", VLAN: 20, FilterID: "staff", Class: "staff-class"},
		{Group: "cn=guests,ou=groups,dc=example,dc=com", FilterID: "guest"},
		{Group: "*", VLAN: 99},
	}
	s, err := New(config.Radius{Secret: "s"}, rules, nil, 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("staff gets VLAN triple, Filter-Id, Class", func(t *testing.T) {
		p := radius.New(radius.CodeAccessAccept, []byte("s"))
		if got := s.addReplyAttributes(p, []string{"CN=Staff,OU=Groups,DC=Example,DC=Com"}); got != rules[0].Group {
			t.Fatalf("matched rule %q", got)
		}
		assertVLAN(t, p, "20")
		if v := rfc2865.FilterID_GetString(p); v != "staff" {
			t.Errorf("Filter-Id = %q", v)
		}
		if v := rfc2865.Class_GetString(p); v != "staff-class" {
			t.Errorf("Class = %q", v)
		}
	})
	t.Run("first match wins, no VLAN", func(t *testing.T) {
		p := radius.New(radius.CodeAccessAccept, []byte("s"))
		s.addReplyAttributes(p, []string{"cn=guests,ou=groups,dc=example,dc=com", "cn=staff,ou=groups,dc=example,dc=com"})
		if v := rfc2865.FilterID_GetString(p); v != "staff" {
			t.Errorf("Filter-Id = %q, want staff (first rule)", v)
		}
		p = radius.New(radius.CodeAccessAccept, []byte("s"))
		s.addReplyAttributes(p, []string{"cn=guests,ou=groups,dc=example,dc=com"})
		if v := rfc2865.FilterID_GetString(p); v != "guest" {
			t.Errorf("Filter-Id = %q", v)
		}
		if _, ok := p.Lookup(rfc2868.TunnelType_Type); ok {
			t.Error("unexpected Tunnel-Type")
		}
	})
	t.Run("wildcard default", func(t *testing.T) {
		p := radius.New(radius.CodeAccessAccept, []byte("s"))
		if got := s.addReplyAttributes(p, nil); got != "*" {
			t.Fatalf("matched rule %q", got)
		}
		assertVLAN(t, p, "99")
	})
	t.Run("no rules", func(t *testing.T) {
		s2, _ := New(config.Radius{Secret: "s"}, nil, nil, 0, nil, nil)
		p := radius.New(radius.CodeAccessAccept, []byte("s"))
		if got := s2.addReplyAttributes(p, []string{"x"}); got != "" || len(p.Attributes) != 0 {
			t.Fatalf("unexpected attributes: %q %v", got, p.Attributes)
		}
	})
}

func assertVLAN(t *testing.T, p *radius.Packet, vlan string) {
	t.Helper()
	if _, v := rfc2868.TunnelType_Get(p); v != 13 {
		t.Errorf("Tunnel-Type = %d, want 13 (VLAN)", v)
	}
	if _, v := rfc2868.TunnelMediumType_Get(p); v != rfc2868.TunnelMediumType_Value_IEEE802 {
		t.Errorf("Tunnel-Medium-Type = %d, want 6", v)
	}
	if _, v := rfc2868.TunnelPrivateGroupID_GetString(p); v != vlan {
		t.Errorf("Tunnel-Private-Group-Id = %q, want %q", v, vlan)
	}
}

// fakeAuth accepts alice/secret and returns LDAP errors for "broken".
type fakeAuth struct{}

func (fakeAuth) Authenticate(_ context.Context, username, password string) (*ldapauth.Result, error) {
	switch {
	case username == "" || password == "":
		return nil, ldapauth.ErrEmptyCredentials
	case username == "broken":
		return nil, errors.New("ldap connect: connection refused")
	case username == "alice" && password == "secret":
		return &ldapauth.Result{DN: "uid=alice,dc=example,dc=com", Groups: []string{"cn=staff,dc=example,dc=com"}}, nil
	default:
		return nil, ldapauth.ErrInvalidCredentials
	}
}

const testSecret = "testing123"

func startServer(t *testing.T, requireMA bool) (string, *Metrics) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	metrics := NewMetrics(prometheus.NewRegistry())
	s, err := New(config.Radius{
		RequireMessageAuthenticator: requireMA,
		Clients:                     []config.Client{{Name: "local", CIDR: "127.0.0.0/8", Secret: testSecret}},
	}, []config.ReplyRule{{Group: "cn=staff,dc=example,dc=com", VLAN: 42}}, fakeAuth{}, time.Second, nil, metrics)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, conn) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Serve did not stop")
		}
	})
	return conn.LocalAddr().String(), metrics
}

// signRequest adds a valid Message-Authenticator to an Access-Request or
// Status-Server packet.
func signRequest(t *testing.T, p *radius.Packet) {
	t.Helper()
	p.Add(rfc2869.MessageAuthenticator_Type, make([]byte, maLen))
	b, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	off, err := findMessageAuthenticator(b)
	if err != nil {
		t.Fatal(err)
	}
	p.Set(rfc2869.MessageAuthenticator_Type, messageAuthenticator(b, off, p.Authenticator, p.Secret))
}

func accessRequest(t *testing.T, user, pass string, sign bool) *radius.Packet {
	t.Helper()
	p := radius.New(radius.CodeAccessRequest, []byte(testSecret))
	_ = rfc2865.UserName_SetString(p, user)
	if pass != "-" {
		_ = rfc2865.UserPassword_SetString(p, pass)
	}
	if sign {
		signRequest(t, p)
	}
	return p
}

func exchange(t *testing.T, addr string, p *radius.Packet, timeout time.Duration) (*radius.Packet, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := &radius.Client{Retry: 0}
	resp, err := c.Exchange(ctx, p, addr)
	if err != nil {
		return nil, err
	}
	// Verify the response Message-Authenticator (computed with the request authenticator).
	raw, err := resp.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if raw[headerLen] != maType {
		t.Error("response: Message-Authenticator is not the first attribute")
	}
	present, err := verifyMessageAuthenticator(raw, p.Authenticator, []byte(testSecret))
	if !present || err != nil {
		t.Errorf("response Message-Authenticator: present=%v err=%v", present, err)
	}
	return resp, nil
}

func TestEndToEnd(t *testing.T) {
	addr, metrics := startServer(t, true)

	tests := []struct {
		name string
		req  *radius.Packet
		want radius.Code
	}{
		{"accept", accessRequest(t, "alice", "secret", true), radius.CodeAccessAccept},
		{"wrong password", accessRequest(t, "alice", "nope", true), radius.CodeAccessReject},
		{"unknown user", accessRequest(t, "*", "secret", true), radius.CodeAccessReject},
		{"empty password", accessRequest(t, "alice", "", true), radius.CodeAccessReject},
		{"empty username", accessRequest(t, "", "secret", true), radius.CodeAccessReject},
		{"no User-Password", accessRequest(t, "alice", "-", true), radius.CodeAccessReject},
		{"ldap error", accessRequest(t, "broken", "x", true), radius.CodeAccessReject},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := exchange(t, addr, tt.req, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Code != tt.want {
				t.Fatalf("code = %v, want %v", resp.Code, tt.want)
			}
			if resp.Code == radius.CodeAccessAccept {
				assertVLAN(t, resp, "42")
			}
			if resp.Code == radius.CodeAccessReject {
				if _, ok := resp.Lookup(rfc2865.ReplyMessage_Type); ok {
					t.Error("reject must not contain Reply-Message")
				}
			}
		})
	}

	t.Run("Status-Server", func(t *testing.T) {
		p := radius.New(radius.CodeStatusServer, []byte(testSecret))
		signRequest(t, p)
		resp, err := exchange(t, addr, p, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Code != radius.CodeAccessAccept {
			t.Fatalf("code = %v", resp.Code)
		}
	})

	dropped := []struct {
		name string
		req  *radius.Packet
	}{
		{"missing Message-Authenticator", accessRequest(t, "alice", "secret", false)},
		{"Status-Server without Message-Authenticator", radius.New(radius.CodeStatusServer, []byte(testSecret))},
		{"wrong secret", func() *radius.Packet {
			p := radius.New(radius.CodeAccessRequest, []byte("wrong-secret"))
			_ = rfc2865.UserName_SetString(p, "alice")
			_ = rfc2865.UserPassword_SetString(p, "secret")
			signRequest(t, p)
			return p
		}()},
	}
	for _, tt := range dropped {
		t.Run(tt.name, func(t *testing.T) {
			_, err := exchange(t, addr, tt.req, 300*time.Millisecond)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected no response (timeout), got err=%v", err)
			}
		})
	}

	if got := testutil.ToFloat64(metrics.Requests.WithLabelValues("accept")); got != 1 {
		t.Errorf("accept metric = %v", got)
	}
	if got := testutil.ToFloat64(metrics.Requests.WithLabelValues("reject")); got != 6 {
		t.Errorf("reject metric = %v", got)
	}
	if got := testutil.ToFloat64(metrics.Requests.WithLabelValues("drop")); got != 3 {
		t.Errorf("drop metric = %v", got)
	}
	if got := testutil.ToFloat64(metrics.LDAPErrors); got != 1 {
		t.Errorf("ldap errors metric = %v", got)
	}
}

func TestEndToEndMessageAuthenticatorOptional(t *testing.T) {
	addr, _ := startServer(t, false)
	resp, err := exchange(t, addr, accessRequest(t, "alice", "secret", false), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code != radius.CodeAccessAccept {
		t.Fatalf("code = %v", resp.Code)
	}
	// A present but invalid Message-Authenticator is still dropped.
	p := accessRequest(t, "alice", "secret", false)
	p.Add(rfc2869.MessageAuthenticator_Type, make([]byte, maLen))
	if _, err := exchange(t, addr, p, 300*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected drop, got %v", err)
	}
}

func TestUnknownClientDropped(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(config.Radius{Clients: []config.Client{{CIDR: "192.0.2.0/24", Secret: testSecret}}}, nil, fakeAuth{}, time.Second, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx, conn) }()
	_, err = exchange(t, conn.LocalAddr().String(), accessRequest(t, "alice", "secret", true), 300*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected no response, got %v", err)
	}
}

// slowAuth counts calls and takes delay to accept, or blocks until ctx is
// done if block is set.
type slowAuth struct {
	calls atomic.Int32
	delay time.Duration
	block bool
}

func (a *slowAuth) Authenticate(ctx context.Context, _, _ string) (*ldapauth.Result, error) {
	a.calls.Add(1)
	if a.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	time.Sleep(a.delay)
	return &ldapauth.Result{DN: "uid=x"}, nil
}

func serveWith(t *testing.T, auth ldapauth.Authenticator, timeout time.Duration) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(config.Radius{Secret: testSecret, RequireMessageAuthenticator: true}, nil, auth, timeout, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, conn); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return conn.LocalAddr().String()
}

func readResponse(t *testing.T, c net.Conn, timeout time.Duration) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, radius.MaxPacketLength)
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func TestRetransmissionDeduplicated(t *testing.T) {
	auth := &slowAuth{delay: 200 * time.Millisecond}
	addr := serveWith(t, auth, 2*time.Second)
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	wire, err := accessRequest(t, "alice", "pw", true).Encode()
	if err != nil {
		t.Fatal(err)
	}
	// Original plus a retransmission while in flight: one answer, one LDAP call.
	_, _ = c.Write(wire)
	_, _ = c.Write(wire)
	first := readResponse(t, c, 2*time.Second)
	if first == nil || radius.Code(first[0]) != radius.CodeAccessAccept {
		t.Fatalf("first response = %x", first)
	}
	if extra := readResponse(t, c, 300*time.Millisecond); extra != nil {
		t.Fatal("got a second response for an in-flight retransmission")
	}
	// Retransmission after completion: identical cached response.
	_, _ = c.Write(wire)
	again := readResponse(t, c, time.Second)
	if !bytes.Equal(first, again) {
		t.Fatalf("cached response differs:\n%x\n%x", first, again)
	}
	if n := auth.calls.Load(); n != 1 {
		t.Fatalf("Authenticate called %d times, want 1", n)
	}
}

func TestRequestTimeout(t *testing.T) {
	auth := &slowAuth{block: true}
	addr := serveWith(t, auth, 200*time.Millisecond)
	start := time.Now()
	resp, err := exchange(t, addr, accessRequest(t, "alice", "pw", true), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code != radius.CodeAccessReject {
		t.Fatalf("code = %v", resp.Code)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("request took %v, timeout not applied", d)
	}
}
