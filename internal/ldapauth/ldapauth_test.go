package ldapauth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/jpxd/ldap-radius/internal/config"
)

func TestFilterEscaping(t *testing.T) {
	const tmpl = "(&(objectClass=person)(uid={{username}}))"
	tests := map[string]string{
		"alice":     `(&(objectClass=person)(uid=alice))`,
		"*":         `(&(objectClass=person)(uid=\2a))`,
		")(uid=*":   `(&(objectClass=person)(uid=\29\28uid=\2a))`,
		`a\b`:       `(&(objectClass=person)(uid=a\5cb))`,
		"x\x00y":    `(&(objectClass=person)(uid=x\00y))`,
		"*)(|(a=*)": `(&(objectClass=person)(uid=\2a\29\28|\28a=\2a\29))`,
	}
	for user, want := range tests {
		got := Filter(tmpl, user)
		if got != want {
			t.Errorf("Filter(%q) = %s, want %s", user, got, want)
			continue
		}
		// The compiled filter must be an AND of exactly two equality matches,
		// i.e. the username cannot introduce wildcards or extra clauses.
		pkt, err := ldap.CompileFilter(got)
		if err != nil {
			t.Errorf("Filter(%q): compile: %v", user, err)
			continue
		}
		if pkt.Tag != ldap.FilterAnd || len(pkt.Children) != 2 {
			t.Errorf("Filter(%q): unexpected structure", user)
			continue
		}
		uid := pkt.Children[1]
		if uid.Tag != ldap.FilterEqualityMatch {
			t.Errorf("Filter(%q): uid clause is %s, want equalityMatch", user, ldap.FilterMap[uint64(uid.Tag)])
			continue
		}
		if v := uid.Children[1].Data.String(); v != user {
			t.Errorf("Filter(%q): asserted value = %q", user, v)
		}
	}
}

func TestInGroup(t *testing.T) {
	groups := []string{"CN=Staff,OU=Groups,DC=Example,DC=Com", "cn=admins, ou=groups, dc=example, dc=com"}
	tests := map[string]bool{
		"cn=staff,ou=groups,dc=example,dc=com":  true,
		"CN=STAFF,OU=GROUPS,DC=EXAMPLE,DC=COM":  true,
		"cn=admins,ou=groups,dc=example,dc=com": true, // whitespace-insensitive DN match
		"cn=staff,ou=other,dc=example,dc=com":   false,
		"cn=staf,ou=groups,dc=example,dc=com":   false,
		"":                                      false,
	}
	for g, want := range tests {
		if got := InGroup(groups, g); got != want {
			t.Errorf("InGroup(%q) = %v, want %v", g, got, want)
		}
	}
	if InGroup(nil, "cn=staff") {
		t.Error("empty group list matched")
	}
}

func TestAuthenticateEmptyCredentials(t *testing.T) {
	c, err := New(config.LDAP{URL: "ldap://127.0.0.1:1", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range [][2]string{{"", "pw"}, {"user", ""}} {
		if _, err := c.Authenticate(context.Background(), tc[0], tc[1]); !errors.Is(err, ErrEmptyCredentials) {
			t.Errorf("Authenticate(%q, %q) = %v", tc[0], tc[1], err)
		}
	}
}

func TestAuthenticateConnectionErrorIsNotDenial(t *testing.T) {
	c, err := New(config.LDAP{URL: "ldap://127.0.0.1:1", BaseDN: "dc=x", UserFilter: "(uid={{username}})", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Authenticate(context.Background(), "alice", "pw")
	if err == nil || IsDenied(err) {
		t.Fatalf("expected LDAP error, got %v", err)
	}
}

func TestNewBadCAFile(t *testing.T) {
	if _, err := New(config.LDAP{CAFile: "/nonexistent/ca.pem"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestTLSConfigServerName(t *testing.T) {
	for url, want := range map[string]string{
		"ldap://ldap.example.com:389": "ldap.example.com",
		"ldaps://ldap.example.com":    "ldap.example.com",
		"ldap://[::1]:389":            "::1",
	} {
		tc, err := tlsConfig(config.LDAP{URL: url})
		if err != nil {
			t.Fatal(err)
		}
		if tc.ServerName != want {
			t.Errorf("%s: ServerName = %q, want %q", url, tc.ServerName, want)
		}
		if tc.InsecureSkipVerify {
			t.Errorf("%s: InsecureSkipVerify set", url)
		}
	}
}

func TestTimeLimitSeconds(t *testing.T) {
	for d, want := range map[time.Duration]int{
		0:                       1,
		500 * time.Millisecond:  1,
		time.Second:             1,
		1500 * time.Millisecond: 2,
		5 * time.Second:         5,
	} {
		if got := timeLimitSeconds(d); got != want {
			t.Errorf("timeLimitSeconds(%v) = %d, want %d", d, got, want)
		}
	}
}
