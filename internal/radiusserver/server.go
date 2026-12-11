// Package radiusserver implements a RADIUS (RFC 2865) authentication server
// that verifies PAP credentials through an ldapauth.Authenticator.
package radiusserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2868"
	"layeh.com/radius/rfc3580"

	"github.com/jpxd/ldap-radius/internal/config"
	"github.com/jpxd/ldap-radius/internal/ldapauth"
)

// Metrics holds the Prometheus collectors of the server.
type Metrics struct {
	Requests     *prometheus.CounterVec
	LDAPErrors   prometheus.Counter
	AuthDuration prometheus.Histogram
}

// NewMetrics creates the server metrics and registers them with reg (if not nil).
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ldap_radius_requests_total",
			Help: "RADIUS requests by result (accept, reject, drop).",
		}, []string{"result"}),
		LDAPErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "ldap_radius_ldap_errors_total",
			Help: "LDAP errors (connection, bind, search failures) during authentication.",
		}),
		AuthDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "ldap_radius_auth_duration_seconds",
			Help:    "Duration of LDAP authentication.",
			Buckets: prometheus.DefBuckets,
		}),
	}
	for _, r := range []string{"accept", "reject", "drop"} {
		m.Requests.WithLabelValues(r)
	}
	if reg != nil {
		reg.MustRegister(m.Requests, m.LDAPErrors, m.AuthDuration)
	}
	return m
}

const (
	// maxConcurrent bounds the number of requests processed at once; further
	// packets are dropped until a slot frees up.
	maxConcurrent = 64
	// responseCacheTTL is how long a response is kept to answer retransmissions.
	responseCacheTTL = 5 * time.Second
	// defaultTimeout bounds a request if no timeout is configured.
	defaultTimeout = 10 * time.Second
)

type client struct {
	name      string
	prefix    netip.Prefix
	secret    []byte
	requireMA bool
	anySource bool
}

// dedupKey identifies a request for duplicate detection (RFC 5080 §2.2.2).
type dedupKey struct {
	src  string
	id   byte
	auth [16]byte
}

// dedupEntry is a request in flight (resp == nil) or a cached response.
type dedupEntry struct {
	resp    []byte
	expires time.Time
}

// Server is a RADIUS authentication server.
type Server struct {
	auth    ldapauth.Authenticator
	timeout time.Duration
	log     *slog.Logger
	metrics *Metrics
	clients []client // sorted, most specific first
	reply   []config.ReplyRule
	sem     chan struct{}

	mu        sync.Mutex
	seen      map[dedupKey]*dedupEntry
	lastSweep time.Time
}

// New creates a Server. timeout bounds the processing of a single request
// (including all LDAP operations). metrics and logger may be nil.
func New(cfg config.Radius, reply []config.ReplyRule, auth ldapauth.Authenticator, timeout time.Duration, logger *slog.Logger, metrics *Metrics) (*Server, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if metrics == nil {
		metrics = NewMetrics(nil)
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	s := &Server{
		auth: auth, timeout: timeout, log: logger, metrics: metrics, reply: reply,
		sem:  make(chan struct{}, maxConcurrent),
		seen: map[dedupKey]*dedupEntry{},
	}
	if len(cfg.Clients) == 0 {
		if cfg.Secret == "" {
			return nil, errors.New("radius: no secret and no clients configured")
		}
		s.clients = []client{{
			name: "default", secret: []byte(cfg.Secret),
			requireMA: cfg.RequireMessageAuthenticator, anySource: true,
		}}
		return s, nil
	}
	for _, c := range cfg.Clients {
		p, err := config.ParseCIDR(c.CIDR)
		if err != nil {
			return nil, fmt.Errorf("radius client %q: %w", c.Name, err)
		}
		req := cfg.RequireMessageAuthenticator
		if c.RequireMessageAuthenticator != nil {
			req = *c.RequireMessageAuthenticator
		}
		name := c.Name
		if name == "" {
			name = p.String()
		}
		s.clients = append(s.clients, client{name: name, prefix: p, secret: []byte(c.Secret), requireMA: req})
	}
	slices.SortStableFunc(s.clients, func(a, b client) int { return cmp.Compare(b.prefix.Bits(), a.prefix.Bits()) })
	return s, nil
}

// lookupClient returns the most specific client matching addr, or nil.
func (s *Server) lookupClient(addr netip.Addr) *client {
	addr = addr.Unmap()
	for i := range s.clients {
		c := &s.clients[i]
		if c.anySource || c.prefix.Contains(addr) {
			return c
		}
	}
	return nil
}

// ListenAndServe listens on the UDP address addr and serves until ctx is done.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, conn)
}

// Serve handles packets from conn until ctx is done. On shutdown, in-flight
// requests get up to the request timeout to finish; conn is closed on return.
func (s *Server) Serve(ctx context.Context, conn net.PacketConn) error {
	defer conn.Close()
	s.log.Info("radius server listening", "addr", conn.LocalAddr().String(), "clients", len(s.clients))

	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()

	var wg sync.WaitGroup
	// Handlers are not cancelled by shutdown so in-flight requests still get
	// answered; each is bounded by s.timeout.
	base := context.WithoutCancel(ctx)

	err := s.readLoop(ctx, conn, func(src net.Addr, key dedupKey, pkt []byte) {
		wg.Go(func() {
			defer func() { <-s.sem }()
			hctx, cancel := context.WithTimeout(base, s.timeout)
			defer cancel()
			b := s.handle(hctx, src, pkt)
			s.finish(key, b)
			if b != nil {
				if _, err := conn.WriteTo(b, src); err != nil {
					s.log.Error("send response", "src", src.String(), "error", err)
				}
			}
		})
	})

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(s.timeout + time.Second):
		s.log.Warn("shutdown: abandoning in-flight requests")
	}
	return err
}

func (s *Server) readLoop(ctx context.Context, conn net.PacketConn, dispatch func(net.Addr, dedupKey, []byte)) error {
	buf := make([]byte, radius.MaxPacketLength)
	for {
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				s.log.Info("radius server shutting down")
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return fmt.Errorf("radius read: %w", err)
		}
		log := s.log.With("src", src.String())
		if n < headerLen {
			s.drop(log, slog.LevelDebug, "short packet")
			continue
		}
		key := dedupKey{src: src.String(), id: buf[1], auth: [16]byte(buf[4:headerLen])}
		if cached, dup := s.checkDuplicate(key); dup {
			if cached != nil {
				log.Debug("retransmission, resending cached response", "id", key.id)
				_, _ = conn.WriteTo(cached, src)
			} else {
				log.Debug("retransmission of in-flight request ignored", "id", key.id)
			}
			continue
		}
		select {
		case s.sem <- struct{}{}:
		default:
			s.finish(key, nil)
			s.drop(log, slog.LevelDebug, "server busy")
			continue
		}
		dispatch(src, key, append([]byte(nil), buf[:n]...))
	}
}

// checkDuplicate registers key as in flight and returns dup=false for a new
// request. For a retransmission it returns dup=true and the cached response
// (nil while the original is still being processed).
func (s *Server) checkDuplicate(key dedupKey) (cached []byte, dup bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if now.Sub(s.lastSweep) > time.Second {
		for k, e := range s.seen {
			if e.resp != nil && now.After(e.expires) {
				delete(s.seen, k)
			}
		}
		s.lastSweep = now
	}
	if e, ok := s.seen[key]; ok && (e.resp == nil || now.Before(e.expires)) {
		return e.resp, true
	}
	s.seen[key] = &dedupEntry{}
	return nil, false
}

// finish records the response for key (nil: forget the request).
func (s *Server) finish(key dedupKey, resp []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if resp == nil {
		delete(s.seen, key)
		return
	}
	s.seen[key] = &dedupEntry{resp: resp, expires: time.Now().Add(responseCacheTTL)}
}

func addrOf(a net.Addr) netip.Addr {
	if u, ok := a.(*net.UDPAddr); ok {
		if ip, ok := netip.AddrFromSlice(u.IP); ok {
			return ip.Unmap()
		}
	}
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}

// drop counts a dropped packet and logs it. Drops an attacker can trigger at
// will are logged at debug level to avoid log flooding.
func (s *Server) drop(log *slog.Logger, level slog.Level, reason string, args ...any) {
	s.metrics.Requests.WithLabelValues("drop").Inc()
	log.Log(context.Background(), level, "dropping packet", append([]any{"result", "drop", "reason", reason}, args...)...)
}

// handle processes one packet and returns the encoded response, or nil if the
// packet is to be dropped.
func (s *Server) handle(ctx context.Context, src net.Addr, raw []byte) []byte {
	log := s.log.With("src", src.String())
	cl := s.lookupClient(addrOf(src))
	if cl == nil {
		s.drop(log, slog.LevelDebug, "unknown client")
		return nil
	}
	log = log.With("client", cl.name)

	req, err := radius.Parse(raw, cl.secret)
	if err != nil {
		s.drop(log, slog.LevelDebug, "malformed packet", "error", err)
		return nil
	}
	log = log.With("code", req.Code.String(), "id", req.Identifier)

	if req.Code != radius.CodeAccessRequest && req.Code != radius.CodeStatusServer {
		s.drop(log, slog.LevelDebug, "unsupported packet code")
		return nil
	}

	present, err := verifyMessageAuthenticator(raw, req.Authenticator, cl.secret)
	switch {
	case err != nil:
		s.drop(log, slog.LevelDebug, "invalid Message-Authenticator (wrong secret?)", "error", err)
		return nil
	case !present && req.Code == radius.CodeStatusServer:
		// RFC 5997 §3: Status-Server without Message-Authenticator MUST be discarded.
		s.drop(log, slog.LevelDebug, "Status-Server without Message-Authenticator")
		return nil
	case !present && cl.requireMA:
		s.drop(log, slog.LevelWarn, "missing Message-Authenticator (required)")
		return nil
	}

	if req.Code == radius.CodeStatusServer {
		log.Debug("status-server")
		return s.encode(log, req, req.Response(radius.CodeAccessAccept))
	}

	username := rfc2865.UserName_GetString(req)
	log = log.With("user", username)
	start := time.Now()

	reject := func(reason string) []byte {
		s.metrics.Requests.WithLabelValues("reject").Inc()
		log.Info("access rejected", "result", "reject", "reason", reason, "duration", time.Since(start))
		return s.encode(log, req, req.Response(radius.CodeAccessReject))
	}

	password, err := rfc2865.UserPassword_LookupString(req)
	if err != nil {
		return reject("no User-Password (only PAP is supported)")
	}
	if username == "" || password == "" {
		return reject(ldapauth.ErrEmptyCredentials.Error())
	}

	res, err := s.auth.Authenticate(ctx, username, password)
	s.metrics.AuthDuration.Observe(time.Since(start).Seconds())
	if err != nil {
		if !ldapauth.IsDenied(err) {
			s.metrics.LDAPErrors.Inc()
			log.Error("ldap error", "error", err)
		}
		return reject(err.Error())
	}

	resp := req.Response(radius.CodeAccessAccept)
	rule := s.addReplyAttributes(resp, res.Groups)
	s.metrics.Requests.WithLabelValues("accept").Inc()
	log.Info("access accepted", "result", "accept", "dn", res.DN, "reply_rule", rule, "duration", time.Since(start))
	return s.encode(log, req, resp)
}

// addReplyAttributes adds the attributes of the first matching reply rule and
// returns the rule's group ("" if none matched).
func (s *Server) addReplyAttributes(p *radius.Packet, groups []string) string {
	for _, r := range s.reply {
		if r.Group != "*" && !ldapauth.InGroup(groups, r.Group) {
			continue
		}
		if r.VLAN > 0 {
			_ = rfc2868.TunnelType_Add(p, 0, rfc3580.TunnelType_Value_VLAN)
			_ = rfc2868.TunnelMediumType_Add(p, 0, rfc2868.TunnelMediumType_Value_IEEE802)
			_ = rfc2868.TunnelPrivateGroupID_AddString(p, 0, strconv.Itoa(r.VLAN))
		}
		if r.FilterID != "" {
			_ = rfc2865.FilterID_AddString(p, r.FilterID)
		}
		if r.Class != "" {
			_ = rfc2865.Class_AddString(p, r.Class)
		}
		return r.Group
	}
	return ""
}

func (s *Server) encode(log *slog.Logger, req, resp *radius.Packet) []byte {
	// RFC 2865 §5.33: Proxy-State must be copied unmodified, in order.
	for _, a := range req.Attributes {
		if a.Type == rfc2865.ProxyState_Type {
			resp.Add(a.Type, a.Attribute)
		}
	}
	b, err := encodeResponse(resp)
	if err != nil {
		log.Error("encode response", "error", err)
		return nil
	}
	return b
}
