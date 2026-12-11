// Package ldapauth authenticates users against an LDAP directory using the
// search-then-bind pattern.
package ldapauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/jpxd/ldap-radius/internal/config"
)

// Denial reasons. Errors wrapping one of these mean the user was rejected for
// a legitimate reason; any other error is an infrastructure (LDAP) failure.
var (
	ErrEmptyCredentials   = errors.New("empty username or password")
	ErrUserNotFound       = errors.New("user not found")
	ErrMultipleUsers      = errors.New("filter matched more than one entry")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrNotInGroup         = errors.New("user not in any required group")
)

// IsDenied reports whether err is a regular authentication denial (as opposed
// to an LDAP/infrastructure error).
func IsDenied(err error) bool {
	return errors.Is(err, ErrEmptyCredentials) || errors.Is(err, ErrUserNotFound) ||
		errors.Is(err, ErrMultipleUsers) || errors.Is(err, ErrInvalidCredentials) ||
		errors.Is(err, ErrNotInGroup)
}

// Result describes a successfully authenticated user.
type Result struct {
	DN     string
	Groups []string
}

// Authenticator verifies a username/password pair.
type Authenticator interface {
	Authenticate(ctx context.Context, username, password string) (*Result, error)
}

// Client is the LDAP implementation of Authenticator.
type Client struct {
	cfg config.LDAP
	tls *tls.Config
}

// New creates an LDAP client from cfg. It does not connect.
func New(cfg config.LDAP) (*Client, error) {
	tlsCfg, err := tlsConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Client{cfg: cfg, tls: tlsCfg}, nil
}

func tlsConfig(cfg config.LDAP) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	// go-ldap's StartTLS does not derive ServerName from the URL, so set it
	// here (it is harmless for ldaps://, where the dialer would do the same).
	if u, err := url.Parse(cfg.URL); err == nil {
		tc.ServerName = u.Hostname()
	}
	// Explicit opt-in; a loud warning is logged at startup.
	tc.InsecureSkipVerify = cfg.InsecureSkipVerify
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ldap.ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ldap.ca_file: no PEM certificates found in %s", cfg.CAFile)
		}
		tc.RootCAs = pool
	}
	return tc, nil
}

// dial opens a connection (with StartTLS if configured). The connection is
// closed automatically when ctx is done.
func (c *Client) dial(ctx context.Context) (*ldap.Conn, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	conn, err := ldap.DialURL(c.cfg.URL,
		ldap.DialWithDialer(&net.Dialer{Timeout: c.cfg.Timeout}),
		ldap.DialWithTLSConfig(c.tls))
	if err != nil {
		return nil, nil, fmt.Errorf("ldap connect: %w", err)
	}
	conn.SetTimeout(c.cfg.Timeout)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	closeFn := func() {
		stop()
		_ = conn.Close()
	}
	if c.cfg.StartTLS {
		if err := conn.StartTLS(c.tls); err != nil {
			closeFn()
			return nil, nil, fmt.Errorf("ldap starttls: %w", err)
		}
	}
	return conn, closeFn, nil
}

// serviceConn connects and binds with the service account (anonymous if
// bind_dn is empty).
func (c *Client) serviceConn(ctx context.Context) (*ldap.Conn, func(), error) {
	conn, closeFn, err := c.dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	if c.cfg.BindDN != "" {
		if err := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
			closeFn()
			return nil, nil, fmt.Errorf("ldap service bind: %w", err)
		}
	}
	return conn, closeFn, nil
}

// Ping checks that the directory is reachable and the service bind works.
func (c *Client) Ping(ctx context.Context) error {
	_, closeFn, err := c.serviceConn(ctx)
	if err != nil {
		return err
	}
	closeFn()
	return nil
}

// Filter returns the user search filter for username with all LDAP filter
// special characters escaped.
func Filter(template, username string) string {
	return strings.ReplaceAll(template, config.UsernamePlaceholder, ldap.EscapeFilter(username))
}

// Authenticate implements Authenticator.
func (c *Client) Authenticate(ctx context.Context, username, password string) (*Result, error) {
	if username == "" || password == "" {
		return nil, ErrEmptyCredentials
	}

	dn, groups, err := c.findUser(ctx, username)
	if err != nil {
		return nil, err
	}

	// Verify the password on a fresh connection so the service connection's
	// identity never changes.
	conn, closeFn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	if err := conn.Bind(dn, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("ldap user bind: %w", err)
	}

	if len(c.cfg.RequiredGroups) > 0 {
		ok := false
		for _, g := range c.cfg.RequiredGroups {
			if InGroup(groups, g) {
				ok = true
				break
			}
		}
		if !ok {
			return nil, ErrNotInGroup
		}
	}
	return &Result{DN: dn, Groups: groups}, nil
}

func (c *Client) findUser(ctx context.Context, username string) (string, []string, error) {
	conn, closeFn, err := c.serviceConn(ctx)
	if err != nil {
		return "", nil, err
	}
	defer closeFn()

	attrs := []string{"1.1"} // no attributes
	if c.cfg.GroupAttribute != "" {
		attrs = []string{c.cfg.GroupAttribute}
	}
	req := ldap.NewSearchRequest(
		c.cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, timeLimitSeconds(c.cfg.Timeout), false,
		Filter(c.cfg.UserFilter, username), attrs, nil)
	sr, err := conn.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return "", nil, ErrMultipleUsers
		}
		return "", nil, fmt.Errorf("ldap search: %w", err)
	}
	switch len(sr.Entries) {
	case 0:
		return "", nil, ErrUserNotFound
	case 1:
	default:
		return "", nil, ErrMultipleUsers
	}
	e := sr.Entries[0]
	var groups []string
	if c.cfg.GroupAttribute != "" {
		groups = e.GetEqualFoldAttributeValues(c.cfg.GroupAttribute)
	}
	return e.DN, groups, nil
}

// timeLimitSeconds converts d to a server-side search time limit in whole
// seconds, rounding up (0 would mean "no limit").
func timeLimitSeconds(d time.Duration) int {
	return max(1, int((d+time.Second-1)/time.Second))
}

// InGroup reports whether group is in groups, comparing DNs case-insensitively
// (RFC 4517 distinguishedNameMatch, falling back to a plain case-insensitive
// string compare for values that are not valid DNs).
func InGroup(groups []string, group string) bool {
	want, wantErr := ldap.ParseDN(group)
	for _, g := range groups {
		if strings.EqualFold(strings.TrimSpace(g), strings.TrimSpace(group)) {
			return true
		}
		if wantErr != nil {
			continue
		}
		if have, err := ldap.ParseDN(g); err == nil && want.EqualFold(have) {
			return true
		}
	}
	return false
}
