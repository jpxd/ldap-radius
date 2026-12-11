// Package config loads and validates the ldap-radius configuration from a
// YAML file and LDAP_RADIUS_* environment variables.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// EnvPrefix is the prefix of all environment variables read by Load.
const EnvPrefix = "LDAP_RADIUS_"

// UsernamePlaceholder is replaced with the escaped username in ldap.user_filter.
const UsernamePlaceholder = "{{username}}"

// Config is the complete application configuration.
type Config struct {
	Log    Log         `yaml:"log"`
	Radius Radius      `yaml:"radius"`
	LDAP   LDAP        `yaml:"ldap"`
	HTTP   HTTP        `yaml:"http"`
	Reply  []ReplyRule `yaml:"reply"`
}

// Log configures logging.
type Log struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// Radius configures the RADIUS listener.
type Radius struct {
	Listen                      string   `yaml:"listen"`
	Secret                      string   `yaml:"secret"`
	Clients                     []Client `yaml:"clients"`
	RequireMessageAuthenticator bool     `yaml:"require_message_authenticator"`
}

// Client is a RADIUS client (NAS) identified by its source address.
type Client struct {
	Name   string `yaml:"name"`
	CIDR   string `yaml:"cidr"`
	Secret string `yaml:"secret"`
	// RequireMessageAuthenticator overrides Radius.RequireMessageAuthenticator if set.
	RequireMessageAuthenticator *bool `yaml:"require_message_authenticator"`
}

// LDAP configures the directory connection.
type LDAP struct {
	URL                string        `yaml:"url"`
	StartTLS           bool          `yaml:"start_tls"`
	InsecureSkipVerify bool          `yaml:"insecure_skip_verify"`
	CAFile             string        `yaml:"ca_file"`
	BindDN             string        `yaml:"bind_dn"`
	BindPassword       string        `yaml:"bind_password"`
	BaseDN             string        `yaml:"base_dn"`
	UserFilter         string        `yaml:"user_filter"`
	GroupAttribute     string        `yaml:"group_attribute"`
	RequiredGroups     []string      `yaml:"required_groups"`
	Timeout            time.Duration `yaml:"timeout"`
}

// HTTP configures the health/metrics server. An empty Listen disables it.
type HTTP struct {
	Listen string `yaml:"listen"`
}

// ReplyRule maps a group to RADIUS reply attributes. Group "*" matches every
// authenticated user.
type ReplyRule struct {
	Group    string `yaml:"group"`
	VLAN     int    `yaml:"vlan"`
	FilterID string `yaml:"filter_id"`
	Class    string `yaml:"class"`
}

// maxAttrLen is the maximum length of a RADIUS attribute value.
const maxAttrLen = 253

// Default returns a Config populated with default values.
func Default() *Config {
	return &Config{
		Log:    Log{Level: "info", Format: "text"},
		Radius: Radius{Listen: ":1812", RequireMessageAuthenticator: true},
		LDAP: LDAP{
			UserFilter:     "(uid={{username}})",
			GroupAttribute: "memberOf",
			Timeout:        5 * time.Second,
		},
		HTTP: HTTP{Listen: ":9812"},
	}
}

// Load reads the YAML file at path (skipped if path is empty), then applies
// environment overrides using getenv (os.LookupEnv if nil). The result is not
// validated; call Validate.
func Load(path string, getenv func(string) (string, bool)) (*Config, error) {
	if getenv == nil {
		getenv = os.LookupEnv
	}
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
	}
	if err := applyEnv(cfg, getenv); err != nil {
		return nil, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config, getenv func(string) (string, bool)) error {
	str := func(name string, dst *string) {
		if v, ok := getenv(EnvPrefix + name); ok {
			*dst = v
		}
	}
	var errs []error
	boolean := func(name string, dst *bool) {
		if v, ok := getenv(EnvPrefix + name); ok {
			b, err := strconv.ParseBool(strings.TrimSpace(v))
			if err != nil {
				errs = append(errs, fmt.Errorf("%s%s: invalid boolean %q", EnvPrefix, name, v))
				return
			}
			*dst = b
		}
	}
	secret := func(name string, dst *string) {
		v, ok := getenv(EnvPrefix + name)
		file, fileOK := getenv(EnvPrefix + name + "_FILE")
		switch {
		case ok && fileOK:
			errs = append(errs, fmt.Errorf("%s%s and %s%s_FILE are mutually exclusive", EnvPrefix, name, EnvPrefix, name))
		case fileOK:
			data, err := os.ReadFile(file)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s%s_FILE: %w", EnvPrefix, name, err))
				return
			}
			*dst = strings.TrimRight(string(data), "\r\n")
		case ok:
			*dst = v
		}
	}

	str("LOG_LEVEL", &cfg.Log.Level)
	str("LOG_FORMAT", &cfg.Log.Format)
	str("RADIUS_LISTEN", &cfg.Radius.Listen)
	secret("RADIUS_SECRET", &cfg.Radius.Secret)
	boolean("RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR", &cfg.Radius.RequireMessageAuthenticator)
	str("LDAP_URL", &cfg.LDAP.URL)
	boolean("LDAP_START_TLS", &cfg.LDAP.StartTLS)
	boolean("LDAP_INSECURE_SKIP_VERIFY", &cfg.LDAP.InsecureSkipVerify)
	str("LDAP_CA_FILE", &cfg.LDAP.CAFile)
	str("LDAP_BIND_DN", &cfg.LDAP.BindDN)
	secret("LDAP_BIND_PASSWORD", &cfg.LDAP.BindPassword)
	str("LDAP_BASE_DN", &cfg.LDAP.BaseDN)
	str("LDAP_USER_FILTER", &cfg.LDAP.UserFilter)
	str("LDAP_GROUP_ATTRIBUTE", &cfg.LDAP.GroupAttribute)
	if v, ok := getenv(EnvPrefix + "LDAP_REQUIRED_GROUPS"); ok {
		cfg.LDAP.RequiredGroups = nil
		for g := range strings.SplitSeq(v, ";") {
			if g = strings.TrimSpace(g); g != "" {
				cfg.LDAP.RequiredGroups = append(cfg.LDAP.RequiredGroups, g)
			}
		}
	}
	if v, ok := getenv(EnvPrefix + "LDAP_TIMEOUT"); ok {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			errs = append(errs, fmt.Errorf("%sLDAP_TIMEOUT: %w", EnvPrefix, err))
		} else {
			cfg.LDAP.Timeout = d
		}
	}
	str("HTTP_LISTEN", &cfg.HTTP.Listen)
	return errors.Join(errs...)
}

// Validate checks the configuration for errors.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		add("log.level: must be debug, info, warn or error, got %q", c.Log.Level)
	}
	switch c.Log.Format {
	case "text", "json":
	default:
		add("log.format: must be text or json, got %q", c.Log.Format)
	}

	if c.Radius.Listen == "" {
		add("radius.listen: required")
	}
	if c.Radius.Secret == "" && len(c.Radius.Clients) == 0 {
		add("radius: either radius.secret or at least one radius.clients entry is required")
	}
	seen := map[netip.Prefix]bool{}
	for i, cl := range c.Radius.Clients {
		p, err := ParseCIDR(cl.CIDR)
		if err != nil {
			add("radius.clients[%d] (%s): %v", i, cl.Name, err)
		} else if seen[p] {
			add("radius.clients[%d] (%s): duplicate cidr %s", i, cl.Name, p)
		} else {
			seen[p] = true
		}
		if cl.Secret == "" {
			add("radius.clients[%d] (%s): secret required", i, cl.Name)
		}
	}

	if c.LDAP.URL == "" {
		add("ldap.url: required")
	} else if u, err := url.Parse(c.LDAP.URL); err != nil {
		add("ldap.url: %v", err)
	} else {
		switch u.Scheme {
		case "ldap":
		case "ldaps":
			if c.LDAP.StartTLS {
				add("ldap.start_tls: cannot be used with ldaps://")
			}
		default:
			add("ldap.url: scheme must be ldap:// or ldaps://, got %q", u.Scheme)
		}
	}
	if c.LDAP.BaseDN == "" {
		add("ldap.base_dn: required")
	}
	if !strings.Contains(c.LDAP.UserFilter, UsernamePlaceholder) {
		add("ldap.user_filter: must contain %s", UsernamePlaceholder)
	}
	if c.LDAP.Timeout <= 0 {
		add("ldap.timeout: must be positive")
	}

	for i, r := range c.Reply {
		if r.Group == "" {
			add("reply[%d].group: required (use \"*\" for any user)", i)
		}
		if r.VLAN < 0 || r.VLAN > 4094 {
			add("reply[%d].vlan: must be between 1 and 4094 (omit for no VLAN)", i)
		}
		if len(r.FilterID) > maxAttrLen {
			add("reply[%d].filter_id: longer than %d bytes", i, maxAttrLen)
		}
		if len(r.Class) > maxAttrLen {
			add("reply[%d].class: longer than %d bytes", i, maxAttrLen)
		}
	}
	return errors.Join(errs...)
}

// ParseCIDR parses a CIDR prefix or a single IP address (treated as /32 or /128).
func ParseCIDR(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, errors.New("cidr required")
	}
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid cidr %q", s)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid cidr %q", s)
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("invalid cidr %q: use the plain IPv4 form", s)
	}
	return p.Masked(), nil
}
