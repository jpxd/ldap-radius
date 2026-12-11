package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExampleConfig(t *testing.T) {
	cfg, err := Load("../../config.example.yaml", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Radius.Clients) != 2 || cfg.Radius.Clients[1].RequireMessageAuthenticator == nil || *cfg.Radius.Clients[1].RequireMessageAuthenticator {
		t.Errorf("clients = %+v", cfg.Radius.Clients)
	}
	if len(cfg.Reply) != 2 || cfg.Reply[0].VLAN != 20 || cfg.Reply[0].FilterID != "staff" || cfg.Reply[1].Group != "*" {
		t.Errorf("reply = %+v", cfg.Reply)
	}
	if cfg.LDAP.Timeout != 5*time.Second {
		t.Errorf("timeout = %v", cfg.LDAP.Timeout)
	}
}

func TestLoadYAMLAndDefaults(t *testing.T) {
	p := writeFile(t, "c.yaml", `
radius:
  secret: s3cret
ldap:
  url: ldap://ldap:389
  base_dn: dc=example,dc=com
  timeout: 2s
`)
	cfg, err := Load(p, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.Radius.Secret = "s3cret"
	want.LDAP.URL = "ldap://ldap:389"
	want.LDAP.BaseDN = "dc=example,dc=com"
	want.LDAP.Timeout = 2 * time.Second
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("got  %+v\nwant %+v", cfg, want)
	}
	if !cfg.Radius.RequireMessageAuthenticator {
		t.Error("require_message_authenticator must default to true")
	}
}

func TestLoadUnknownField(t *testing.T) {
	p := writeFile(t, "c.yaml", "ldap:\n  urll: x\n")
	if _, err := Load(p, env(nil)); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

func TestLoadEmptyFile(t *testing.T) {
	p := writeFile(t, "c.yaml", "")
	if _, err := Load(p, env(nil)); err != nil {
		t.Fatal(err)
	}
}

func TestEnvOverrides(t *testing.T) {
	p := writeFile(t, "c.yaml", `
radius:
  secret: from-yaml
ldap:
  url: ldap://yaml
  base_dn: dc=yaml
  required_groups: [cn=yaml]
`)
	cfg, err := Load(p, env(map[string]string{
		"LDAP_RADIUS_LOG_LEVEL":                            "debug",
		"LDAP_RADIUS_LOG_FORMAT":                           "json",
		"LDAP_RADIUS_RADIUS_LISTEN":                        "127.0.0.1:11812",
		"LDAP_RADIUS_RADIUS_SECRET":                        "from-env",
		"LDAP_RADIUS_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR": "false",
		"LDAP_RADIUS_LDAP_URL":                             "ldap://env:389",
		"LDAP_RADIUS_LDAP_START_TLS":                       "true",
		"LDAP_RADIUS_LDAP_INSECURE_SKIP_VERIFY":            "1",
		"LDAP_RADIUS_LDAP_CA_FILE":                         "/ca.pem",
		"LDAP_RADIUS_LDAP_BIND_DN":                         "cn=svc,dc=env",
		"LDAP_RADIUS_LDAP_BIND_PASSWORD":                   "pw",
		"LDAP_RADIUS_LDAP_BASE_DN":                         "dc=env",
		"LDAP_RADIUS_LDAP_USER_FILTER":                     "(cn={{username}})",
		"LDAP_RADIUS_LDAP_GROUP_ATTRIBUTE":                 "isMemberOf",
		"LDAP_RADIUS_LDAP_REQUIRED_GROUPS":                 "cn=a,dc=env; cn=b,dc=env;",
		"LDAP_RADIUS_LDAP_TIMEOUT":                         "750ms",
		"LDAP_RADIUS_HTTP_LISTEN":                          "",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	want := &Config{
		Log:    Log{Level: "debug", Format: "json"},
		Radius: Radius{Listen: "127.0.0.1:11812", Secret: "from-env"},
		LDAP: LDAP{
			URL: "ldap://env:389", StartTLS: true, InsecureSkipVerify: true, CAFile: "/ca.pem",
			BindDN: "cn=svc,dc=env", BindPassword: "pw", BaseDN: "dc=env",
			UserFilter: "(cn={{username}})", GroupAttribute: "isMemberOf",
			RequiredGroups: []string{"cn=a,dc=env", "cn=b,dc=env"}, Timeout: 750 * time.Millisecond,
		},
		HTTP: HTTP{Listen: ""},
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("got  %+v\nwant %+v", cfg, want)
	}
}

func TestEnvInvalidValues(t *testing.T) {
	for k, v := range map[string]string{
		"LDAP_RADIUS_LDAP_START_TLS": "maybe",
		"LDAP_RADIUS_LDAP_TIMEOUT":   "5",
	} {
		if _, err := Load("", env(map[string]string{k: v})); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s=%s: err = %v", k, v, err)
		}
	}
}

func TestEnvFileSecrets(t *testing.T) {
	secretFile := writeFile(t, "radius_secret", "file-secret\n")
	pwFile := writeFile(t, "bind_pw", "file-pw\r\n")
	cfg, err := Load("", env(map[string]string{
		"LDAP_RADIUS_RADIUS_SECRET_FILE":      secretFile,
		"LDAP_RADIUS_LDAP_BIND_PASSWORD_FILE": pwFile,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Radius.Secret != "file-secret" || cfg.LDAP.BindPassword != "file-pw" {
		t.Errorf("secret=%q bind_password=%q", cfg.Radius.Secret, cfg.LDAP.BindPassword)
	}

	if _, err := Load("", env(map[string]string{
		"LDAP_RADIUS_RADIUS_SECRET":      "x",
		"LDAP_RADIUS_RADIUS_SECRET_FILE": secretFile,
	})); err == nil {
		t.Error("expected error when both SECRET and SECRET_FILE are set")
	}
	if _, err := Load("", env(map[string]string{
		"LDAP_RADIUS_LDAP_BIND_PASSWORD_FILE": "/nonexistent",
	})); err == nil {
		t.Error("expected error for missing file")
	}
}

func TestValidate(t *testing.T) {
	valid := func() *Config {
		c := Default()
		c.Radius.Secret = "s"
		c.LDAP.URL = "ldaps://ldap:636"
		c.LDAP.BaseDN = "dc=x"
		return c
	}
	if err := valid().Validate(); err != nil {
		t.Fatalf("valid config: %v", err)
	}

	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"no url", func(c *Config) { c.LDAP.URL = "" }, "ldap.url"},
		{"bad scheme", func(c *Config) { c.LDAP.URL = "http://x" }, "scheme"},
		{"starttls with ldaps", func(c *Config) { c.LDAP.StartTLS = true }, "start_tls"},
		{"no base dn", func(c *Config) { c.LDAP.BaseDN = "" }, "base_dn"},
		{"filter without placeholder", func(c *Config) { c.LDAP.UserFilter = "(uid=x)" }, "user_filter"},
		{"no secret no clients", func(c *Config) { c.Radius.Secret = "" }, "radius.secret"},
		{"client bad cidr", func(c *Config) {
			c.Radius.Clients = []Client{{Name: "a", CIDR: "10.0.0.0/33", Secret: "x"}}
		}, "invalid cidr"},
		{"client no secret", func(c *Config) {
			c.Radius.Clients = []Client{{Name: "a", CIDR: "10.0.0.0/8"}}
		}, "secret required"},
		{"duplicate cidr", func(c *Config) {
			c.Radius.Clients = []Client{{CIDR: "10.0.0.0/8", Secret: "x"}, {CIDR: "10.1.0.0/8", Secret: "y"}}
		}, "duplicate"},
		{"bad log level", func(c *Config) { c.Log.Level = "verbose" }, "log.level"},
		{"bad log format", func(c *Config) { c.Log.Format = "xml" }, "log.format"},
		{"bad vlan", func(c *Config) { c.Reply = []ReplyRule{{Group: "*", VLAN: 5000}} }, "vlan"},
		{"rule without group", func(c *Config) { c.Reply = []ReplyRule{{VLAN: 5}} }, "group"},
		{"negative vlan", func(c *Config) { c.Reply = []ReplyRule{{Group: "*", VLAN: -1}} }, "vlan"},
		{"long filter_id", func(c *Config) { c.Reply = []ReplyRule{{Group: "*", FilterID: strings.Repeat("x", 254)}} }, "filter_id"},
		{"long class", func(c *Config) { c.Reply = []ReplyRule{{Group: "*", Class: strings.Repeat("x", 254)}} }, "class"},
		{"zero timeout", func(c *Config) { c.LDAP.Timeout = 0 }, "timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := valid()
			tt.mutate(c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
			}
		})
	}

	t.Run("clients without global secret", func(t *testing.T) {
		c := valid()
		c.Radius.Secret = ""
		c.Radius.Clients = []Client{{CIDR: "10.0.0.1", Secret: "x"}}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestParseCIDR(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.0/24":      "10.0.0.0/24",
		"10.0.0.7/24":      "10.0.0.0/24",
		"10.0.0.7":         "10.0.0.7/32",
		"::ffff:10.0.0.7":  "10.0.0.7/32",
		"fd00::1":          "fd00::1/128",
		" 192.168.0.0/16 ": "192.168.0.0/16",
	} {
		p, err := ParseCIDR(in)
		if err != nil || p.String() != want {
			t.Errorf("ParseCIDR(%q) = %v, %v; want %s", in, p, err, want)
		}
	}
	for _, in := range []string{"", "x", "10.0.0.0/40", "::ffff:10.0.0.0/120"} {
		if _, err := ParseCIDR(in); err == nil {
			t.Errorf("ParseCIDR(%q): expected error", in)
		}
	}
}
