// Command ldap-radius is a RADIUS server that authenticates users against LDAP.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"github.com/jpxd/ldap-radius/internal/config"
	"github.com/jpxd/ldap-radius/internal/httpserver"
	"github.com/jpxd/ldap-radius/internal/ldapauth"
	"github.com/jpxd/ldap-radius/internal/radiusserver"
)

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

// defaultConfigPaths are tried in order when -config is not given.
var defaultConfigPaths = []string{"config.yaml", "/etc/ldap-radius/config.yaml"}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck(os.Args[2:]))
	}
	os.Exit(run(os.Args[1:]))
}

func newFlagSet(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to YAML config file (default: $LDAP_RADIUS_CONFIG, config.yaml or /etc/ldap-radius/config.yaml if present, else environment only)")
	return fs, cfgPath
}

func resolveConfigPath(p string) string {
	if p != "" {
		return p
	}
	if p := os.Getenv("LDAP_RADIUS_CONFIG"); p != "" {
		return p
	}
	for _, c := range defaultConfigPaths {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func newLogger(cfg config.Log) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.Level))
	opts := &slog.HandlerOptions{Level: level}
	if cfg.Format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

func run(args []string) int {
	fs, cfgPath := newFlagSet("ldap-radius")
	showVersion := fs.Bool("version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: ldap-radius [-config path] [-version]\n       ldap-radius healthcheck [-config path]\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Println("ldap-radius", version)
		return 0
	}

	path := resolveConfigPath(*cfgPath)
	cfg, err := config.Load(path, nil)
	if err == nil {
		err = cfg.Validate()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ldap-radius: invalid configuration:\n%v\n", err)
		return 1
	}

	log := newLogger(cfg.Log)
	slog.SetDefault(log)
	log.Info("starting ldap-radius", "version", version, "config", path)
	if cfg.LDAP.InsecureSkipVerify {
		log.Warn("!!! ldap.insecure_skip_verify is enabled: LDAP TLS certificates are NOT verified, credentials can be intercepted !!!")
	}
	if len(cfg.Radius.Clients) > 0 && cfg.Radius.Secret != "" {
		log.Warn("radius.secret is ignored because radius.clients is set")
	}

	auth, err := ldapauth.New(cfg.LDAP)
	if err != nil {
		log.Error("ldap setup failed", "error", err)
		return 1
	}

	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metrics := radiusserver.NewMetrics(reg)

	srv, err := radiusserver.New(cfg.Radius, cfg.Reply, auth, cfg.LDAP.Timeout, log, metrics)
	if err != nil {
		log.Error("radius setup failed", "error", err)
		return 1
	}
	conn, err := net.ListenPacket("udp", cfg.Radius.Listen)
	if err != nil {
		log.Error("radius listen failed", "error", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	errc := make(chan error, 2)
	running := 1
	go func() { errc <- srv.Serve(ctx, conn) }()
	if cfg.HTTP.Listen != "" {
		running++
		h := httpserver.Handler(reg, auth, cfg.LDAP.Timeout, log)
		go func() {
			err := httpserver.Run(ctx, cfg.HTTP.Listen, h, log)
			if err != nil {
				err = fmt.Errorf("http server: %w", err)
			}
			errc <- err
		}()
	}

	code := 0
	for range running {
		if err := <-errc; err != nil {
			log.Error("server error", "error", err)
			code = 1
		}
		cancel() // stop the other server
	}
	log.Info("stopped")
	return code
}

// healthcheck queries the local /healthz endpoint. Intended for container
// HEALTHCHECKs (the distroless image has no curl).
func healthcheck(args []string) int {
	fs, cfgPath := newFlagSet("healthcheck")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	listen := config.Default().HTTP.Listen
	if cfg, err := config.Load(resolveConfigPath(*cfgPath), nil); err == nil {
		listen = cfg.HTTP.Listen
	} else if v, ok := os.LookupEnv(config.EnvPrefix + "HTTP_LISTEN"); ok {
		listen = v
	}
	if listen == "" {
		fmt.Fprintln(os.Stderr, "healthcheck: http.listen is empty, health endpoint disabled")
		return 1
	}
	u, err := healthURL(listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck: invalid http.listen %q: %v\n", listen, err)
		return 1
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(u)
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck: status %s\n", resp.Status)
		return 1
	}
	return 0
}

// healthURL returns the /healthz URL for the http.listen address. Wildcard or
// empty hosts are reached via loopback.
func healthURL(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	if ip, err := netip.ParseAddr(host); host == "" || (err == nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
		if err == nil && ip.Is6() {
			host = "::1"
		}
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz", nil
}
