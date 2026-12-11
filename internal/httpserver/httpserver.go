// Package httpserver serves health, readiness and Prometheus metrics endpoints.
package httpserver

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// ReadyCacheTTL is how long a readiness check result is cached.
const ReadyCacheTTL = 10 * time.Second

// Pinger checks a backend dependency (LDAP).
type Pinger interface {
	Ping(ctx context.Context) error
}

// readiness caches the result of a Pinger.
type readiness struct {
	pinger  Pinger
	timeout time.Duration
	log     *slog.Logger

	mu      sync.Mutex
	checked time.Time
	err     error
}

func (r *readiness) check(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.checked.IsZero() && time.Since(r.checked) < ReadyCacheTTL {
		return r.err
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	err := r.pinger.Ping(ctx)
	switch {
	case err != nil && r.err == nil:
		r.log.Warn("readiness check failed", "error", err)
	case err == nil && r.err != nil:
		r.log.Info("readiness check recovered")
	}
	r.err, r.checked = err, time.Now()
	return err
}

// Handler returns the HTTP handler with /healthz, /readyz and /metrics.
func Handler(gatherer prometheus.Gatherer, pinger Pinger, timeout time.Duration, log *slog.Logger) http.Handler {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	ready := &readiness{pinger: pinger, timeout: timeout, log: log}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := ready.check(context.WithoutCancel(r.Context())); err != nil {
			http.Error(w, "ldap unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(gatherer, promhttp.HandlerOpts{}))
	return mux
}

// Run serves h on addr until ctx is done, then shuts down gracefully.
func Run(ctx context.Context, addr string, h http.Handler, log *slog.Logger) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	log.Info("http server listening", "addr", ln.Addr().String())

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
