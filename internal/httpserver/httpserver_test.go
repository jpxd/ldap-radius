package httpserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type fakePinger struct {
	calls atomic.Int32
	err   error
}

func (f *fakePinger) Ping(context.Context) error {
	f.calls.Add(1)
	return f.err
}

func get(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestEndpoints(t *testing.T) {
	reg := prometheus.NewRegistry()
	c := prometheus.NewCounter(prometheus.CounterOpts{Name: "ldap_radius_test_total", Help: "x"})
	reg.MustRegister(c)

	p := &fakePinger{}
	h := Handler(reg, p, time.Second, nil)

	if rec := get(t, h, "/healthz"); rec.Code != http.StatusOK {
		t.Errorf("/healthz = %d", rec.Code)
	}
	for range 3 {
		if rec := get(t, h, "/readyz"); rec.Code != http.StatusOK {
			t.Errorf("/readyz = %d", rec.Code)
		}
	}
	if n := p.calls.Load(); n != 1 {
		t.Errorf("ping called %d times, want 1 (cached)", n)
	}
	rec := get(t, h, "/metrics")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ldap_radius_test_total") {
		t.Errorf("/metrics = %d %s", rec.Code, rec.Body.String())
	}
}

func TestReadyzFailure(t *testing.T) {
	p := &fakePinger{err: errors.New("down")}
	h := Handler(prometheus.NewRegistry(), p, time.Second, nil)
	if rec := get(t, h, "/readyz"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("/readyz = %d", rec.Code)
	}
	if rec := get(t, h, "/healthz"); rec.Code != http.StatusOK {
		t.Errorf("/healthz = %d (liveness must not depend on LDAP)", rec.Code)
	}
}
