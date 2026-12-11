package main

import "testing"

func TestHealthURL(t *testing.T) {
	for listen, want := range map[string]string{
		":9812":          "http://127.0.0.1:9812/healthz",
		"0.0.0.0:9812":   "http://127.0.0.1:9812/healthz",
		"[::]:9812":      "http://[::1]:9812/healthz",
		"10.0.0.5:9812":  "http://10.0.0.5:9812/healthz",
		"localhost:8080": "http://localhost:8080/healthz",
		"[fd00::1]:9812": "http://[fd00::1]:9812/healthz",
	} {
		got, err := healthURL(listen)
		if err != nil || got != want {
			t.Errorf("healthURL(%q) = %q, %v; want %q", listen, got, err, want)
		}
	}
	if _, err := healthURL("9812"); err == nil {
		t.Error("expected error for missing port separator")
	}
}
