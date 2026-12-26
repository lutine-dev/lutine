package main

import (
	"strings"
	"testing"
)

func TestResolveServerURL(t *testing.T) {
	t.Setenv("LUTINE_SERVER_URL", "")
	t.Setenv("LUTINE_ALLOW_INSECURE_HTTP", "")

	cases := []struct {
		name          string
		flagVal       string
		envURL        string
		allowFlag     bool
		allowEnv      string
		wantErrSubstr string
	}{
		{name: "https allowed", flagVal: "https://lutine.example.com"},
		{name: "loopback ipv4 allowed", flagVal: "http://127.0.0.1:8080"},
		{name: "loopback localhost allowed", flagVal: "http://localhost:8080"},
		{name: "loopback subdomain allowed", flagVal: "http://app.localhost:8080"},
		{name: "loopback ipv6 allowed", flagVal: "http://[::1]:8080"},
		{name: "remote http refused", flagVal: "http://lutine.internal.example.com:8080", wantErrSubstr: "refusing plain HTTP"},
		{name: "k8s svc http refused without opt-in", flagVal: "http://lutine-server.lutine.svc.cluster.local:8080", wantErrSubstr: "refusing plain HTTP"},
		{name: "remote http allowed by flag", flagVal: "http://lutine-server.lutine.svc.cluster.local:8080", allowFlag: true},
		{name: "remote http allowed by env", flagVal: "http://lutine-server.lutine.svc.cluster.local:8080", allowEnv: "1"},
		{name: "env fallback https", envURL: "https://lutine.example.com"},
		{name: "env fallback remote http refused", envURL: "http://lutine.example.com", wantErrSubstr: "refusing plain HTTP"},
		{name: "missing server", wantErrSubstr: "is required"},
		{name: "unsupported scheme", flagVal: "ftp://lutine.example.com", wantErrSubstr: "unsupported --server URL scheme"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LUTINE_SERVER_URL", tc.envURL)
			t.Setenv("LUTINE_ALLOW_INSECURE_HTTP", tc.allowEnv)
			got, err := resolveServerURL(tc.flagVal, tc.allowFlag)
			if tc.wantErrSubstr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got url=%q", tc.wantErrSubstr, got)
				}
				if !strings.Contains(err.Error(), tc.wantErrSubstr) {
					t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErrSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got == "" {
				t.Fatal("expected non-empty resolved URL")
			}
		})
	}
}
