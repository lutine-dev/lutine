package main

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

func isTruthyEnv(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") || strings.HasSuffix(strings.ToLower(h), ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// resolveServerURL resolves --server / LUTINE_SERVER_URL and refuses plain HTTP
// for non-loopback hosts unless allowInsecure or LUTINE_ALLOW_INSECURE_HTTP is set.
func resolveServerURL(flagVal string, allowInsecure bool) (string, error) {
	srv := strings.TrimSpace(flagVal)
	if srv == "" {
		srv = strings.TrimSpace(os.Getenv("LUTINE_SERVER_URL"))
	}
	if srv == "" {
		return "", fmt.Errorf("--server (or LUTINE_SERVER_URL) is required")
	}
	u, err := url.Parse(srv)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid --server URL %q", srv)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return srv, nil
	case "http":
		if isLoopbackHost(u.Hostname()) || allowInsecure || isTruthyEnv("LUTINE_ALLOW_INSECURE_HTTP") {
			return srv, nil
		}
		return "", fmt.Errorf("refusing plain HTTP --server URL %q (credentials and verdicts would travel unencrypted); use https:// or pass --allow-insecure-http (or set LUTINE_ALLOW_INSECURE_HTTP=1) for trusted private/in-cluster networks", srv)
	default:
		return "", fmt.Errorf("unsupported --server URL scheme %q (use https://)", u.Scheme)
	}
}
