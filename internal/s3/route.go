package s3

import (
	"net"
	"net/http"
	"strings"
)

// SetRouting configures virtual-hosted bucket names.
// listenAddr is the process listen address. virtualHost is a base domain,
// empty for automatic localhost-style hosts, or "off" to disable.
// Call it before serving.
func (h *Handler) SetRouting(listenAddr, virtualHost string) {
	h.listenHost = stripPort(listenAddr)
	h.virtualHost = strings.TrimSpace(virtualHost)
}

func (h *Handler) resolvePath(r *http.Request) (bucket, key string) {
	if b, ok := virtualBucket(r.Host, h.listenHost, h.virtualHost); ok {
		p := r.URL.Path
		if p == "" || p == "/" {
			return b, ""
		}
		if p[0] == '/' {
			p = p[1:]
		}
		return b, p
	}
	return splitPath(r.URL.Path)
}

func virtualBucket(host, listenHost, mode string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "off", "false", "0", "disabled":
		return "", false
	}
	host = strings.ToLower(stripPort(host))
	if host == "" {
		return "", false
	}
	// An explicit base domain allows dots in the bucket label
	// (my.bucket.example.com). Automatic localhost matching stays one DNS
	// label, so a dotted bucket name keeps using path-style.
	explicit := strings.TrimSpace(mode) != ""
	var bases []string
	if explicit {
		bases = []string{strings.ToLower(stripPort(mode))}
	} else {
		bases = []string{"localhost", "127.0.0.1"}
		if lh := strings.ToLower(stripPort(listenHost)); lh != "" {
			bases = append(bases, lh)
		}
	}
	seen := map[string]struct{}{}
	for _, base := range bases {
		if base == "" {
			continue
		}
		if _, ok := seen[base]; ok {
			continue
		}
		seen[base] = struct{}{}
		if host == base || !strings.HasSuffix(host, "."+base) {
			continue
		}
		label := strings.TrimSuffix(host, "."+base)
		if label == "" || (strings.Contains(label, ".") && !explicit) {
			continue
		}
		return label, true
	}
	return "", false
}

func stripPort(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func isProbe(r *http.Request) bool {
	if r.URL.RawQuery != "" {
		return false
	}
	switch r.URL.Path {
	case "/health":
		return r.Method == http.MethodGet || r.Method == http.MethodHead
	case "/metrics":
		return r.Method == http.MethodGet
	default:
		return false
	}
}
