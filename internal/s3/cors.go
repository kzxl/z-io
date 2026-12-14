package s3

import (
	"net/http"
	"strings"
)

const corsExpose = "ETag, Content-Length, Content-Type, x-amz-request-id, x-amz-checksum-crc32, x-amz-checksum-crc32c, x-amz-checksum-sha256, x-amz-checksum-type"

const corsAllowHeaders = "authorization,content-type,x-amz-content-sha256,x-amz-date,x-amz-checksum-algorithm,x-amz-checksum-crc32,x-amz-checksum-crc32c,x-amz-checksum-sha256"

type corsConfig struct {
	off   bool
	any   bool
	allow map[string]struct{}
}

// SetCORS configures cross-origin response headers.
// mode is permissive (any origin), off, or a comma-separated origin list.
// The default from New is permissive so a local browser client can call the API.
func (h *Handler) SetCORS(mode string) {
	h.cors = parseCORSMode(mode)
}

func parseCORSMode(mode string) corsConfig {
	mode = strings.TrimSpace(mode)
	switch strings.ToLower(mode) {
	case "", "permissive", "on", "*":
		return corsConfig{any: true}
	case "off", "false", "0", "disabled":
		return corsConfig{off: true}
	}
	allow := map[string]struct{}{}
	for _, p := range strings.Split(mode, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			allow[p] = struct{}{}
		}
	}
	if len(allow) == 0 {
		return corsConfig{any: true}
	}
	return corsConfig{allow: allow}
}

// applyCORS sets response headers. It reports whether CORS handling is enabled,
// including an origin that is not on the allow list (those responses omit
// Allow-Origin so the browser rejects them).
func (h *Handler) applyCORS(w http.ResponseWriter, r *http.Request) bool {
	if h.cors.off {
		return false
	}
	origin := r.Header.Get("Origin")
	allow := "*"
	if !h.cors.any {
		if _, ok := h.cors.allow[origin]; origin == "" || !ok {
			return true
		}
		allow = origin
		w.Header().Add("Vary", "Origin")
	}
	w.Header().Set("Access-Control-Allow-Origin", allow)
	w.Header().Set("Access-Control-Expose-Headers", corsExpose)
	if r.Method == http.MethodOptions {
		reqHeaders := r.Header.Get("Access-Control-Request-Headers")
		if strings.TrimSpace(reqHeaders) == "" {
			reqHeaders = corsAllowHeaders
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, PUT, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", reqHeaders)
		w.Header().Set("Access-Control-Max-Age", "86400")
	}
	return true
}
