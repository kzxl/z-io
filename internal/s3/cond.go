package s3

import (
	"net/http"
	"strings"

	"github.com/kzxl/z-io/internal/meta"
)

func conditionalGET(etag string, hdr http.Header) int {
	if m := hdr.Get("If-Match"); m != "" && !etagListed(m, etag) {
		return http.StatusPreconditionFailed
	}
	if m := hdr.Get("If-None-Match"); m != "" && etagListed(m, etag) {
		return http.StatusNotModified
	}
	return 0
}

func conditionalPUT(exists bool, etag string, hdr http.Header) int {
	if m := hdr.Get("If-Match"); m != "" {
		if !exists || !etagListed(m, etag) {
			return http.StatusPreconditionFailed
		}
	}
	if m := hdr.Get("If-None-Match"); m != "" && exists && etagListed(m, etag) {
		return http.StatusPreconditionFailed
	}
	return 0
}

func (h *Handler) allowPut(w http.ResponseWriter, r *http.Request, bucket, key string) bool {
	if r.Header.Get("If-Match") == "" && r.Header.Get("If-None-Match") == "" {
		return true
	}
	obj, err := h.store.Head(bucket, key)
	if err != nil && !errorsIsNoKey(err) {
		h.writeErr(w, r, err)
		return false
	}
	if conditionalPUT(err == nil, obj.ETag, r.Header) == http.StatusPreconditionFailed {
		h.fail(w, r, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the preconditions you specified did not hold.")
		return false
	}
	return true
}

func errorsIsNoKey(err error) bool {
	return err == meta.ErrNoKey
}

func (h *Handler) writeNotModified(w http.ResponseWriter, obj meta.Object) {
	w.Header().Set("ETag", quoteETag(obj.ETag))
	w.Header().Set("Last-Modified", obj.ModTime.UTC().Format(http.TimeFormat))
	w.WriteHeader(http.StatusNotModified)
}

// etagListed reports whether header matches etag. "*" matches any current ETag.
// Header values may be a comma-separated list and may use a weak W/ prefix.
func etagListed(header, etag string) bool {
	header = strings.TrimSpace(header)
	if header == "*" {
		return true
	}
	want := normalizeETag(etag)
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if len(part) >= 2 && (part[0] == 'W' || part[0] == 'w') && part[1] == '/' {
			part = strings.TrimSpace(part[2:])
		}
		if part == "*" || normalizeETag(part) == want {
			return true
		}
	}
	return false
}
