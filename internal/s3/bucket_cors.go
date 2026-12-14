package s3

import (
	"bytes"
	"crypto/md5"
	"encoding/xml"
	"io"
	"net/http"
	"strconv"
	"strings"
)

type corsConfiguration struct {
	XMLName xml.Name   `xml:"CORSConfiguration"`
	Xmlns   string     `xml:"xmlns,attr,omitempty"`
	Rules   []corsRule `xml:"CORSRule"`
}

type corsRule struct {
	ID             string   `xml:"ID,omitempty"`
	AllowedOrigins []string `xml:"AllowedOrigin"`
	AllowedMethods []string `xml:"AllowedMethod"`
	AllowedHeaders []string `xml:"AllowedHeader,omitempty"`
	ExposeHeaders  []string `xml:"ExposeHeader,omitempty"`
	MaxAgeSeconds  *int     `xml:"MaxAgeSeconds,omitempty"`
}

func (h *Handler) putBucketCORS(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.HasBucket(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The CORS configuration is too large.")
		return
	}
	if _, present := normalizeMD5(r.Header.Get("Content-Md5")); !present {
		h.writeErr(w, r, errMissingMD5)
		return
	}
	sum := md5.Sum(raw)
	if err := checkMD5(r.Header.Get("Content-Md5"), sum[:]); err != nil {
		h.writeErr(w, r, err)
		return
	}
	doc, err := canonicalCORS(raw)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "MalformedXML", "The CORS configuration is not valid.")
		return
	}
	if err := h.store.PutCORS(bucket, doc); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) getBucketCORS(w http.ResponseWriter, r *http.Request, bucket string) {
	doc, err := h.store.GetCORS(bucket)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	w.Header().Set("Content-Length", strconv.Itoa(len(doc)))
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, doc)
}

func (h *Handler) deleteBucketCORS(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.DeleteCORS(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func canonicalCORS(raw []byte) (string, error) {
	var doc corsConfiguration
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		if strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "us-ascii") {
			return input, nil
		}
		return nil, io.ErrUnexpectedEOF
	}
	if err := dec.Decode(&doc); err != nil {
		return "", err
	}
	if err := validateCORS(&doc); err != nil {
		return "", err
	}
	doc.XMLName = xml.Name{Local: "CORSConfiguration"}
	doc.Xmlns = "http://s3.amazonaws.com/doc/2006-03-01/"
	var b bytes.Buffer
	b.WriteString(xml.Header)
	enc := xml.NewEncoder(&b)
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	if b.Len() > 65535 {
		return "", io.ErrShortWrite
	}
	return b.String(), nil
}

func validateCORS(doc *corsConfiguration) error {
	if len(doc.Rules) == 0 || len(doc.Rules) > 100 {
		return io.ErrUnexpectedEOF
	}
	for i := range doc.Rules {
		rule := &doc.Rules[i]
		if len(rule.AllowedOrigins) == 0 || len(rule.AllowedOrigins) > 100 {
			return io.ErrUnexpectedEOF
		}
		if len(rule.AllowedMethods) == 0 || len(rule.AllowedMethods) > 5 {
			return io.ErrUnexpectedEOF
		}
		seenMethod := map[string]struct{}{}
		for j, m := range rule.AllowedMethods {
			m = strings.ToUpper(strings.TrimSpace(m))
			switch m {
			case http.MethodGet, http.MethodPut, http.MethodPost, http.MethodDelete, http.MethodHead:
			default:
				return io.ErrUnexpectedEOF
			}
			if _, ok := seenMethod[m]; ok {
				return io.ErrUnexpectedEOF
			}
			seenMethod[m] = struct{}{}
			rule.AllowedMethods[j] = m
		}
		for j, origin := range rule.AllowedOrigins {
			origin = strings.TrimSpace(origin)
			if origin == "" || strings.Count(origin, "*") > 1 || len(origin) > 1024 {
				return io.ErrUnexpectedEOF
			}
			rule.AllowedOrigins[j] = origin
		}
		if len(rule.AllowedHeaders) > 100 || len(rule.ExposeHeaders) > 100 {
			return io.ErrUnexpectedEOF
		}
		for j, hdr := range rule.AllowedHeaders {
			hdr = strings.TrimSpace(hdr)
			if hdr == "" || strings.Count(hdr, "*") > 1 || len(hdr) > 1024 {
				return io.ErrUnexpectedEOF
			}
			rule.AllowedHeaders[j] = hdr
		}
		for j, hdr := range rule.ExposeHeaders {
			hdr = strings.TrimSpace(hdr)
			if hdr == "" || strings.Contains(hdr, "*") || len(hdr) > 1024 {
				return io.ErrUnexpectedEOF
			}
			rule.ExposeHeaders[j] = hdr
		}
		if rule.MaxAgeSeconds != nil && (*rule.MaxAgeSeconds < 0 || *rule.MaxAgeSeconds > 86400*365) {
			return io.ErrUnexpectedEOF
		}
		rule.ID = strings.TrimSpace(rule.ID)
		if len(rule.ID) > 255 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

func applyBucketCORS(w http.ResponseWriter, r *http.Request, doc string) {
	var cfg corsConfiguration
	if err := xml.Unmarshal([]byte(doc), &cfg); err != nil {
		return
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return
	}
	method := r.Method
	var reqHeaders []string
	if r.Method == http.MethodOptions {
		method = strings.ToUpper(strings.TrimSpace(r.Header.Get("Access-Control-Request-Method")))
		if method == "" {
			return
		}
		reqHeaders = splitCSV(r.Header.Get("Access-Control-Request-Headers"))
	}
	rule, pattern, ok := matchCORS(cfg.Rules, origin, method, reqHeaders)
	if !ok {
		return
	}
	if pattern == "*" {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	} else {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Add("Vary", "Origin")
	}
	if len(rule.ExposeHeaders) > 0 {
		w.Header().Set("Access-Control-Expose-Headers", strings.Join(rule.ExposeHeaders, ","))
	}
	if r.Method != http.MethodOptions {
		return
	}
	w.Header().Set("Access-Control-Allow-Methods", strings.Join(rule.AllowedMethods, ","))
	if len(reqHeaders) > 0 {
		w.Header().Set("Access-Control-Allow-Headers", strings.Join(reqHeaders, ","))
	} else if len(rule.AllowedHeaders) > 0 {
		w.Header().Set("Access-Control-Allow-Headers", strings.Join(rule.AllowedHeaders, ","))
	}
	if rule.MaxAgeSeconds != nil {
		w.Header().Set("Access-Control-Max-Age", strconv.Itoa(*rule.MaxAgeSeconds))
	}
	w.Header().Add("Vary", "Access-Control-Request-Method")
	w.Header().Add("Vary", "Access-Control-Request-Headers")
}

func matchCORS(rules []corsRule, origin, method string, reqHeaders []string) (corsRule, string, bool) {
	method = strings.ToUpper(method)
	for _, rule := range rules {
		if !containsFold(rule.AllowedMethods, method) {
			continue
		}
		pattern, ok := matchingOrigin(rule.AllowedOrigins, origin)
		if !ok {
			continue
		}
		if !headersAllowed(rule.AllowedHeaders, reqHeaders) {
			continue
		}
		return rule, pattern, true
	}
	return corsRule{}, "", false
}

func matchingOrigin(patterns []string, origin string) (string, bool) {
	for _, pattern := range patterns {
		if wildcardMatch(pattern, origin) {
			return pattern, true
		}
	}
	return "", false
}

func headersAllowed(patterns, names []string) bool {
	if len(names) == 0 {
		return true
	}
	if len(patterns) == 0 {
		return false
	}
	for _, name := range names {
		ok := false
		for _, pattern := range patterns {
			if wildcardMatch(strings.ToLower(pattern), strings.ToLower(name)) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func wildcardMatch(pattern, value string) bool {
	if pattern == "*" {
		return value != ""
	}
	if pattern == value {
		return true
	}
	star := strings.IndexByte(pattern, '*')
	if star < 0 || strings.IndexByte(pattern[star+1:], '*') >= 0 {
		return false
	}
	prefix, suffix := pattern[:star], pattern[star+1:]
	if len(value) < len(prefix)+len(suffix) {
		return false
	}
	return strings.HasPrefix(value, prefix) && strings.HasSuffix(value, suffix)
}

func containsFold(list []string, want string) bool {
	for _, item := range list {
		if strings.EqualFold(item, want) {
			return true
		}
	}
	return false
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
