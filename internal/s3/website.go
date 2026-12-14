package s3

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/kzxl/z-io/internal/meta"
)

type websiteXML struct {
	XMLName      xml.Name         `xml:"WebsiteConfiguration"`
	Index        *websiteIndex    `xml:"IndexDocument"`
	Error        *websiteError    `xml:"ErrorDocument"`
	RedirectAll  *websiteRedirect `xml:"RedirectAllRequestsTo"`
	RoutingRules *websiteRules    `xml:"RoutingRules"`
}

type websiteIndex struct {
	Suffix string `xml:"Suffix"`
}

type websiteError struct {
	Key string `xml:"Key"`
}

type websiteRedirect struct {
	HostName string `xml:"HostName"`
	Protocol string `xml:"Protocol,omitempty"`
}

type websiteRules struct {
	Rules []websiteRule `xml:"RoutingRule"`
}

type websiteRule struct {
	Condition websiteCond `xml:"Condition"`
	Redirect  websiteHop  `xml:"Redirect"`
}

type websiteCond struct {
	KeyPrefixEquals string `xml:"KeyPrefixEquals"`
}

type websiteHop struct {
	HostName             string  `xml:"HostName,omitempty"`
	Protocol             string  `xml:"Protocol,omitempty"`
	ReplaceKeyPrefixWith *string `xml:"ReplaceKeyPrefixWith,omitempty"`
	ReplaceKeyWith       *string `xml:"ReplaceKeyWith,omitempty"`
	HttpRedirectCode     string  `xml:"HttpRedirectCode,omitempty"`
}

type website struct {
	index    string
	errorKey string
	allHost  string
	allProto string
	rules    []webRule
}

type webRule struct {
	prefix        string
	host          string
	proto         string
	replacePrefix *string
	replaceKey    string
	replaceSet    bool
	code          int
}

func (h *Handler) putBucketWebsite(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.HasBucket(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	raw, err := readConfigBody(w, r, 64<<10)
	if err != nil {
		h.writeConfigErr(w, r, err)
		return
	}
	doc, err := canonicalWebsite(raw)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The website configuration is not valid.")
		return
	}
	if err := h.store.PutWebsite(bucket, doc); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) getBucketWebsite(w http.ResponseWriter, r *http.Request, bucket string) {
	doc, err := h.store.Website(bucket)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeXMLBytes(w, doc)
}

func (h *Handler) deleteBucketWebsite(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.DeleteWebsite(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeXMLBytes(w http.ResponseWriter, doc string) {
	w.Header().Set("Content-Type", "application/xml")
	w.Header().Set("Content-Length", strconv.Itoa(len(doc)))
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, doc)
}

func (h *Handler) writeConfigErr(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errMissingMD5) || errors.Is(err, errBadDigest) || errors.Is(err, errInvalidDigest) {
		h.writeErr(w, r, err)
		return
	}
	h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The configuration could not be read.")
}

// servePublicWebsite applies a stored website configuration to an anonymous
// GET or HEAD with an empty query string when the bucket ACL is public-read.
// Authenticated and presigned requests stay on the REST API.
func (h *Handler) servePublicWebsite(w http.ResponseWriter, r *http.Request, bucket, key string) bool {
	if r.URL.RawQuery != "" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return false
	}
	acl, err := h.store.BucketACL(bucket)
	if err != nil || !meta.PublicRead(acl) {
		return false
	}
	doc, err := h.store.Website(bucket)
	if err != nil {
		return false
	}
	cfg, err := decodeWebsite([]byte(doc))
	if err != nil {
		h.fail(w, r, http.StatusInternalServerError, "InternalError", "The website configuration could not be read.")
		return true
	}
	if cfg.allHost != "" {
		h.writeSiteRedirect(w, r, bucket, key, cfg.allHost, cfg.allProto, http.StatusMovedPermanently, key)
		return true
	}
	for _, rule := range cfg.rules {
		if strings.HasPrefix(key, rule.prefix) {
			newKey := key
			switch {
			case rule.replaceSet:
				newKey = rule.replaceKey
			case rule.replacePrefix != nil:
				newKey = *rule.replacePrefix + key[len(rule.prefix):]
			}
			code := rule.code
			if code == 0 {
				code = http.StatusMovedPermanently
			}
			h.writeSiteRedirect(w, r, bucket, key, rule.host, rule.proto, code, newKey)
			return true
		}
	}
	if key == "" || strings.HasSuffix(key, "/") {
		h.serveIndex(w, r, bucket, key+cfg.index, cfg.errorKey)
		return true
	}
	_, err = h.store.Head(bucket, key)
	if errors.Is(err, meta.ErrNoKey) {
		h.serveErrorDocument(w, r, bucket, cfg.errorKey)
		return true
	}
	if err != nil {
		h.writeErr(w, r, err)
		return true
	}
	return false
}

func (h *Handler) serveIndex(w http.ResponseWriter, r *http.Request, bucket, indexKey, errorKey string) {
	if !meta.ValidKey(indexKey) {
		h.serveErrorDocument(w, r, bucket, errorKey)
		return
	}
	obj, err := h.store.Head(bucket, indexKey)
	if errors.Is(err, meta.ErrNoKey) {
		h.serveErrorDocument(w, r, bucket, errorKey)
		return
	}
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if !meta.PublicRead(obj.ACL) {
		h.fail(w, r, http.StatusForbidden, "AccessDenied", "Authorization header is required.")
		return
	}
	if r.Method == http.MethodHead {
		h.headObject(w, r, bucket, indexKey)
		return
	}
	h.getObject(w, r, bucket, indexKey)
}

func (h *Handler) serveErrorDocument(w http.ResponseWriter, r *http.Request, bucket, errorKey string) {
	if errorKey == "" || !meta.ValidKey(errorKey) {
		h.fail(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
		return
	}
	obj, err := h.store.Head(bucket, errorKey)
	if err != nil || !meta.PublicRead(obj.ACL) {
		h.fail(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
		return
	}
	keyMat, err := h.sseKeyFor(r, obj)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	objectHeaders(w, obj, obj.Size)
	writeSSEHeaders(w.Header(), obj)
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_, reader, err := h.store.Get(bucket, errorKey)
	if err != nil {
		h.fail(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
		return
	}
	reader, err = applyDecrypt(reader, keyMat, obj.SSEIV, 0)
	if err != nil {
		h.fail(w, r, http.StatusInternalServerError, "InternalError", "We encountered an internal error. Please try again.")
		return
	}
	w.WriteHeader(http.StatusNotFound)
	copyFixed(w, reader)
}

func (h *Handler) writeSiteRedirect(w http.ResponseWriter, r *http.Request, bucket, key, host, proto string, code int, newKey string) {
	if proto == "" {
		proto = "http"
		if r.TLS != nil {
			proto = "https"
		}
	}
	var u url.URL
	u.Scheme = proto
	if host != "" {
		u.Host = host
		u.Path = "/" + newKey
	} else {
		u.Host = r.Host
		u.Path = "/" + bucket + "/" + newKey
	}
	w.Header().Set("Location", u.String())
	w.WriteHeader(code)
}

func canonicalWebsite(raw []byte) (string, error) {
	if err := rejectUnknownWebsite(raw); err != nil {
		return "", err
	}
	cfg, err := decodeWebsite(raw)
	if err != nil {
		return "", err
	}
	type outDoc struct {
		XMLName      xml.Name         `xml:"WebsiteConfiguration"`
		Xmlns        string           `xml:"xmlns,attr"`
		Index        *websiteIndex    `xml:"IndexDocument,omitempty"`
		Error        *websiteError    `xml:"ErrorDocument,omitempty"`
		RedirectAll  *websiteRedirect `xml:"RedirectAllRequestsTo,omitempty"`
		RoutingRules *websiteRules    `xml:"RoutingRules,omitempty"`
	}
	doc := outDoc{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/"}
	if cfg.allHost != "" {
		doc.RedirectAll = &websiteRedirect{HostName: cfg.allHost, Protocol: cfg.allProto}
	} else {
		doc.Index = &websiteIndex{Suffix: cfg.index}
		if cfg.errorKey != "" {
			doc.Error = &websiteError{Key: cfg.errorKey}
		}
		if len(cfg.rules) > 0 {
			doc.RoutingRules = &websiteRules{Rules: make([]websiteRule, len(cfg.rules))}
			for i, rule := range cfg.rules {
				hop := websiteHop{HostName: rule.host, Protocol: rule.proto, ReplaceKeyPrefixWith: rule.replacePrefix}
				if rule.replaceSet {
					k := rule.replaceKey
					hop.ReplaceKeyWith = &k
				}
				if rule.code != 0 && rule.code != http.StatusMovedPermanently {
					hop.HttpRedirectCode = strconv.Itoa(rule.code)
				}
				doc.RoutingRules.Rules[i] = websiteRule{
					Condition: websiteCond{KeyPrefixEquals: rule.prefix},
					Redirect:  hop,
				}
			}
		}
	}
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

func decodeWebsite(raw []byte) (website, error) {
	var doc websiteXML
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		if strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "us-ascii") {
			return input, nil
		}
		return nil, io.ErrUnexpectedEOF
	}
	if err := dec.Decode(&doc); err != nil {
		return website{}, err
	}
	cfg := website{}
	hasIndex := doc.Index != nil && strings.TrimSpace(doc.Index.Suffix) != ""
	hasAll := doc.RedirectAll != nil && strings.TrimSpace(doc.RedirectAll.HostName) != ""
	if hasIndex == hasAll {
		return website{}, io.ErrUnexpectedEOF
	}
	if doc.RedirectAll != nil && (doc.Index != nil || doc.Error != nil || doc.RoutingRules != nil) {
		return website{}, io.ErrUnexpectedEOF
	}
	if hasAll {
		host := strings.TrimSpace(doc.RedirectAll.HostName)
		proto := strings.ToLower(strings.TrimSpace(doc.RedirectAll.Protocol))
		if !validHost(host) || (proto != "" && proto != "http" && proto != "https") {
			return website{}, io.ErrUnexpectedEOF
		}
		cfg.allHost = host
		cfg.allProto = proto
		return cfg, nil
	}
	suffix := strings.TrimSpace(doc.Index.Suffix)
	if !validSuffix(suffix) {
		return website{}, io.ErrUnexpectedEOF
	}
	cfg.index = suffix
	if doc.Error != nil {
		key := strings.TrimSpace(doc.Error.Key)
		if key == "" || !meta.ValidKey(key) {
			return website{}, io.ErrUnexpectedEOF
		}
		cfg.errorKey = key
	}
	if doc.RoutingRules != nil {
		if len(doc.RoutingRules.Rules) == 0 || len(doc.RoutingRules.Rules) > 10 {
			return website{}, io.ErrUnexpectedEOF
		}
		for _, rule := range doc.RoutingRules.Rules {
			hop := rule.Redirect
			if hop.ReplaceKeyPrefixWith != nil && hop.ReplaceKeyWith != nil {
				return website{}, io.ErrUnexpectedEOF
			}
			host := strings.TrimSpace(hop.HostName)
			if host != "" && !validHost(host) {
				return website{}, io.ErrUnexpectedEOF
			}
			proto := strings.ToLower(strings.TrimSpace(hop.Protocol))
			if proto != "" && proto != "http" && proto != "https" {
				return website{}, io.ErrUnexpectedEOF
			}
			if host == "" && hop.ReplaceKeyPrefixWith == nil && hop.ReplaceKeyWith == nil {
				return website{}, io.ErrUnexpectedEOF
			}
			code := http.StatusMovedPermanently
			if strings.TrimSpace(hop.HttpRedirectCode) != "" {
				n, err := strconv.Atoi(strings.TrimSpace(hop.HttpRedirectCode))
				if err != nil || (n != 301 && n != 302 && n != 307) {
					return website{}, io.ErrUnexpectedEOF
				}
				code = n
			}
			prefix := rule.Condition.KeyPrefixEquals
			if len(prefix) > 1024 || strings.ContainsRune(prefix, 0) {
				return website{}, io.ErrUnexpectedEOF
			}
			wr := webRule{prefix: prefix, host: host, proto: proto, code: code, replacePrefix: hop.ReplaceKeyPrefixWith}
			if hop.ReplaceKeyWith != nil {
				if !meta.ValidKey(*hop.ReplaceKeyWith) && *hop.ReplaceKeyWith != "" {
					return website{}, io.ErrUnexpectedEOF
				}
				wr.replaceSet = true
				wr.replaceKey = *hop.ReplaceKeyWith
			}
			if wr.replacePrefix != nil && len(*wr.replacePrefix) > 1024 {
				return website{}, io.ErrUnexpectedEOF
			}
			cfg.rules = append(cfg.rules, wr)
		}
	}
	return cfg, nil
}

func validSuffix(s string) bool {
	if s == "" || len(s) > 255 || strings.Contains(s, "/") || strings.Contains(s, "\\") || strings.ContainsRune(s, 0) {
		return false
	}
	return strings.TrimSpace(s) == s
}

func validHost(host string) bool {
	if host == "" || len(host) > 255 || strings.Contains(host, "://") || strings.ContainsAny(host, " /\\") {
		return false
	}
	return true
}

func rejectUnknownWebsite(raw []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		if strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "us-ascii") {
			return input, nil
		}
		return nil, io.ErrUnexpectedEOF
	}
	allowed := map[string]struct{}{
		"WebsiteConfiguration":  {},
		"IndexDocument":         {},
		"Suffix":                {},
		"ErrorDocument":         {},
		"Key":                   {},
		"RedirectAllRequestsTo": {},
		"HostName":              {},
		"Protocol":              {},
		"RoutingRules":          {},
		"RoutingRule":           {},
		"Condition":             {},
		"KeyPrefixEquals":       {},
		"Redirect":              {},
		"ReplaceKeyPrefixWith":  {},
		"ReplaceKeyWith":        {},
		"HttpRedirectCode":      {},
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if _, ok := allowed[se.Name.Local]; !ok {
			return io.ErrUnexpectedEOF
		}
	}
}
