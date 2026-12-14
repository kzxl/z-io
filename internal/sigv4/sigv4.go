// Package sigv4 signs and verifies Signature Version 4 Authorization headers
// used by S3-compatible APIs.
//
// Payload hashing is the caller's job. UNSIGNED-PAYLOAD is accepted so a server
// can stream an object body without buffering it to compute SHA-256 first.
// Signature bytes are compared in constant time.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	// EmptyPayloadHash is SHA-256 of the empty payload.
	EmptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	// UnsignedPayload is the S3 payload hash used when the body is not signed.
	UnsignedPayload = "UNSIGNED-PAYLOAD"
	// MaxSkew is the allowed clock difference for X-Amz-Date.
	MaxSkew = 15 * time.Minute

	algorithm  = "AWS4-HMAC-SHA256"
	terminator = "aws4_request"
)

// Credentials is the single static key pair z-io accepts.
type Credentials struct {
	AccessKey string
	SecretKey string
	Region    string
	Service   string
}

// AuthError is a SigV4 failure with an S3 error code.
type AuthError struct {
	Code string
	Msg  string
}

func (e *AuthError) Error() string { return e.Msg }

// Sign writes X-Amz-Date, X-Amz-Content-Sha256 and Authorization.
// payloadHash is a hex SHA-256 or UnsignedPayload. The body is not read.
func Sign(r *http.Request, cred Credentials, payloadHash string, now time.Time) error {
	if r == nil || r.URL == nil {
		return errors.New("sigv4: nil request")
	}
	if cred.Service == "" {
		cred.Service = "s3"
	}
	if payloadHash == "" {
		payloadHash = EmptyPayloadHash
	}
	if r.Host == "" && r.URL != nil {
		r.Host = r.URL.Host
	}
	amz := now.UTC().Format("20060102T150405Z")
	r.Header.Set("X-Amz-Date", amz)
	r.Header.Set("X-Amz-Content-Sha256", payloadHash)

	signed := headersToSign(r)
	canon := canonicalRequest(r, signed, payloadHash)
	scopeDate := amz[:8]
	scope := scopeDate + "/" + cred.Region + "/" + cred.Service + "/" + terminator
	sig := hex.EncodeToString(hmacSHA256(signingKey(cred.SecretKey, scopeDate, cred.Region, cred.Service), stringToSign(amz, scope, canon)))
	r.Header.Set("Authorization", algorithm+" Credential="+cred.AccessKey+"/"+scope+
		", SignedHeaders="+strings.Join(signed, ";")+
		", Signature="+sig)
	return nil
}

// Verifier checks Authorization against one access key.
type Verifier struct {
	cred Credentials
}

// NewVerifier returns a verifier. Service defaults to s3.
func NewVerifier(cred Credentials) *Verifier {
	if cred.Service == "" {
		cred.Service = "s3"
	}
	return &Verifier{cred: cred}
}

// AuthResult is a successful header or query authentication.
// Signature is lowercase hex and is the seed for aws-chunked chunk signatures.
type AuthResult struct {
	AccessKey   string
	Signature   string
	AmzDate     string
	ScopeDate   string
	Region      string
	Service     string
	PayloadHash string
}

// Verify checks header or query SigV4. It does not read the body.
// now is injectable so tests can cover clock skew without sleeping.
func (v *Verifier) Verify(r *http.Request, now time.Time) error {
	_, err := v.Authenticate(r, now)
	return err
}

// Authenticate checks header or query SigV4 and returns the signing context.
func (v *Verifier) Authenticate(r *http.Request, now time.Time) (AuthResult, error) {
	if r == nil || r.URL == nil {
		return AuthResult{}, &AuthError{Code: "AccessDenied", Msg: "missing request"}
	}
	if r.Header.Get("Authorization") != "" {
		return v.verifyHeader(r, now)
	}
	q := r.URL.Query()
	if q.Get("X-Amz-Algorithm") != "" || q.Get("X-Amz-Credential") != "" || q.Get("X-Amz-Signature") != "" {
		return v.verifyPresign(r, now)
	}
	return AuthResult{}, &AuthError{Code: "AccessDenied", Msg: "Authorization header is required"}
}

func (v *Verifier) verifyHeader(r *http.Request, now time.Time) (AuthResult, error) {
	access, date, region, service, signed, sigHex, err := parseAuthorization(r.Header.Get("Authorization"))
	if err != nil {
		return AuthResult{}, &AuthError{Code: "SignatureDoesNotMatch", Msg: "Authorization header is malformed"}
	}
	amz := r.Header.Get("X-Amz-Date")
	ts, perr := time.Parse("20060102T150405Z", amz)
	if perr != nil {
		return AuthResult{}, &AuthError{Code: "AccessDenied", Msg: "X-Amz-Date is missing or invalid"}
	}
	if !contains(signed, "host") || !contains(signed, "x-amz-date") || !contains(signed, "x-amz-content-sha256") {
		return AuthResult{}, &AuthError{Code: "AccessDenied", Msg: "signed headers must include host, x-amz-date and x-amz-content-sha256"}
	}
	delta := now.UTC().Sub(ts)
	if delta < 0 {
		delta = -delta
	}
	if delta > MaxSkew {
		return AuthResult{}, &AuthError{Code: "RequestTimeTooSkewed", Msg: "the difference between the request time and the server time is too large"}
	}
	if date != amz[:8] || service != v.cred.Service {
		return AuthResult{}, &AuthError{Code: "SignatureDoesNotMatch", Msg: "credential scope does not match the request"}
	}
	if region != v.cred.Region {
		return AuthResult{}, &AuthError{Code: "AuthorizationHeaderMalformed", Msg: "the authorization region does not match the server"}
	}

	payloadHash := r.Header.Get("X-Amz-Content-Sha256")
	canon := canonicalRequest(r, signed, payloadHash)
	scope := date + "/" + region + "/" + service + "/" + terminator
	want := hmacSHA256(signingKey(v.cred.SecretKey, date, region, service), stringToSign(amz, scope, canon))
	if !sigMatch(access, v.cred.AccessKey, sigHex, want) {
		if !constTimeString(access, v.cred.AccessKey) {
			return AuthResult{}, &AuthError{Code: "InvalidAccessKeyId", Msg: "the access key id does not match"}
		}
		return AuthResult{}, &AuthError{Code: "SignatureDoesNotMatch", Msg: "the request signature does not match"}
	}
	return AuthResult{
		AccessKey:   access,
		Signature:   hex.EncodeToString(want),
		AmzDate:     amz,
		ScopeDate:   date,
		Region:      region,
		Service:     service,
		PayloadHash: payloadHash,
	}, nil
}

func sigMatch(access, wantAccess, sigHex string, want []byte) bool {
	got, decErr := hex.DecodeString(sigHex)
	keyOK := constTimeString(access, wantAccess)
	sigOK := false
	if decErr == nil {
		sigOK = constTimeBytes(got, want)
	} else {
		constTimeBytes(want, want)
	}
	return keyOK && sigOK
}

func headersToSign(r *http.Request) []string {
	set := map[string]struct{}{"host": {}}
	for k := range r.Header {
		lk := strings.ToLower(k)
		if lk == "authorization" {
			continue
		}
		if lk == "content-type" || lk == "content-md5" || lk == "if-match" || lk == "if-none-match" || strings.HasPrefix(lk, "x-amz-") {
			set[lk] = struct{}{}
		}
	}
	names := make([]string, 0, len(set))
	for k := range set {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func canonicalRequest(r *http.Request, signed []string, payloadHash string) string {
	var b strings.Builder
	b.WriteString(r.Method)
	b.WriteByte('\n')
	b.WriteString(canonicalURI(r.URL.Path))
	b.WriteByte('\n')
	b.WriteString(canonicalQuery(r.URL))
	b.WriteByte('\n')
	b.WriteString(canonicalHeaders(r, signed))
	b.WriteString(strings.Join(signed, ";"))
	b.WriteByte('\n')
	b.WriteString(payloadHash)
	return b.String()
}

func canonicalURI(p string) string {
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = uriEncode(s, true)
	}
	return strings.Join(segs, "/")
}

func canonicalQuery(u *url.URL) string {
	if u == nil {
		return ""
	}
	q := u.Query()
	if len(q) == 0 {
		return ""
	}
	type pair struct{ k, v string }
	pairs := make([]pair, 0)
	for k, vs := range q {
		// X-Amz-Signature is added after the canonical request is signed.
		if k == "X-Amz-Signature" {
			continue
		}
		ek := uriEncode(k, true)
		for _, v := range vs {
			pairs = append(pairs, pair{ek, uriEncode(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k == pairs[j].k {
			return pairs[i].v < pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

func canonicalHeaders(r *http.Request, signed []string) string {
	var b strings.Builder
	for _, name := range signed {
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(headerValue(r, name))
		b.WriteByte('\n')
	}
	return b.String()
}

func headerValue(r *http.Request, name string) string {
	if name == "host" {
		host := r.Host
		if host == "" {
			host = r.Header.Get("Host")
		}
		return strings.Join(strings.Fields(host), " ")
	}
	vals := r.Header.Values(http.CanonicalHeaderKey(name))
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = strings.Join(strings.Fields(v), " ")
	}
	return strings.Join(parts, ",")
}

func stringToSign(amz, scope, canon string) string {
	sum := sha256.Sum256([]byte(canon))
	return algorithm + "\n" + amz + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
}

func signingKey(secret, date, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), date)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, terminator)
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte(data))
	return m.Sum(nil)
}

func parseAuthorization(h string) (access, date, region, service string, signed []string, signature string, err error) {
	h = strings.TrimSpace(h)
	prefix := algorithm + " "
	if !strings.HasPrefix(h, prefix) {
		return "", "", "", "", nil, "", errors.New("algorithm")
	}
	fields := map[string]string{}
	for _, part := range strings.Split(h[len(prefix):], ",") {
		part = strings.TrimSpace(part)
		k, v, ok := strings.Cut(part, "=")
		if !ok || k == "" {
			return "", "", "", "", nil, "", errors.New("field")
		}
		fields[k] = v
	}
	segs := strings.Split(fields["Credential"], "/")
	if len(segs) != 5 || segs[0] == "" || segs[4] != terminator {
		return "", "", "", "", nil, "", errors.New("credential")
	}
	rawSigned := fields["SignedHeaders"]
	signature = fields["Signature"]
	if rawSigned == "" || signature == "" {
		return "", "", "", "", nil, "", errors.New("signature")
	}
	for _, s := range strings.Split(rawSigned, ";") {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			return "", "", "", "", nil, "", errors.New("signed header")
		}
		signed = append(signed, s)
	}
	return segs[0], segs[1], segs[2], segs[3], signed, signature, nil
}

func uriEncode(s string, encodeSlash bool) string {
	const hexdigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreserved(c) || (c == '/' && !encodeSlash) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexdigits[c>>4])
		b.WriteByte(hexdigits[c&0x0F])
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~'
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func constTimeString(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func constTimeBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}
