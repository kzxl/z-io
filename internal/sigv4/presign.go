package sigv4

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// MaxPresign is the longest query-auth lifetime S3 allows.
const MaxPresign = 7 * 24 * time.Hour

// Presign adds query SigV4 parameters to r. The body is not signed
// (UNSIGNED-PAYLOAD). Only the host header is signed. expires is truncated
// to seconds and must be in [1s, MaxPresign].
func Presign(r *http.Request, cred Credentials, expires time.Duration, now time.Time) error {
	if r == nil || r.URL == nil {
		return &AuthError{Code: "AuthorizationQueryParametersError", Msg: "missing request"}
	}
	if cred.Service == "" {
		cred.Service = "s3"
	}
	if cred.Region == "" {
		return &AuthError{Code: "AuthorizationQueryParametersError", Msg: "region is required"}
	}
	sec := int64(expires / time.Second)
	if sec < 1 || time.Duration(sec)*time.Second > MaxPresign {
		return &AuthError{Code: "AuthorizationQueryParametersError", Msg: "X-Amz-Expires is out of range"}
	}
	if r.Host == "" {
		r.Host = r.URL.Host
	}
	amz := now.UTC().Format("20060102T150405Z")
	scope := amz[:8] + "/" + cred.Region + "/" + cred.Service + "/" + terminator
	q := r.URL.Query()
	q.Set("X-Amz-Algorithm", algorithm)
	q.Set("X-Amz-Credential", cred.AccessKey+"/"+scope)
	q.Set("X-Amz-Date", amz)
	q.Set("X-Amz-Expires", strconv.FormatInt(sec, 10))
	q.Set("X-Amz-SignedHeaders", "host")
	q.Del("X-Amz-Signature")
	r.URL.RawQuery = q.Encode()
	r.Header.Del("Authorization")

	signed := []string{"host"}
	canon := canonicalRequest(r, signed, UnsignedPayload)
	sig := hmacSHA256(signingKey(cred.SecretKey, amz[:8], cred.Region, cred.Service), stringToSign(amz, scope, canon))
	q.Set("X-Amz-Signature", hexEncode(sig))
	r.URL.RawQuery = q.Encode()
	return nil
}

func (v *Verifier) verifyPresign(r *http.Request, now time.Time) (AuthResult, error) {
	q := r.URL.Query()
	if q.Get("X-Amz-Algorithm") != algorithm {
		return AuthResult{}, &AuthError{Code: "AuthorizationQueryParametersError", Msg: "X-Amz-Algorithm is missing or invalid"}
	}
	access, date, region, service, err := parseCredential(q.Get("X-Amz-Credential"))
	if err != nil {
		return AuthResult{}, &AuthError{Code: "AuthorizationQueryParametersError", Msg: "X-Amz-Credential is malformed"}
	}
	amz := q.Get("X-Amz-Date")
	ts, perr := time.Parse("20060102T150405Z", amz)
	if perr != nil || len(amz) < 8 {
		return AuthResult{}, &AuthError{Code: "AuthorizationQueryParametersError", Msg: "X-Amz-Date is missing or invalid"}
	}
	expRaw := q.Get("X-Amz-Expires")
	expSec, eerr := strconv.ParseInt(expRaw, 10, 64)
	if eerr != nil || expSec < 1 || expSec > int64(MaxPresign/time.Second) || strconv.FormatInt(expSec, 10) != expRaw {
		return AuthResult{}, &AuthError{Code: "AuthorizationQueryParametersError", Msg: "X-Amz-Expires is missing or invalid"}
	}
	signed := splitSignedHeaders(q.Get("X-Amz-SignedHeaders"))
	if len(signed) == 0 || !contains(signed, "host") {
		return AuthResult{}, &AuthError{Code: "AuthorizationQueryParametersError", Msg: "X-Amz-SignedHeaders must include host"}
	}
	sigHex := q.Get("X-Amz-Signature")
	if sigHex == "" {
		return AuthResult{}, &AuthError{Code: "AuthorizationQueryParametersError", Msg: "X-Amz-Signature is missing"}
	}
	if ts.After(now.Add(MaxSkew)) {
		return AuthResult{}, &AuthError{Code: "RequestTimeTooSkewed", Msg: "the difference between the request time and the server time is too large"}
	}
	if now.After(ts.Add(time.Duration(expSec) * time.Second)) {
		return AuthResult{}, &AuthError{Code: "AccessDenied", Msg: "Request has expired"}
	}
	if date != amz[:8] || service != v.cred.Service {
		return AuthResult{}, &AuthError{Code: "SignatureDoesNotMatch", Msg: "credential scope does not match the request"}
	}
	if region != v.cred.Region {
		return AuthResult{}, &AuthError{Code: "AuthorizationHeaderMalformed", Msg: "the authorization region does not match the server"}
	}
	payload := presignPayload(r, q, signed)
	canon := canonicalRequest(r, signed, payload)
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
		Signature:   hexEncode(want),
		AmzDate:     amz,
		ScopeDate:   date,
		Region:      region,
		Service:     service,
		PayloadHash: payload,
	}, nil
}

func presignPayload(r *http.Request, q url.Values, signed []string) string {
	if h := q.Get("X-Amz-Content-Sha256"); h != "" {
		return h
	}
	if contains(signed, "x-amz-content-sha256") {
		if h := r.Header.Get("X-Amz-Content-Sha256"); h != "" {
			return h
		}
	}
	return UnsignedPayload
}

func parseCredential(c string) (access, date, region, service string, err error) {
	segs := strings.Split(c, "/")
	if len(segs) != 5 || segs[0] == "" || segs[1] == "" || segs[2] == "" || segs[3] == "" || segs[4] != terminator {
		return "", "", "", "", errCredential
	}
	return segs[0], segs[1], segs[2], segs[3], nil
}

func splitSignedHeaders(raw string) []string {
	if raw == "" {
		return nil
	}
	var signed []string
	for _, s := range strings.Split(raw, ";") {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			return nil
		}
		signed = append(signed, s)
	}
	return signed
}

func hexEncode(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = hexdigits[c>>4]
		out[i*2+1] = hexdigits[c&0x0F]
	}
	return string(out)
}

var errCredential = errString("credential")

type errString string

func (e errString) Error() string { return string(e) }
