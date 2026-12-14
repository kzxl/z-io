package sigv4

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCanonicalRequestMatchesAWSExample(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://examplebucket.s3.amazonaws.com/test.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "examplebucket.s3.amazonaws.com"
	req.Header.Set("Range", "bytes=0-9")
	req.Header.Set("X-Amz-Content-Sha256", EmptyPayloadHash)
	req.Header.Set("X-Amz-Date", "20130524T000000Z")
	signed := []string{"host", "range", "x-amz-content-sha256", "x-amz-date"}
	got := canonicalRequest(req, signed, EmptyPayloadHash)
	want := "GET\n/test.txt\n\n" +
		"host:examplebucket.s3.amazonaws.com\n" +
		"range:bytes=0-9\n" +
		"x-amz-content-sha256:" + EmptyPayloadHash + "\n" +
		"x-amz-date:20130524T000000Z\n" +
		"host;range;x-amz-content-sha256;x-amz-date\n" +
		EmptyPayloadHash
	if got != want {
		t.Fatalf("canonical request\n got: %q\nwant: %q", got, want)
	}
	amz := "20130524T000000Z"
	scope := "20130524/us-east-1/s3/aws4_request"
	sts := stringToSign(amz, scope, got)
	sig := hmacSHA256(signingKey("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "20130524", "us-east-1", "s3"), sts)
	gotSig := hexEncode(sig)
	const wantSig = "845e44852fc05af703160239b470452fabba7f0ba26cabcee3e68e5770ff0ded"
	if gotSig != wantSig {
		t.Fatalf("signature %s", gotSig)
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	cred := Credentials{AccessKey: "AKIATEST", SecretKey: "secret", Region: "us-east-1"}
	now := time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)
	req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:9000/bkt/my%20file.txt?partNumber=1&uploadId=abc", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/plain")
	if err := Sign(req, cred, UnsignedPayload, now); err != nil {
		t.Fatal(err)
	}
	if err := NewVerifier(cred).Verify(req, now); err != nil {
		t.Fatal(err)
	}

	req.Header.Set("X-Amz-Date", now.Add(MaxSkew).UTC().Format("20060102T150405Z"))
	// Date is signed, so changing it must fail closed rather than look like skew only.
	if err := NewVerifier(cred).Verify(req, now); err == nil {
		t.Fatal("tampered date accepted")
	}
}

func TestVerifyRejects(t *testing.T) {
	cred := Credentials{AccessKey: "AKIATEST", SecretKey: "secret", Region: "us-east-1"}
	now := time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)
	signed := func() *http.Request {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:9000/bkt/key", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := Sign(req, cred, EmptyPayloadHash, now); err != nil {
			t.Fatal(err)
		}
		return req
	}

	if err := NewVerifier(cred).Verify(signed(), now.Add(MaxSkew)); err != nil {
		t.Fatalf("edge skew: %v", err)
	}
	if err := NewVerifier(cred).Verify(signed(), now.Add(-MaxSkew)); err != nil {
		t.Fatalf("edge skew past: %v", err)
	}

	err := NewVerifier(cred).Verify(signed(), now.Add(MaxSkew+time.Second))
	assertCode(t, err, "RequestTimeTooSkewed")

	badKey := cred
	badKey.SecretKey = "other"
	req := signed()
	if err := Sign(req, badKey, EmptyPayloadHash, now); err != nil {
		t.Fatal(err)
	}
	// Re-sign replaced the header with the wrong secret but the same access key.
	assertCode(t, NewVerifier(cred).Verify(req, now), "SignatureDoesNotMatch")

	req = signed()
	req.URL.Path = "/bkt/other"
	assertCode(t, NewVerifier(cred).Verify(req, now), "SignatureDoesNotMatch")

	req = signed()
	auth := req.Header.Get("Authorization")
	req.Header.Set("Authorization", strings.Replace(auth, "AKIATEST", "AKIADIFFERENT", 1))
	assertCode(t, NewVerifier(cred).Verify(req, now), "InvalidAccessKeyId")

	otherRegion := cred
	otherRegion.Region = "eu-west-1"
	req = signed()
	if err := Sign(req, otherRegion, EmptyPayloadHash, now); err != nil {
		t.Fatal(err)
	}
	assertCode(t, NewVerifier(cred).Verify(req, now), "AuthorizationHeaderMalformed")

	req = signed()
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=bad, Signature=abcd")
	assertCode(t, NewVerifier(cred).Verify(req, now), "SignatureDoesNotMatch")

	req = signed()
	req.Header.Del("Authorization")
	assertCode(t, NewVerifier(cred).Verify(req, now), "AccessDenied")

	req = signed()
	auth = req.Header.Get("Authorization")
	req.Header.Set("Authorization", strings.Replace(auth, "Signature=", "Signature=zzzz", 1))
	if err := NewVerifier(cred).Verify(req, now); err == nil {
		t.Fatal("bad signature hex accepted")
	}
}

func TestQueryCanonicalOrder(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1/bkt/k?uploadId=abc&partNumber=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := canonicalQuery(req.URL)
	want := "partNumber=1&uploadId=abc"
	if got != want {
		t.Fatalf("query %q", got)
	}
	p := canonicalURI("/bkt/my file")
	if p != "/bkt/my%20file" {
		t.Fatalf("path %s", p)
	}
}

func TestPresignCanonicalAndLifetime(t *testing.T) {
	cred := Credentials{
		AccessKey: "AKIAIOSFODNN7EXAMPLE",
		SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		Region:    "us-east-1",
		Service:   "s3",
	}
	now := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	req, err := http.NewRequest(http.MethodGet, "http://examplebucket.s3.amazonaws.com/test.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "examplebucket.s3.amazonaws.com"
	if err := Presign(req, cred, 86400*time.Second, now); err != nil {
		t.Fatal(err)
	}
	if err := NewVerifier(cred).Verify(req, now); err != nil {
		t.Fatal(err)
	}
	q := req.URL.Query()
	q.Del("X-Amz-Signature")
	req.URL.RawQuery = q.Encode()
	got := canonicalRequest(req, []string{"host"}, UnsignedPayload)
	want := "GET\n/test.txt\n" +
		"X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\n" +
		"host:examplebucket.s3.amazonaws.com\n" +
		"host\n" +
		UnsignedPayload
	if got != want {
		t.Fatalf("canonical\n got %q\nwant %q", got, want)
	}

	if err := Presign(req, cred, time.Minute, now); err != nil {
		t.Fatal(err)
	}
	if err := NewVerifier(cred).Verify(req, now.Add(time.Minute)); err != nil {
		t.Fatalf("boundary: %v", err)
	}
	assertCode(t, NewVerifier(cred).Verify(req, now.Add(time.Minute+time.Second)), "AccessDenied")

	if err := Presign(req, cred, time.Hour, now); err != nil {
		t.Fatal(err)
	}
	q = req.URL.Query()
	sig := q.Get("X-Amz-Signature")
	flip := byte('0')
	if sig[len(sig)-1] == '0' {
		flip = '1'
	}
	q.Set("X-Amz-Signature", sig[:len(sig)-1]+string(flip))
	req.URL.RawQuery = q.Encode()
	assertCode(t, NewVerifier(cred).Verify(req, now), "SignatureDoesNotMatch")

	future := now.Add(MaxSkew + time.Minute)
	if err := Presign(req, cred, time.Hour, future); err != nil {
		t.Fatal(err)
	}
	assertCode(t, NewVerifier(cred).Verify(req, now), "RequestTimeTooSkewed")
}

func assertCode(t *testing.T, err error, code string) {
	t.Helper()
	ae, ok := err.(*AuthError)
	if !ok || ae.Code != code {
		t.Fatalf("got %v want code %s", err, code)
	}
}
