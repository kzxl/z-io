package sigv4

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestChunkReaderRoundTrip(t *testing.T) {
	cred := Credentials{AccessKey: "AKIATEST", SecretKey: "secret-key", Region: "us-east-1", Service: "s3"}
	now := time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)
	parts := [][]byte{[]byte("hello"), []byte(" world"), bytes.Repeat([]byte("x"), 300<<10)}
	var decoded int
	for _, p := range parts {
		decoded += len(p)
	}
	req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:9000/bkt/k", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(decoded))
	if err := Sign(req, cred, StreamingPayload, now); err != nil {
		t.Fatal(err)
	}
	auth, err := NewVerifier(cred).Authenticate(req, now)
	if err != nil {
		t.Fatal(err)
	}
	body := signedChunks(cred.SecretKey, auth, parts)
	got, err := io.ReadAll(NewVerifier(cred).OpenChunk(bytes.NewReader(body), ChunkSigned, auth, int64(decoded), nil))
	if err != nil {
		t.Fatal(err)
	}
	var want []byte
	for _, p := range parts {
		want = append(want, p...)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("decoded %d want %d", len(got), len(want))
	}

	bad := append([]byte(nil), body...)
	sig := auth.Signature
	// Flip a chunk signature byte that is not the request seed printed elsewhere.
	idx := bytes.Index(bad, []byte(";chunk-signature="))
	if idx < 0 {
		t.Fatal("no chunk signature")
	}
	pos := idx + len(";chunk-signature=") + 63
	if bad[pos] == 'a' {
		bad[pos] = 'b'
	} else {
		bad[pos] = 'a'
	}
	_, err = io.ReadAll(NewVerifier(cred).OpenChunk(bytes.NewReader(bad), ChunkSigned, auth, int64(decoded), nil))
	if !errors.Is(err, ErrChunkSig) {
		t.Fatalf("bad chunk sig: %v", err)
	}
	if sig == "" {
		t.Fatal("empty seed")
	}

	ureq, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:9000/bkt/k", nil)
	if err != nil {
		t.Fatal(err)
	}
	ureq.Header.Set("X-Amz-Decoded-Content-Length", "11")
	if err := Sign(ureq, cred, StreamingUnsignedTrailer, now); err != nil {
		t.Fatal(err)
	}
	uauth, err := NewVerifier(cred).Authenticate(ureq, now)
	if err != nil {
		t.Fatal(err)
	}
	raw := unsignedChunks([][]byte{[]byte("hello"), []byte(" world")}, "x-amz-checksum-crc32:AAAAAA==")
	cr := NewVerifier(cred).OpenChunk(bytes.NewReader(raw), ChunkUnsigned, uauth, 11, nil)
	got, err = io.ReadAll(cr)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello world" {
		t.Fatalf("unsigned %q", got)
	}
	if Trailers(cr)["x-amz-checksum-crc32"] != "AAAAAA==" {
		t.Fatalf("trailers %+v", Trailers(cr))
	}
}

func signedChunks(secret string, auth AuthResult, parts [][]byte) []byte {
	prev := auth.Signature
	var b bytes.Buffer
	for _, p := range parts {
		sig := SignChunk(secret, auth.AmzDate, auth.ScopeDate, auth.Region, auth.Service, prev, p)
		writeChunk(&b, len(p), sig, p)
		prev = sig
	}
	sig := SignChunk(secret, auth.AmzDate, auth.ScopeDate, auth.Region, auth.Service, prev, nil)
	writeChunk(&b, 0, sig, nil)
	return b.Bytes()
}

func unsignedChunks(parts [][]byte, trailer string) []byte {
	var b bytes.Buffer
	for _, p := range parts {
		writeChunk(&b, len(p), "", p)
	}
	b.WriteString("0\r\n")
	if trailer != "" {
		b.WriteString(trailer)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

func TestTrailerSignature(t *testing.T) {
	cred := Credentials{AccessKey: "AKIATEST", SecretKey: "secret-key", Region: "us-east-1", Service: "s3"}
	now := time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)
	parts := [][]byte{[]byte("hello"), []byte(" world")}
	req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:9000/bkt/k", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Amz-Decoded-Content-Length", "11")
	req.Header.Set("X-Amz-Trailer", "x-amz-checksum-crc32")
	if err := Sign(req, cred, StreamingPayloadTrailer, now); err != nil {
		t.Fatal(err)
	}
	auth, err := NewVerifier(cred).Authenticate(req, now)
	if err != nil {
		t.Fatal(err)
	}
	canon := TrailerCanonical([][2]string{{"x-amz-checksum-crc32", "AAAAAA=="}})
	body, _ := signedTrailerChunks(cred.SecretKey, auth, parts, canon)
	got, err := io.ReadAll(NewVerifier(cred).OpenChunk(bytes.NewReader(body), ChunkSignedTrailer, auth, 11, []string{"x-amz-checksum-crc32"}))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello world" {
		t.Fatalf("trailer body %q", got)
	}

	bad := append([]byte(nil), body...)
	marker := []byte("x-amz-trailer-signature:")
	idx := bytes.LastIndex(bad, marker)
	if idx < 0 {
		t.Fatal("no trailer signature")
	}
	pos := idx + len(marker)
	if bad[pos] == 'a' {
		bad[pos] = 'b'
	} else {
		bad[pos] = 'a'
	}
	_, err = io.ReadAll(NewVerifier(cred).OpenChunk(bytes.NewReader(bad), ChunkSignedTrailer, auth, 11, []string{"x-amz-checksum-crc32"}))
	if !errors.Is(err, ErrTrailerSig) {
		t.Fatalf("bad trailer sig: %v", err)
	}

	stripped := bytes.Replace(body, marker, []byte("x-amz-checksum-crc32-dup:"), 1)
	// Removing the signature header name makes the signed-trailer path reject the body.
	_, err = io.ReadAll(NewVerifier(cred).OpenChunk(bytes.NewReader(stripped), ChunkSignedTrailer, auth, 11, []string{"x-amz-checksum-crc32"}))
	if err == nil {
		t.Fatal("expected missing trailer signature to fail")
	}

	ureq, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:9000/bkt/k", nil)
	if err != nil {
		t.Fatal(err)
	}
	ureq.Header.Set("X-Amz-Decoded-Content-Length", "11")
	ureq.Header.Set("X-Amz-Trailer", "x-amz-checksum-crc32")
	if err := Sign(ureq, cred, StreamingUnsignedTrailer, now); err != nil {
		t.Fatal(err)
	}
	uauth, err := NewVerifier(cred).Authenticate(ureq, now)
	if err != nil {
		t.Fatal(err)
	}
	usig := SignTrailer(cred.SecretKey, uauth.AmzDate, uauth.ScopeDate, uauth.Region, uauth.Service, uauth.Signature, canon)
	raw := unsignedChunks(parts, "x-amz-checksum-crc32:AAAAAA==")
	// unsignedChunks already ends with the blank line. Insert the signature before it.
	raw = bytes.TrimSuffix(raw, []byte("\r\n"))
	raw = append(raw, []byte("x-amz-trailer-signature:"+usig+"\r\n\r\n")...)
	got, err = io.ReadAll(NewVerifier(cred).OpenChunk(bytes.NewReader(raw), ChunkUnsigned, uauth, 11, []string{"x-amz-checksum-crc32"}))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello world" {
		t.Fatalf("unsigned trailer %q", got)
	}
	idx = bytes.LastIndex(raw, marker)
	if idx < 0 {
		t.Fatal("no unsigned trailer signature")
	}
	pos = idx + len(marker)
	if raw[pos] == 'a' {
		raw[pos] = 'b'
	} else {
		raw[pos] = 'a'
	}
	_, err = io.ReadAll(NewVerifier(cred).OpenChunk(bytes.NewReader(raw), ChunkUnsigned, uauth, 11, []string{"x-amz-checksum-crc32"}))
	if !errors.Is(err, ErrTrailerSig) {
		t.Fatalf("bad unsigned trailer sig: %v", err)
	}
}

func signedTrailerChunks(secret string, auth AuthResult, parts [][]byte, canon string) ([]byte, string) {
	prev := auth.Signature
	var b bytes.Buffer
	for _, p := range parts {
		sig := SignChunk(secret, auth.AmzDate, auth.ScopeDate, auth.Region, auth.Service, prev, p)
		writeChunk(&b, len(p), sig, p)
		prev = sig
	}
	final := SignChunk(secret, auth.AmzDate, auth.ScopeDate, auth.Region, auth.Service, prev, nil)
	b.WriteString("0;chunk-signature=")
	b.WriteString(final)
	b.WriteString("\r\n")
	// canon is "name:value\n"; the wire form uses CRLF and drops the trailing LF join.
	for _, line := range strings.Split(strings.TrimSuffix(canon, "\n"), "\n") {
		if line == "" {
			continue
		}
		b.WriteString(line)
		b.WriteString("\r\n")
	}
	tsig := SignTrailer(secret, auth.AmzDate, auth.ScopeDate, auth.Region, auth.Service, final, canon)
	b.WriteString("x-amz-trailer-signature:")
	b.WriteString(tsig)
	b.WriteString("\r\n\r\n")
	return b.Bytes(), final
}

func writeChunk(b *bytes.Buffer, n int, sig string, data []byte) {
	b.WriteString(strconv.FormatInt(int64(n), 16))
	if sig != "" {
		b.WriteString(";chunk-signature=")
		b.WriteString(sig)
	}
	b.WriteString("\r\n")
	b.Write(data)
	b.WriteString("\r\n")
}
