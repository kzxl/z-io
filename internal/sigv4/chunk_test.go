package sigv4

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strconv"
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
	got, err := io.ReadAll(NewVerifier(cred).OpenChunk(bytes.NewReader(body), ChunkSigned, auth, int64(decoded)))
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
	_, err = io.ReadAll(NewVerifier(cred).OpenChunk(bytes.NewReader(bad), ChunkSigned, auth, int64(decoded)))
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
	got, err = io.ReadAll(NewVerifier(cred).OpenChunk(bytes.NewReader(raw), ChunkUnsigned, uauth, 11))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello world" {
		t.Fatalf("unsigned %q", got)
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
