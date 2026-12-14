package s3_test

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kzxl/z-io/internal/meta"
	"github.com/kzxl/z-io/internal/s3"
	"github.com/kzxl/z-io/internal/sigv4"
)

func crcSumB64(poly uint32, data []byte) string {
	var sum uint32
	if poly == crc32.IEEE {
		sum = crc32.ChecksumIEEE(data)
	} else {
		sum = crc32.Checksum(data, crc32.MakeTable(poly))
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], sum)
	return base64.StdEncoding.EncodeToString(b[:])
}

func TestChecksumVectors(t *testing.T) {
	body := []byte("123456789")
	if got := crcSumB64(crc32.IEEE, body); got != "y/Q5Jg==" {
		t.Fatalf("crc32 %s", got)
	}
	if got := crcSumB64(crc32.Castagnoli, body); got != "4waSgw==" {
		t.Fatalf("crc32c %s", got)
	}
}

func TestChecksumHeadersAndTrailer(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	body := []byte("123456789")
	sha := sha256.Sum256(body)
	res = e.do(t, http.MethodPut, "/bkt/obj", "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Crc32c":    "4waSgw==",
		"X-Amz-Checksum-Algorithm": "CRC32C",
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Crc32c") != "4waSgw==" || res.Header.Get("X-Amz-Checksum-Type") != "FULL_OBJECT" {
		t.Fatalf("crc32c put %d %s type %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Crc32c"), res.Header.Get("X-Amz-Checksum-Type"))
	}
	res = e.do(t, http.MethodPut, "/bkt/sha", "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Sha256": base64.StdEncoding.EncodeToString(sha[:]),
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Sha256") != base64.StdEncoding.EncodeToString(sha[:]) {
		t.Fatalf("sha256 put %d %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Sha256"))
	}
	res = e.do(t, http.MethodPut, "/bkt/auto", "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Algorithm": "CRC32",
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Crc32") != "y/Q5Jg==" {
		t.Fatalf("algorithm only %d %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Crc32"))
	}

	res = e.do(t, http.MethodPut, "/bkt/bad", "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Crc32": "AAAAAA==",
	})
	msg := readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("BadDigest")) || !bytes.Contains(msg, []byte("x-amz-checksum-crc32")) {
		t.Fatalf("mismatch %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodGet, "/bkt/bad", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("mismatch committed %d", res.StatusCode)
	}
	res = e.do(t, http.MethodPut, "/bkt/multi", "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Crc32":  "y/Q5Jg==",
		"X-Amz-Checksum-Sha256": base64.StdEncoding.EncodeToString(sha[:]),
	})
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("Multiple checksum")) {
		t.Fatalf("multi %d %s", res.StatusCode, msg)
	}
	sha1sum := sha1.Sum(body)
	wantSHA1 := base64.StdEncoding.EncodeToString(sha1sum[:])
	res = e.do(t, http.MethodPut, "/bkt/sha1", "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Algorithm": "SHA1",
	})
	msg = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Sha1") != wantSHA1 {
		t.Fatalf("sha1 %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodPut, "/bkt/junk", "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Crc32c": "****",
	})
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("InvalidRequest")) {
		t.Fatalf("bad b64 %d %s", res.StatusCode, msg)
	}

	plain := []byte("hello world")
	good := crcSumB64(crc32.IEEE, plain)
	putTrailer := func(key, sum string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodPut, e.srv.URL+"/bkt/"+key, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(len(plain)))
		req.Header.Set("X-Amz-Trailer", "x-amz-checksum-crc32")
		if err := sigv4.Sign(req, e.cred, sigv4.StreamingUnsignedTrailer, time.Now()); err != nil {
			t.Fatal(err)
		}
		raw := unsignedChunkBody([][]byte{plain}, "x-amz-checksum-crc32:"+sum)
		req.Body = io.NopCloser(bytes.NewReader(raw))
		req.ContentLength = int64(len(raw))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res = putTrailer("trail", good)
	msg = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Crc32") != good {
		t.Fatalf("trailer %d %s %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Crc32"), msg)
	}
	res = putTrailer("trail-bad", "AAAAAA==")
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("BadDigest")) {
		t.Fatalf("bad trailer %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodGet, "/bkt/trail-bad", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("bad trailer committed %d", res.StatusCode)
	}

	res = e.do(t, http.MethodPut, "/bkt/src", "", bytes.NewReader(body), nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/copied", "", nil, map[string]string{
		"X-Amz-Copy-Source":    "/bkt/src",
		"X-Amz-Checksum-Crc32": "y/Q5Jg==",
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Crc32") != "y/Q5Jg==" {
		t.Fatalf("copy checksum %d %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Crc32"))
	}
	res = e.do(t, http.MethodPut, "/bkt/copied-bad", "", nil, map[string]string{
		"X-Amz-Copy-Source":    "/bkt/src",
		"X-Amz-Checksum-Crc32": "AAAAAA==",
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad copy checksum %d", res.StatusCode)
	}

	res = e.do(t, http.MethodPost, "/bkt/mp?uploads", "", nil, nil)
	uploadID := xmlTag(t, string(readBody(t, res)), "UploadId")
	res = e.do(t, http.MethodPut, "/bkt/mp?partNumber=1&uploadId="+uploadID, "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Crc32c": "4waSgw==",
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Crc32c") != "4waSgw==" || res.Header.Get("X-Amz-Checksum-Type") != "" {
		t.Fatalf("part checksum %d type %q", res.StatusCode, res.Header.Get("X-Amz-Checksum-Type"))
	}
	etag := res.Header.Get("ETag")
	complete := "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + etag + "</ETag></Part></CompleteMultipartUpload>"
	res = e.do(t, http.MethodPost, "/bkt/mp?uploadId="+uploadID, "", strings.NewReader(complete), map[string]string{
		"X-Amz-Checksum-Crc32": "AAAAAA==",
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad complete checksum %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/mp", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("bad complete committed %d", res.StatusCode)
	}
	res = e.do(t, http.MethodPost, "/bkt/mp?uploadId="+uploadID, "", strings.NewReader(complete), map[string]string{
		"X-Amz-Checksum-Crc32": "y/Q5Jg==-1",
	})
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("BadDigest")) {
		t.Fatalf("bad composite %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodPost, "/bkt/mp?uploadId="+uploadID, "", strings.NewReader(complete), map[string]string{
		"X-Amz-Checksum-Crc32": "y/Q5Jg==",
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Crc32") != "y/Q5Jg==" {
		t.Fatalf("complete %d %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Crc32"))
	}
	res = e.do(t, http.MethodGet, "/bkt/mp", "", nil, nil)
	if string(readBody(t, res)) != "123456789" {
		t.Fatal("complete body")
	}
}

func TestContentMD5Edges(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	sum := base64.StdEncoding.EncodeToString(md5Sum("hello"))
	res = e.do(t, http.MethodPut, "/bkt/sp", "", strings.NewReader("hello"), map[string]string{
		"Content-Md5": "  " + sum + "  ",
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("padded md5 %d", res.StatusCode)
	}
	res = e.do(t, http.MethodPut, "/bkt/qt", "", strings.NewReader("hello"), map[string]string{
		"Content-Md5": `"` + sum + `"`,
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("quoted md5 %d", res.StatusCode)
	}
	res = e.do(t, http.MethodPut, "/bkt/bad", "", strings.NewReader("hello"), map[string]string{
		"Content-Md5": "not-base64!!",
	})
	msg := readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("InvalidDigest")) {
		t.Fatalf("invalid md5 %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodGet, "/bkt/bad", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("invalid md5 committed %d", res.StatusCode)
	}
}

func TestCORS(t *testing.T) {
	e := newEnv(t, 0)
	req, err := http.NewRequest(http.MethodOptions, e.srv.URL+"/bkt/obj", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("Access-Control-Request-Method", "PUT")
	req.Header.Set("Access-Control-Request-Headers", "authorization,x-amz-date")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNoContent || res.Header.Get("Access-Control-Allow-Origin") != "*" || !strings.Contains(res.Header.Get("Access-Control-Allow-Headers"), "authorization") {
		t.Fatalf("preflight %d origin %s headers %s", res.StatusCode, res.Header.Get("Access-Control-Allow-Origin"), res.Header.Get("Access-Control-Allow-Headers"))
	}
	res = e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	if res.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatal("missing allow-origin on put")
	}

	off := newEnvCORS(t, "off")
	req, err = http.NewRequest(http.MethodOptions, off.srv.URL+"/bkt", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusForbidden || res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("cors off %d %s", res.StatusCode, res.Header.Get("Access-Control-Allow-Origin"))
	}

	list := newEnvCORS(t, "https://app.example")
	req, err = http.NewRequest(http.MethodOptions, list.srv.URL+"/bkt", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://app.example")
	req.Header.Set("Access-Control-Request-Method", "GET")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNoContent || res.Header.Get("Access-Control-Allow-Origin") != "https://app.example" {
		t.Fatalf("allow list %d %s", res.StatusCode, res.Header.Get("Access-Control-Allow-Origin"))
	}
	req.Header.Set("Origin", "https://evil.example")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("evil origin %s", res.Header.Get("Access-Control-Allow-Origin"))
	}
}

func TestDottedBucketVirtualHost(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/my.bucket", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("create dotted %d", res.StatusCode)
	}
	res = e.do(t, http.MethodPut, "/my.bucket/a", "", strings.NewReader("path"), nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/my.bucket/a", "", nil, nil)
	if string(readBody(t, res)) != "path" {
		t.Fatal("path-style dotted bucket")
	}

	auto := openRouted(t, "127.0.0.1:9", "")
	u, _ := url.Parse(auto.srv.URL)
	req, err := http.NewRequest(http.MethodPut, auto.srv.URL+"/hello", strings.NewReader("dotted"))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "my.bucket." + u.Host
	if err := sigv4.Sign(req, auto.cred, sigv4.UnsignedPayload, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	res = auto.do(t, http.MethodGet, "/my.bucket/hello", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("auto virtual host accepted a dotted bucket %d", res.StatusCode)
	}

	custom := openRouted(t, "127.0.0.1:9", "example.com")
	res = custom.do(t, http.MethodPut, "/my.bucket", "", nil, nil)
	_ = readBody(t, res)
	cu, _ := url.Parse(custom.srv.URL)
	creq, err := http.NewRequest(http.MethodPut, custom.srv.URL+"/note", strings.NewReader("dotted"))
	if err != nil {
		t.Fatal(err)
	}
	creq.Host = "my.bucket.example.com"
	if cu.Port() != "" {
		creq.Host += ":" + cu.Port()
	}
	if err := sigv4.Sign(creq, custom.cred, sigv4.UnsignedPayload, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(creq)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("explicit dotted put %d", res.StatusCode)
	}
	res = custom.do(t, http.MethodGet, "/my.bucket/note", "", nil, nil)
	if string(readBody(t, res)) != "dotted" {
		t.Fatal("explicit dotted virtual host")
	}
}

func TestBucketDeleteBlockedByUpload(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPost, "/bkt/obj?uploads", "", nil, nil)
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("create upload %d %s", res.StatusCode, body)
	}
	uploadID := xmlTag(t, string(body), "UploadId")
	res = e.do(t, http.MethodDelete, "/bkt", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusConflict || !bytes.Contains(body, []byte("BucketNotEmpty")) {
		t.Fatalf("delete with upload %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodDelete, "/bkt/obj?uploadId="+uploadID, "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodDelete, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete after abort %d", res.StatusCode)
	}
}

func TestMetricsFields(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/a", "", strings.NewReader("abc"), nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/bkt/a", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPost, "/bkt/a?uploads", "", nil, nil)
	_ = readBody(t, res)
	res, err := http.Get(e.srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	text := string(readBody(t, res))
	for _, line := range []string{"uploads 1\n", "gc_runs 0\n", "gc_reclaimed_bytes 0\n", "uploads_expired 0\n", "put_latency_us ", "get_latency_us "} {
		if !strings.Contains(text, line) {
			t.Fatalf("missing %q in %s", line, text)
		}
	}
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+"/zio/v1/gc", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sigv4.Sign(req, e.cred, sigv4.EmptyPayloadHash, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("gc %d", res.StatusCode)
	}
	res, err = http.Get(e.srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	text = string(readBody(t, res))
	if !strings.Contains(text, "gc_runs 1\n") {
		t.Fatalf("gc_runs %s", text)
	}
}

func newEnvCORS(t *testing.T, mode string) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := meta.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cred := sigv4.Credentials{AccessKey: "AKIATEST", SecretKey: "secret-key", Region: "us-east-1", Service: "s3"}
	h := s3.New(st, cred, 0)
	h.SetCORS(mode)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &env{srv: srv, cred: cred, dir: dir}
}
