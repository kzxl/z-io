package s3_test

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/kzxl/z-io/internal/meta"
	"github.com/kzxl/z-io/internal/s3"
	"github.com/kzxl/z-io/internal/sigv4"
)

func TestConditionalHeaders(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/obj", "", strings.NewReader("hello"), nil)
	_ = readBody(t, res)
	etag := res.Header.Get("ETag")
	if etag == "" {
		t.Fatal("missing etag")
	}

	res = e.do(t, http.MethodGet, "/bkt/obj", "", nil, map[string]string{"If-None-Match": etag})
	body := readBody(t, res)
	if res.StatusCode != http.StatusNotModified || len(body) != 0 || res.Header.Get("ETag") != etag {
		t.Fatalf("none match %d %q etag %s", res.StatusCode, body, res.Header.Get("ETag"))
	}
	res = e.do(t, http.MethodHead, "/bkt/obj", "", nil, map[string]string{"If-None-Match": etag})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotModified || res.Header.Get("ETag") != etag {
		t.Fatalf("head none %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/obj", "", nil, map[string]string{"If-None-Match": `"nope", ` + etag})
	body = readBody(t, res)
	if res.StatusCode != http.StatusNotModified || len(body) != 0 {
		t.Fatalf("list none %d %q", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt/obj", "", nil, map[string]string{"If-None-Match": `"other"`})
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || string(body) != "hello" {
		t.Fatalf("none miss %d %q", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt/obj", "", nil, map[string]string{"If-Match": `"nope"`})
	body = readBody(t, res)
	if res.StatusCode != http.StatusPreconditionFailed || !bytes.Contains(body, []byte("PreconditionFailed")) {
		t.Fatalf("match fail %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodHead, "/bkt/obj", "", nil, map[string]string{"If-Match": etag})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("head match %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/obj", "", nil, map[string]string{"If-None-Match": "*"})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotModified {
		t.Fatalf("star none %d", res.StatusCode)
	}

	res = e.do(t, http.MethodPut, "/bkt/obj", "", strings.NewReader("nope"), map[string]string{"If-Match": `"missing"`})
	body = readBody(t, res)
	if res.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("put match %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt/obj", "", nil, nil)
	if string(readBody(t, res)) != "hello" {
		t.Fatal("put match wrote")
	}
	res = e.do(t, http.MethodPut, "/bkt/obj", "", strings.NewReader("world"), map[string]string{"If-Match": etag})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put match ok %d", res.StatusCode)
	}
	newETag := res.Header.Get("ETag")
	res = e.do(t, http.MethodGet, "/bkt/obj", "", nil, nil)
	if string(readBody(t, res)) != "world" {
		t.Fatal("put match body")
	}
	res = e.do(t, http.MethodPut, "/bkt/obj", "", strings.NewReader("xxx"), map[string]string{"If-None-Match": "*"})
	body = readBody(t, res)
	if res.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("put star %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodPut, "/bkt/fresh", "", strings.NewReader("new"), map[string]string{"If-None-Match": "*"})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put create %d", res.StatusCode)
	}
	res = e.do(t, http.MethodPut, "/bkt/missing", "", strings.NewReader("x"), map[string]string{"If-Match": "*"})
	body = readBody(t, res)
	if res.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("put missing match %d %s", res.StatusCode, body)
	}
	if newETag == etag {
		t.Fatal("etag unchanged")
	}
}

func TestDeleteObjectsAndPresign(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	for _, k := range []string{"a", "b", "c"} {
		res = e.do(t, http.MethodPut, "/bkt/"+k, "", strings.NewReader(k), nil)
		_ = readBody(t, res)
	}
	payload := []byte(`<Delete><Object><Key>a</Key></Object><Object><Key>missing</Key></Object><Object><Key></Key></Object></Delete>`)
	res = e.do(t, http.MethodPost, "/bkt?delete", "", bytes.NewReader(payload), nil)
	body := readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(body, []byte("Content-MD5")) {
		t.Fatalf("missing md5 %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodPost, "/bkt?delete", "", bytes.NewReader(payload), map[string]string{
		"Content-Md5": base64.StdEncoding.EncodeToString(md5Sum("other")),
	})
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(body, []byte("BadDigest")) {
		t.Fatalf("bad md5 %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodPost, "/bkt?delete", "", bytes.NewReader(payload), map[string]string{
		"Content-Md5": md5B64(payload),
	})
	body = readBody(t, res)
	page := string(body)
	if res.StatusCode != http.StatusOK || !strings.Contains(page, "<Key>a</Key>") || !strings.Contains(page, "<Key>missing</Key>") || !strings.Contains(page, "InvalidArgument") {
		t.Fatalf("delete %d %s", res.StatusCode, page)
	}
	res = e.do(t, http.MethodGet, "/bkt/a", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("a remains %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/b", "", nil, nil)
	if string(readBody(t, res)) != "b" {
		t.Fatal("b deleted")
	}

	quiet := []byte(`<Delete><Quiet>true</Quiet><Object><Key>b</Key></Object></Delete>`)
	res = e.do(t, http.MethodPost, "/bkt?delete", "", bytes.NewReader(quiet), map[string]string{
		"Content-Md5": md5B64(quiet),
	})
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || bytes.Contains(body, []byte("<Deleted>")) || bytes.Contains(body, []byte("<Key>b</Key>")) {
		t.Fatalf("quiet %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt/b", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("b remains %d", res.StatusCode)
	}

	pre := []byte(`<Delete><Object><Key>c</Key></Object></Delete>`)
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+"/bkt?delete", bytes.NewReader(pre))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Md5", md5B64(pre))
	req.Header.Set("Content-Type", "application/xml")
	if err := sigv4.Presign(req, e.cred, time.Minute, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("<Key>c</Key>")) {
		t.Fatalf("presign delete %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt/c", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("c remains %d", res.StatusCode)
	}
}

func TestUploadPartCopyAndMinSize(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/src", "", strings.NewReader("abcdefghij"), nil)
	_ = readBody(t, res)
	srcETag := res.Header.Get("ETag")

	res = e.do(t, http.MethodPost, "/bkt/dst?uploads", "", nil, nil)
	id := xmlTag(t, string(readBody(t, res)), "UploadId")
	res = e.do(t, http.MethodPut, "/bkt/dst?partNumber=1&uploadId="+id, "", nil, map[string]string{
		"X-Amz-Copy-Source": "/bkt/src",
	})
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("<ETag>")) || res.Header.Get("ETag") != srcETag {
		t.Fatalf("part copy %d %s etag %s", res.StatusCode, body, res.Header.Get("ETag"))
	}
	etag := res.Header.Get("ETag")
	complete := "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + etag + "</ETag></Part></CompleteMultipartUpload>"
	res = e.do(t, http.MethodPost, "/bkt/dst?uploadId="+id, "", strings.NewReader(complete), nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("complete copy %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/dst", "", nil, nil)
	if string(readBody(t, res)) != "abcdefghij" {
		t.Fatal("copied part body")
	}

	res = e.do(t, http.MethodPost, "/bkt/rng?uploads", "", nil, nil)
	id = xmlTag(t, string(readBody(t, res)), "UploadId")
	res = e.do(t, http.MethodPut, "/bkt/rng?partNumber=1&uploadId="+id, "", nil, map[string]string{
		"X-Amz-Copy-Source":       "/bkt/src",
		"X-Amz-Copy-Source-Range": "bytes=2-5",
	})
	etag = res.Header.Get("ETag")
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("CopyPartResult")) {
		t.Fatalf("range copy %d %s", res.StatusCode, body)
	}
	want := `"` + md5Hex("cdef") + `"`
	if etag != want {
		t.Fatalf("range etag %s want %s", etag, want)
	}
	complete = "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + etag + "</ETag></Part></CompleteMultipartUpload>"
	res = e.do(t, http.MethodPost, "/bkt/rng?uploadId="+id, "", strings.NewReader(complete), nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/bkt/rng", "", nil, nil)
	if string(readBody(t, res)) != "cdef" {
		t.Fatal("range body")
	}

	res = e.do(t, http.MethodPost, "/bkt/small?uploads", "", nil, nil)
	id = xmlTag(t, string(readBody(t, res)), "UploadId")
	res = e.do(t, http.MethodPut, "/bkt/small?partNumber=1&uploadId="+id, "", strings.NewReader("aa"), nil)
	e1 := res.Header.Get("ETag")
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/small?partNumber=2&uploadId="+id, "", strings.NewReader("bb"), nil)
	e2 := res.Header.Get("ETag")
	_ = readBody(t, res)
	complete = "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + e1 + "</ETag></Part><Part><PartNumber>2</PartNumber><ETag>" + e2 + "</ETag></Part></CompleteMultipartUpload>"
	res = e.do(t, http.MethodPost, "/bkt/small?uploadId="+id, "", strings.NewReader(complete), nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(body, []byte("EntityTooSmall")) {
		t.Fatalf("small parts %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt/small", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("small committed %d", res.StatusCode)
	}
}

func TestTrailerPut(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)

	req, err := http.NewRequest(http.MethodPut, e.srv.URL+"/bkt/tr", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Amz-Decoded-Content-Length", "5")
	req.Header.Set("X-Amz-Trailer", "x-amz-checksum-crc32")
	if err := sigv4.Sign(req, e.cred, sigv4.StreamingPayloadTrailer, time.Now()); err != nil {
		t.Fatal(err)
	}
	auth, err := sigv4.NewVerifier(e.cred).Authenticate(req, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	canon := sigv4.TrailerCanonical([][2]string{{"x-amz-checksum-crc32", crcSumB64(crc32.IEEE, []byte("hello"))}})
	body := httpTrailerBody(e.cred.SecretKey, auth, [][]byte{[]byte("hello")}, canon)
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("trailer put %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/tr", "", nil, nil)
	if string(readBody(t, res)) != "hello" {
		t.Fatal("trailer body")
	}

	badReq, err := http.NewRequest(http.MethodPut, e.srv.URL+"/bkt/bad-tr", nil)
	if err != nil {
		t.Fatal(err)
	}
	badReq.Header.Set("X-Amz-Decoded-Content-Length", "5")
	badReq.Header.Set("X-Amz-Trailer", "x-amz-checksum-crc32")
	if err := sigv4.Sign(badReq, e.cred, sigv4.StreamingPayloadTrailer, time.Now()); err != nil {
		t.Fatal(err)
	}
	badAuth, err := sigv4.NewVerifier(e.cred).Authenticate(badReq, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	bad := httpTrailerBody(e.cred.SecretKey, badAuth, [][]byte{[]byte("hello")}, canon)
	idx := bytes.LastIndex(bad, []byte("x-amz-trailer-signature:"))
	pos := idx + len("x-amz-trailer-signature:")
	if bad[pos] == 'a' {
		bad[pos] = 'b'
	} else {
		bad[pos] = 'a'
	}
	badReq.Body = io.NopCloser(bytes.NewReader(bad))
	badReq.ContentLength = int64(len(bad))
	res, err = http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	b := readBody(t, res)
	if res.StatusCode != http.StatusForbidden || !bytes.Contains(b, []byte("SignatureDoesNotMatch")) {
		t.Fatalf("bad trailer %d %s", res.StatusCode, b)
	}
	res = e.do(t, http.MethodGet, "/bkt/bad-tr", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("bad trailer committed %d", res.StatusCode)
	}
}

func TestHealthMetricsAndGC(t *testing.T) {
	e := newEnv(t, 0)
	res, err := http.Get(e.srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("ok")) {
		t.Fatalf("health %d %s", res.StatusCode, body)
	}
	req, err := http.NewRequest(http.MethodHead, e.srv.URL+"/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("head health %d", res.StatusCode)
	}

	res = e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/live", "", strings.NewReader("live-bytes"), nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/gone", "", strings.NewReader("orphan-bytes"), nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/bkt/live", "", nil, nil)
	if string(readBody(t, res)) != "live-bytes" {
		t.Fatal("live")
	}
	res = e.do(t, http.MethodDelete, "/bkt/gone", "", nil, nil)
	_ = readBody(t, res)

	res, err = http.Get(e.srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body = readBody(t, res)
	text := string(body)
	if res.StatusCode != http.StatusOK || !strings.Contains(text, "puts 2\n") || !strings.Contains(text, "gets 1\n") || !strings.Contains(text, "objects 1\n") || !strings.Contains(text, "volume_bytes ") {
		t.Fatalf("metrics %d %s", res.StatusCode, text)
	}
	if !strings.Contains(text, "uptime_seconds ") || !strings.Contains(text, "errors ") {
		t.Fatalf("metrics fields %s", text)
	}

	plain, err := http.NewRequest(http.MethodPost, e.srv.URL+"/zio/v1/gc", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(plain)
	if err != nil {
		t.Fatal(err)
	}
	body = readBody(t, res)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("open gc %d %s", res.StatusCode, body)
	}

	gcReq, err := http.NewRequest(http.MethodPost, e.srv.URL+"/zio/v1/gc", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sigv4.Sign(gcReq, e.cred, sigv4.EmptyPayloadHash, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(gcReq)
	if err != nil {
		t.Fatal(err)
	}
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("gc %d %s", res.StatusCode, body)
	}
	var stats struct {
		Live      int   `json:"live"`
		Orphans   int   `json:"orphans"`
		Reclaimed int64 `json:"reclaimed"`
	}
	if err := json.Unmarshal(body, &stats); err != nil {
		t.Fatal(err)
	}
	if stats.Live < 1 || (stats.Orphans < 1 && stats.Reclaimed == 0) {
		t.Fatalf("gc stats %+v", stats)
	}
	res = e.do(t, http.MethodGet, "/bkt/live", "", nil, nil)
	if string(readBody(t, res)) != "live-bytes" {
		t.Fatal("gc broke live object")
	}
	res = e.do(t, http.MethodGet, "/bkt/gone", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("orphan resurrected %d", res.StatusCode)
	}
}

func TestVirtualHost(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	u, err := url.Parse(e.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPut, e.srv.URL+"/hello", strings.NewReader("via-host"))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "bkt." + u.Host
	if err := sigv4.Sign(req, e.cred, sigv4.UnsignedPayload, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("virtual put %d", res.StatusCode)
	}
	get, err := http.NewRequest(http.MethodGet, e.srv.URL+"/hello", nil)
	if err != nil {
		t.Fatal(err)
	}
	get.Host = "bkt." + u.Host
	if err := sigv4.Sign(get, e.cred, sigv4.EmptyPayloadHash, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(get)
	if err != nil {
		t.Fatal(err)
	}
	if string(readBody(t, res)) != "via-host" {
		t.Fatal("virtual get")
	}
	res = e.do(t, http.MethodGet, "/bkt/hello", "", nil, nil)
	if string(readBody(t, res)) != "via-host" {
		t.Fatal("path-style after virtual put")
	}
	list, err := http.NewRequest(http.MethodGet, e.srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	list.Host = "bkt." + u.Host
	if err := sigv4.Sign(list, e.cred, sigv4.EmptyPayloadHash, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(list)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, res)
	if !bytes.Contains(body, []byte("<Key>hello</Key>")) || bytes.Contains(body, []byte("ListAllMyBucketsResult")) {
		t.Fatalf("virtual list %s", body)
	}

	off := openRouted(t, "127.0.0.1:9", "off")
	res = off.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	offReq, err := http.NewRequest(http.MethodPut, off.srv.URL+"/bkt/obj", strings.NewReader("path"))
	if err != nil {
		t.Fatal(err)
	}
	ou, _ := url.Parse(off.srv.URL)
	offReq.Host = "bkt." + ou.Host
	if err := sigv4.Sign(offReq, off.cred, sigv4.UnsignedPayload, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(offReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("off put %d", res.StatusCode)
	}
	res = off.do(t, http.MethodGet, "/bkt/obj", "", nil, nil)
	if string(readBody(t, res)) != "path" {
		t.Fatal("off mode used virtual host")
	}

	custom := openRouted(t, "127.0.0.1:9", "example.com")
	res = custom.do(t, http.MethodPut, "/docs", "", nil, nil)
	_ = readBody(t, res)
	cu, _ := url.Parse(custom.srv.URL)
	creq, err := http.NewRequest(http.MethodPut, custom.srv.URL+"/note", strings.NewReader("custom"))
	if err != nil {
		t.Fatal(err)
	}
	creq.Host = "docs.example.com"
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
		t.Fatalf("custom put %d", res.StatusCode)
	}
	res = custom.do(t, http.MethodGet, "/docs/note", "", nil, nil)
	if string(readBody(t, res)) != "custom" {
		t.Fatal("custom domain")
	}
}

func openRouted(t *testing.T, listen, virtual string) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := meta.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cred := sigv4.Credentials{AccessKey: "AKIATEST", SecretKey: "secret-key", Region: "us-east-1", Service: "s3"}
	h := s3.New(st, cred, 0)
	h.SetRouting(listen, virtual)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &env{srv: srv, cred: cred, dir: dir}
}

func httpTrailerBody(secret string, auth sigv4.AuthResult, parts [][]byte, canon string) []byte {
	prev := auth.Signature
	var b bytes.Buffer
	for _, p := range parts {
		sig := sigv4.SignChunk(secret, auth.AmzDate, auth.ScopeDate, auth.Region, auth.Service, prev, p)
		writeChunkLine(&b, len(p), sig, p)
		prev = sig
	}
	final := sigv4.SignChunk(secret, auth.AmzDate, auth.ScopeDate, auth.Region, auth.Service, prev, nil)
	b.WriteString("0;chunk-signature=")
	b.WriteString(final)
	b.WriteString("\r\n")
	for _, line := range strings.Split(strings.TrimSuffix(canon, "\n"), "\n") {
		if line == "" {
			continue
		}
		b.WriteString(line)
		b.WriteString("\r\n")
	}
	tsig := sigv4.SignTrailer(secret, auth.AmzDate, auth.ScopeDate, auth.Region, auth.Service, final, canon)
	b.WriteString("x-amz-trailer-signature:")
	b.WriteString(tsig)
	b.WriteString("\r\n\r\n")
	return b.Bytes()
}

func md5B64(b []byte) string {
	sum := md5.Sum(b)
	return base64.StdEncoding.EncodeToString(sum[:])
}
