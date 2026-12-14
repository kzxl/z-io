package s3_test

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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

type env struct {
	srv  *httptest.Server
	cred sigv4.Credentials
	dir  string
}

func newEnv(t *testing.T, rate int) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := meta.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cred := sigv4.Credentials{AccessKey: "AKIATEST", SecretKey: "secret-key", Region: "us-east-1", Service: "s3"}
	srv := httptest.NewServer(s3.New(st, cred, rate))
	t.Cleanup(srv.Close)
	return &env{srv: srv, cred: cred, dir: dir}
}

func (e *env) do(t *testing.T, method, path, payloadHash string, body io.Reader, hdr map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if payloadHash == "" {
		if body == nil {
			payloadHash = sigv4.EmptyPayloadHash
		} else {
			payloadHash = sigv4.UnsignedPayload
		}
	}
	if err := sigv4.Sign(req, e.cred, payloadHash, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func readBody(t *testing.T, res *http.Response) []byte {
	t.Helper()
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func xmlTag(t *testing.T, body, tag string) string {
	t.Helper()
	open := "<" + tag + ">"
	close := "</" + tag + ">"
	i := strings.Index(body, open)
	j := strings.Index(body, close)
	if i < 0 || j < i {
		t.Fatalf("missing <%s> in %s", tag, body)
	}
	return body[i+len(open) : j]
}

func TestAuth(t *testing.T) {
	e := newEnv(t, 0)
	req, err := http.NewRequest(http.MethodGet, e.srv.URL+"/bkt", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, res)
	if res.StatusCode != http.StatusForbidden || !bytes.Contains(body, []byte("AccessDenied")) {
		t.Fatalf("status %d body %s", res.StatusCode, body)
	}

	bad := e.cred
	bad.SecretKey = "nope"
	req, err = http.NewRequest(http.MethodPut, e.srv.URL+"/bkt", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sigv4.Sign(req, bad, sigv4.EmptyPayloadHash, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body = readBody(t, res)
	if res.StatusCode != http.StatusForbidden || !bytes.Contains(body, []byte("SignatureDoesNotMatch")) {
		t.Fatalf("status %d body %s", res.StatusCode, body)
	}
}

func TestCRUDRangeAndHashes(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt/hello", "", strings.NewReader("hello"), nil)
	body := readBody(t, res)
	if res.StatusCode != http.StatusNotFound || !bytes.Contains(body, []byte("NoSuchBucket")) {
		t.Fatalf("put before bucket %d %s", res.StatusCode, body)
	}

	res = e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("create %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("<Name>bkt</Name>")) {
		t.Fatalf("list buckets %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt?location", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("location %d", res.StatusCode)
	}

	sum := sha256.Sum256([]byte("hello"))
	res = e.do(t, http.MethodPut, "/bkt/hello", hex.EncodeToString(sum[:]), strings.NewReader("hello"), map[string]string{
		"Content-Type": "text/plain",
		"Content-Md5":  base64.StdEncoding.EncodeToString(md5Sum("hello")),
	})
	_ = readBody(t, res)
	etag := md5Hex("hello")
	if res.StatusCode != http.StatusOK || res.Header.Get("ETag") != `"`+etag+`"` {
		t.Fatalf("put %d etag %s", res.StatusCode, res.Header.Get("ETag"))
	}

	res = e.do(t, http.MethodGet, "/bkt/hello", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || string(body) != "hello" {
		t.Fatalf("get %d %q", res.StatusCode, body)
	}
	res = e.do(t, http.MethodHead, "/bkt/hello", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.ContentLength != 5 || res.Header.Get("ETag") != `"`+etag+`"` {
		t.Fatalf("head %d len %d etag %s", res.StatusCode, res.ContentLength, res.Header.Get("ETag"))
	}
	res = e.do(t, http.MethodGet, "/bkt/hello", "", nil, map[string]string{"Range": "bytes=1-3"})
	body = readBody(t, res)
	if res.StatusCode != http.StatusPartialContent || string(body) != "ell" || res.Header.Get("Content-Range") != "bytes 1-3/5" {
		t.Fatalf("range %d %q %s", res.StatusCode, body, res.Header.Get("Content-Range"))
	}
	res = e.do(t, http.MethodGet, "/bkt/hello", "", nil, map[string]string{"Range": "bytes=-4"})
	body = readBody(t, res)
	if res.StatusCode != http.StatusPartialContent || string(body) != "ello" {
		t.Fatalf("suffix %d %q", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt/hello", "", nil, map[string]string{"Range": "bytes=100-200"})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("bad range %d", res.StatusCode)
	}

	res = e.do(t, http.MethodPut, "/bkt/hello", "", strings.NewReader("world"), nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/bkt/hello", "", nil, nil)
	body = readBody(t, res)
	if string(body) != "world" || res.Header.Get("ETag") == `"`+etag+`"` {
		t.Fatalf("overwrite %q etag %s", body, res.Header.Get("ETag"))
	}

	res = e.do(t, http.MethodPut, "/bkt/empty", "", bytes.NewReader(nil), nil)
	_ = readBody(t, res)
	if res.Header.Get("ETag") != `"`+md5Hex("")+`"` {
		t.Fatalf("empty etag %s", res.Header.Get("ETag"))
	}
	res = e.do(t, http.MethodGet, "/bkt/empty", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || len(body) != 0 || res.ContentLength != 0 {
		t.Fatalf("empty get %d len %d cl %d", res.StatusCode, len(body), res.ContentLength)
	}

	key := "my file.txt"
	res = e.do(t, http.MethodPut, "/bkt/"+url.PathEscape(key), "", strings.NewReader("spaced"), nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/bkt/"+url.PathEscape(key), "", nil, nil)
	body = readBody(t, res)
	if string(body) != "spaced" {
		t.Fatalf("space key %q", body)
	}

	badSum := sha256.Sum256([]byte("nope"))
	res = e.do(t, http.MethodPut, "/bkt/bad-sha", hex.EncodeToString(badSum[:]), strings.NewReader("hello"), nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(body, []byte("XAmzContentSHA256Mismatch")) {
		t.Fatalf("bad sha %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt/bad-sha", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("bad sha committed %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodPut, "/bkt/bad-md5", "", strings.NewReader("hello"), map[string]string{
		"Content-Md5": base64.StdEncoding.EncodeToString(md5Sum("other-than-hello!!")),
	})
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(body, []byte("BadDigest")) {
		t.Fatalf("bad md5 %d %s", res.StatusCode, body)
	}

	res = e.do(t, http.MethodPut, "/bkt/stream", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD", strings.NewReader("abc"), nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(body, []byte("InvalidArgument")) {
		t.Fatalf("streaming without decoded length %d %s", res.StatusCode, body)
	}

	res = e.do(t, http.MethodDelete, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("delete bucket %d", res.StatusCode)
	}
	res = e.do(t, http.MethodDelete, "/bkt/hello", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/hello", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("get deleted %d", res.StatusCode)
	}
	res = e.do(t, http.MethodDelete, "/bkt/hello", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete missing %d", res.StatusCode)
	}
}

func TestListDelimiterAndContinuation(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	for _, k := range []string{"a", "a/b", "docs/a.txt", "photos/a.jpg", "photos/b.jpg", "readme.txt"} {
		res = e.do(t, http.MethodPut, "/bkt/"+escapeKey(k), "", strings.NewReader(k), nil)
		_ = readBody(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("put %s %d", k, res.StatusCode)
		}
	}
	res = e.do(t, http.MethodGet, "/bkt?list-type=2&delimiter=/&max-keys=2", "", nil, nil)
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("<IsTruncated>true</IsTruncated>")) {
		t.Fatalf("list %d %s", res.StatusCode, body)
	}
	if bytes.Contains(body, []byte("photos/a.jpg")) {
		t.Fatalf("child key leaked: %s", body)
	}
	token := xmlTag(t, string(body), "NextContinuationToken")
	res = e.do(t, http.MethodGet, "/bkt?list-type=2&delimiter=/&max-keys=2&continuation-token="+url.QueryEscape(token), "", nil, nil)
	body = readBody(t, res)
	page := string(body)
	if !strings.Contains(page, "<Prefix>docs/</Prefix>") || !strings.Contains(page, "<Prefix>photos/</Prefix>") {
		t.Fatalf("page2 %s", page)
	}
	res = e.do(t, http.MethodGet, "/bkt?list-type=2&prefix=photos/", "", nil, nil)
	body = readBody(t, res)
	page = string(body)
	if !strings.Contains(page, "<Key>photos/a.jpg</Key>") || !strings.Contains(page, "<Key>photos/b.jpg</Key>") {
		t.Fatalf("prefix %s", page)
	}
	res = e.do(t, http.MethodGet, "/bkt?list-type=1&max-keys=2", "", nil, nil)
	body = readBody(t, res)
	page = string(body)
	if res.StatusCode != http.StatusOK || bytes.Contains(body, []byte("KeyCount")) || bytes.Contains(body, []byte("NextContinuationToken")) {
		t.Fatalf("list v1 %d %s", res.StatusCode, page)
	}
	if !bytes.Contains(body, []byte("<IsTruncated>true</IsTruncated>")) || !bytes.Contains(body, []byte("<Marker></Marker>")) {
		t.Fatalf("list v1 page %s", page)
	}
	marker := xmlTag(t, page, "NextMarker")
	res = e.do(t, http.MethodGet, "/bkt?max-keys=10&marker="+url.QueryEscape(marker), "", nil, nil)
	body = readBody(t, res)
	page = string(body)
	if res.StatusCode != http.StatusOK || bytes.Contains(body, []byte("<KeyCount>")) || !bytes.Contains(body, []byte("<Marker>"+marker+"</Marker>")) {
		t.Fatalf("list v1 default %d %s", res.StatusCode, page)
	}
}

func TestMultipartRangeAndAbort(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)

	const partSize = 5 << 20
	fills := []byte{0x11, 0x22, 0x33}
	parts := make([][]byte, len(fills))
	var cat []byte
	for i, b := range fills {
		parts[i] = bytes.Repeat([]byte{b}, partSize)
		cat = append(cat, parts[i]...)
	}

	res = e.do(t, http.MethodPost, "/bkt/big?uploads", "", nil, nil)
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("initiate %d %s", res.StatusCode, body)
	}
	uploadID := xmlTag(t, string(body), "UploadId")
	etags := make([]string, len(parts))
	for i, p := range parts {
		res = e.do(t, http.MethodPut, "/bkt/big?partNumber="+itoa(i+1)+"&uploadId="+uploadID, "", bytes.NewReader(p), nil)
		_ = readBody(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("part %d %d", i+1, res.StatusCode)
		}
		etags[i] = res.Header.Get("ETag")
		if etags[i] != `"`+md5Hex(string(p))+`"` {
			t.Fatalf("part etag %s", etags[i])
		}
	}
	var xmlBody strings.Builder
	xmlBody.WriteString("<CompleteMultipartUpload>")
	for i, et := range etags {
		xmlBody.WriteString("<Part><PartNumber>" + itoa(i+1) + "</PartNumber><ETag>" + et + "</ETag></Part>")
	}
	xmlBody.WriteString("</CompleteMultipartUpload>")
	res = e.do(t, http.MethodPost, "/bkt/big?uploadId="+uploadID, "", strings.NewReader(xmlBody.String()), nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("complete %d %s", res.StatusCode, body)
	}
	gotETag := strings.Trim(res.Header.Get("ETag"), `"`)
	if !strings.HasSuffix(gotETag, "-3") {
		t.Fatalf("multipart etag %s", gotETag)
	}
	fullMD5 := md5Hex(string(cat))
	if strings.HasPrefix(gotETag, fullMD5) {
		t.Fatalf("etag matched body md5 %s", gotETag)
	}
	want, err := s3.MultipartETag([]string{md5Hex(string(parts[0])), md5Hex(string(parts[1])), md5Hex(string(parts[2]))})
	if err != nil {
		t.Fatal(err)
	}
	if gotETag != want {
		t.Fatalf("etag %s want %s", gotETag, want)
	}

	res = e.do(t, http.MethodGet, "/bkt/big", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, cat) {
		t.Fatalf("get multipart %d len %d", res.StatusCode, len(body))
	}
	start := partSize - 10
	end := partSize + 9
	res = e.do(t, http.MethodGet, "/bkt/big", "", nil, map[string]string{
		"Range": "bytes=" + itoa(start) + "-" + itoa(end),
	})
	body = readBody(t, res)
	if res.StatusCode != http.StatusPartialContent || len(body) != 20 {
		t.Fatalf("cross range %d len %d", res.StatusCode, len(body))
	}
	for i := 0; i < 10; i++ {
		if body[i] != 0x11 || body[10+i] != 0x22 {
			t.Fatalf("boundary bytes %x", body)
		}
	}

	res = e.do(t, http.MethodPost, "/bkt/other?uploads", "", nil, nil)
	body = readBody(t, res)
	id2 := xmlTag(t, string(body), "UploadId")
	res = e.do(t, http.MethodDelete, "/bkt/other?uploadId="+id2, "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("abort %d", res.StatusCode)
	}
	res = e.do(t, http.MethodPost, "/bkt/other?uploadId="+id2, "", strings.NewReader("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"abc\"</ETag></Part></CompleteMultipartUpload>"), nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusNotFound || !bytes.Contains(body, []byte("NoSuchUpload")) {
		t.Fatalf("complete aborted %d %s", res.StatusCode, body)
	}
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t, 1)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("first %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt?list-type=2", "", nil, nil)
	body := readBody(t, res)
	if res.StatusCode != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("SlowDown")) {
		t.Fatalf("limited %d %s", res.StatusCode, body)
	}
}

func TestPresignGetPutExpireAndBadSig(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/hello", "", strings.NewReader("hello"), map[string]string{"Content-Type": "text/plain"})
	_ = readBody(t, res)

	req, err := http.NewRequest(http.MethodGet, e.srv.URL+"/bkt/hello", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sigv4.Presign(req, e.cred, time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK || string(body) != "hello" {
		t.Fatalf("presign get %d %q", res.StatusCode, body)
	}

	put, err := http.NewRequest(http.MethodPut, e.srv.URL+"/bkt/pre", strings.NewReader("from-query"))
	if err != nil {
		t.Fatal(err)
	}
	put.Header.Set("Content-Type", "text/plain")
	if err := sigv4.Presign(put, e.cred, time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(put)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("presign put %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/pre", "", nil, nil)
	body = readBody(t, res)
	if string(body) != "from-query" || res.Header.Get("Content-Type") != "text/plain" {
		t.Fatalf("presign body %q type %s", body, res.Header.Get("Content-Type"))
	}

	expired, err := http.NewRequest(http.MethodGet, e.srv.URL+"/bkt/hello", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sigv4.Presign(expired, e.cred, 30*time.Second, time.Now().Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	res, err = http.DefaultClient.Do(expired)
	if err != nil {
		t.Fatal(err)
	}
	body = readBody(t, res)
	if res.StatusCode != http.StatusForbidden || !bytes.Contains(body, []byte("Request has expired")) {
		t.Fatalf("expired %d %s", res.StatusCode, body)
	}

	bad, err := http.NewRequest(http.MethodGet, e.srv.URL+"/bkt/hello", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sigv4.Presign(bad, e.cred, time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	q := bad.URL.Query()
	sig := q.Get("X-Amz-Signature")
	flip := "0"
	if strings.HasSuffix(sig, "0") {
		flip = "1"
	}
	q.Set("X-Amz-Signature", sig[:len(sig)-1]+flip)
	bad.URL.RawQuery = q.Encode()
	res, err = http.DefaultClient.Do(bad)
	if err != nil {
		t.Fatal(err)
	}
	body = readBody(t, res)
	if res.StatusCode != http.StatusForbidden || !bytes.Contains(body, []byte("SignatureDoesNotMatch")) {
		t.Fatalf("bad presign %d %s", res.StatusCode, body)
	}
}

func TestChunkedPutAndUploadPart(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)

	parts := [][]byte{[]byte("hello"), []byte(" chunked"), bytes.Repeat([]byte{0x7e}, 256<<10)}
	var plain []byte
	for _, p := range parts {
		plain = append(plain, p...)
	}
	req, err := http.NewRequest(http.MethodPut, e.srv.URL+"/bkt/ch", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(len(plain)))
	if err := sigv4.Sign(req, e.cred, sigv4.StreamingPayload, time.Now()); err != nil {
		t.Fatal(err)
	}
	auth, err := eSignedAuth(req)
	if err != nil {
		t.Fatal(err)
	}
	body := signedChunkBody(e.cred.SecretKey, auth, parts)
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("chunk put %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/ch", "", nil, nil)
	got := readBody(t, res)
	if !bytes.Equal(got, plain) {
		t.Fatalf("chunk get %d", len(got))
	}

	bad := append([]byte(nil), body...)
	idx := bytes.Index(bad, []byte(";chunk-signature="))
	pos := idx + len(";chunk-signature=") + 63
	if bad[pos] == 'a' {
		bad[pos] = 'b'
	} else {
		bad[pos] = 'a'
	}
	badReq, err := http.NewRequest(http.MethodPut, e.srv.URL+"/bkt/bad-chunk", nil)
	if err != nil {
		t.Fatal(err)
	}
	badReq.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(len(plain)))
	if err := sigv4.Sign(badReq, e.cred, sigv4.StreamingPayload, time.Now()); err != nil {
		t.Fatal(err)
	}
	badReq.Body = io.NopCloser(bytes.NewReader(bad))
	badReq.ContentLength = int64(len(bad))
	res, err = http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	b := readBody(t, res)
	if res.StatusCode != http.StatusForbidden || !bytes.Contains(b, []byte("SignatureDoesNotMatch")) {
		t.Fatalf("bad chunk %d %s", res.StatusCode, b)
	}
	res = e.do(t, http.MethodGet, "/bkt/bad-chunk", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("bad chunk committed %d", res.StatusCode)
	}

	ureq, err := http.NewRequest(http.MethodPut, e.srv.URL+"/bkt/unsigned", nil)
	if err != nil {
		t.Fatal(err)
	}
	ureq.Header.Set("X-Amz-Decoded-Content-Length", "11")
	if err := sigv4.Sign(ureq, e.cred, sigv4.StreamingUnsignedTrailer, time.Now()); err != nil {
		t.Fatal(err)
	}
	ub := unsignedChunkBody([][]byte{[]byte("hello"), []byte(" world")}, "x-amz-checksum-crc32:AAAAAA==")
	ureq.Body = io.NopCloser(bytes.NewReader(ub))
	ureq.ContentLength = int64(len(ub))
	res, err = http.DefaultClient.Do(ureq)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("unsigned chunk %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/unsigned", "", nil, nil)
	if string(readBody(t, res)) != "hello world" {
		t.Fatal("unsigned body")
	}

	res = e.do(t, http.MethodPost, "/bkt/mp?uploads", "", nil, nil)
	uploadID := xmlTag(t, string(readBody(t, res)), "UploadId")
	partBody := []byte("part-chunk")
	preq, err := http.NewRequest(http.MethodPut, e.srv.URL+"/bkt/mp?partNumber=1&uploadId="+uploadID, nil)
	if err != nil {
		t.Fatal(err)
	}
	preq.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(len(partBody)))
	if err := sigv4.Sign(preq, e.cred, sigv4.StreamingPayload, time.Now()); err != nil {
		t.Fatal(err)
	}
	pauth, err := eSignedAuth(preq)
	if err != nil {
		t.Fatal(err)
	}
	pb := signedChunkBody(e.cred.SecretKey, pauth, [][]byte{partBody})
	preq.Body = io.NopCloser(bytes.NewReader(pb))
	preq.ContentLength = int64(len(pb))
	res, err = http.DefaultClient.Do(preq)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("chunk part %d", res.StatusCode)
	}
	etag := res.Header.Get("ETag")
	complete := "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + etag + "</ETag></Part></CompleteMultipartUpload>"
	res = e.do(t, http.MethodPost, "/bkt/mp?uploadId="+uploadID, "", strings.NewReader(complete), nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("complete chunk part %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/mp", "", nil, nil)
	if string(readBody(t, res)) != "part-chunk" {
		t.Fatal("multipart chunk body")
	}
}

func TestCopyObject(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/other", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/src", "", strings.NewReader("alpha"), map[string]string{"Content-Type": "text/plain"})
	_ = readBody(t, res)
	etag := res.Header.Get("ETag")

	res = e.do(t, http.MethodPut, "/bkt/dst", "", nil, map[string]string{"X-Amz-Copy-Source": "/bkt/src"})
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("ETag") != etag || !bytes.Contains(body, []byte(strings.Trim(etag, `"`))) {
		t.Fatalf("copy %d etag %s body %s", res.StatusCode, res.Header.Get("ETag"), body)
	}
	res = e.do(t, http.MethodHead, "/bkt/dst", "", nil, nil)
	_ = readBody(t, res)
	if res.Header.Get("Content-Type") != "text/plain" || res.Header.Get("ETag") != etag {
		t.Fatalf("copy head type %s etag %s", res.Header.Get("Content-Type"), res.Header.Get("ETag"))
	}
	res = e.do(t, http.MethodGet, "/bkt/dst", "", nil, nil)
	if string(readBody(t, res)) != "alpha" {
		t.Fatal("copy body")
	}

	res = e.do(t, http.MethodPut, "/bkt/dst", "", strings.NewReader("zzz"), nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/dst", "", nil, map[string]string{"X-Amz-Copy-Source": "/bkt/src"})
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/bkt/dst", "", nil, nil)
	if string(readBody(t, res)) != "alpha" || res.Header.Get("ETag") != etag {
		t.Fatal("overwrite copy")
	}
	res = e.do(t, http.MethodGet, "/bkt/src", "", nil, nil)
	if string(readBody(t, res)) != "alpha" {
		t.Fatal("source damaged by copy")
	}

	res = e.do(t, http.MethodPut, "/other/c", "", nil, map[string]string{"X-Amz-Copy-Source": "/bkt/src"})
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/other/c", "", nil, nil)
	if res.StatusCode != http.StatusOK || string(readBody(t, res)) != "alpha" || res.Header.Get("ETag") != etag {
		t.Fatal("cross bucket copy")
	}

	res = e.do(t, http.MethodPut, "/bkt/repl", "", nil, map[string]string{
		"X-Amz-Copy-Source":        "/bkt/src",
		"X-Amz-Metadata-Directive": "REPLACE",
		"Content-Type":             "image/png",
	})
	_ = readBody(t, res)
	res = e.do(t, http.MethodHead, "/bkt/repl", "", nil, nil)
	_ = readBody(t, res)
	if res.Header.Get("Content-Type") != "image/png" || res.Header.Get("ETag") != etag {
		t.Fatalf("replace type %s etag %s", res.Header.Get("Content-Type"), res.Header.Get("ETag"))
	}
	res = e.do(t, http.MethodPut, "/bkt/kept", "", nil, map[string]string{
		"X-Amz-Copy-Source": "/bkt/src",
		"Content-Type":      "application/json",
	})
	_ = readBody(t, res)
	res = e.do(t, http.MethodHead, "/bkt/kept", "", nil, nil)
	_ = readBody(t, res)
	if res.Header.Get("Content-Type") != "text/plain" {
		t.Fatalf("copy directive kept %s", res.Header.Get("Content-Type"))
	}

	res = e.do(t, http.MethodPost, "/bkt/mp?uploads", "", nil, map[string]string{"Content-Type": "text/plain"})
	uploadID := xmlTag(t, string(readBody(t, res)), "UploadId")
	part1 := bytes.Repeat([]byte("a"), 5<<20)
	res = e.do(t, http.MethodPut, "/bkt/mp?partNumber=1&uploadId="+uploadID, "", bytes.NewReader(part1), nil)
	e1 := res.Header.Get("ETag")
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/mp?partNumber=2&uploadId="+uploadID, "", strings.NewReader("bb"), nil)
	e2 := res.Header.Get("ETag")
	_ = readBody(t, res)
	complete := "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + e1 + "</ETag></Part><Part><PartNumber>2</PartNumber><ETag>" + e2 + "</ETag></Part></CompleteMultipartUpload>"
	res = e.do(t, http.MethodPost, "/bkt/mp?uploadId="+uploadID, "", strings.NewReader(complete), nil)
	_ = readBody(t, res)
	mpETag := res.Header.Get("ETag")
	if !strings.Contains(mpETag, "-2") {
		t.Fatalf("mp etag %s", mpETag)
	}
	res = e.do(t, http.MethodPut, "/other/mp", "", nil, map[string]string{"X-Amz-Copy-Source": "/bkt/mp"})
	_ = readBody(t, res)
	if res.Header.Get("ETag") != mpETag {
		t.Fatalf("copied mp etag %s want %s", res.Header.Get("ETag"), mpETag)
	}
	res = e.do(t, http.MethodGet, "/other/mp", "", nil, nil)
	copied := readBody(t, res)
	if len(copied) != len(part1)+2 || string(copied[len(copied)-2:]) != "bb" || copied[0] != 'a' {
		t.Fatalf("copied multipart body len %d", len(copied))
	}

	res = e.do(t, http.MethodPut, "/bkt/ver", "", nil, map[string]string{"X-Amz-Copy-Source": "/bkt/src?versionId=1"})
	body = readBody(t, res)
	if res.StatusCode != http.StatusNotImplemented || !bytes.Contains(body, []byte("NotImplemented")) {
		t.Fatalf("versioned copy %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodPut, "/bkt/missing", "", nil, map[string]string{"X-Amz-Copy-Source": "/bkt/nope"})
	body = readBody(t, res)
	if res.StatusCode != http.StatusNotFound || !bytes.Contains(body, []byte("NoSuchKey")) {
		t.Fatalf("missing source %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodPut, "/bkt/bad", "", nil, map[string]string{
		"X-Amz-Copy-Source":        "/bkt/src",
		"X-Amz-Metadata-Directive": "NOPE",
	})
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad directive %d %s", res.StatusCode, body)
	}
}

func TestMultipartSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	cred := sigv4.Credentials{AccessKey: "AKIATEST", SecretKey: "secret-key", Region: "us-east-1", Service: "s3"}
	open := func() (*meta.Store, *httptest.Server, *env) {
		t.Helper()
		st, err := meta.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(s3.New(st, cred, 0))
		return st, srv, &env{srv: srv, cred: cred, dir: dir}
	}
	st, srv, e := open()
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPost, "/bkt/big?uploads", "", nil, map[string]string{"Content-Type": "text/plain"})
	uploadID := xmlTag(t, string(readBody(t, res)), "UploadId")
	res = e.do(t, http.MethodPut, "/bkt/big?partNumber=1&uploadId="+uploadID, "", strings.NewReader("persisted-part"), nil)
	etag := res.Header.Get("ETag")
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || etag == "" {
		t.Fatalf("part %d etag %s", res.StatusCode, etag)
	}
	res = e.do(t, http.MethodPost, "/bkt/other?uploads", "", nil, nil)
	abortID := xmlTag(t, string(readBody(t, res)), "UploadId")
	res = e.do(t, http.MethodPut, "/bkt/other?partNumber=1&uploadId="+abortID, "", strings.NewReader("abort-me"), nil)
	_ = readBody(t, res)
	srv.Close()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st, srv, e = open()
	defer srv.Close()
	defer st.Close()
	complete := "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + etag + "</ETag></Part></CompleteMultipartUpload>"
	res = e.do(t, http.MethodPost, "/bkt/big?uploadId="+uploadID, "", strings.NewReader(complete), nil)
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("ETag"), "-1") {
		t.Fatalf("complete after restart %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt/big", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || string(body) != "persisted-part" || res.Header.Get("Content-Type") != "text/plain" {
		t.Fatalf("get after restart %d %q type %s", res.StatusCode, body, res.Header.Get("Content-Type"))
	}
	res = e.do(t, http.MethodDelete, "/bkt/other?uploadId="+abortID, "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("abort after restart %d", res.StatusCode)
	}
	res = e.do(t, http.MethodPost, "/bkt/other?uploadId="+abortID, "", strings.NewReader(complete), nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusNotFound || !bytes.Contains(body, []byte("NoSuchUpload")) {
		t.Fatalf("complete aborted %d %s", res.StatusCode, body)
	}
}

type chunkAuth struct {
	amz, scopeDate, region, service, sig string
}

func eSignedAuth(req *http.Request) (chunkAuth, error) {
	amz := req.Header.Get("X-Amz-Date")
	auth := req.Header.Get("Authorization")
	i := strings.Index(auth, "Signature=")
	if i < 0 || len(amz) < 8 {
		return chunkAuth{}, io.ErrUnexpectedEOF
	}
	return chunkAuth{
		amz: amz, scopeDate: amz[:8], region: "us-east-1", service: "s3",
		sig: auth[i+len("Signature="):],
	}, nil
}

func signedChunkBody(secret string, auth chunkAuth, parts [][]byte) []byte {
	prev := auth.sig
	var b bytes.Buffer
	for _, p := range parts {
		sig := sigv4.SignChunk(secret, auth.amz, auth.scopeDate, auth.region, auth.service, prev, p)
		writeChunkLine(&b, len(p), sig, p)
		prev = sig
	}
	sig := sigv4.SignChunk(secret, auth.amz, auth.scopeDate, auth.region, auth.service, prev, nil)
	writeChunkLine(&b, 0, sig, nil)
	return b.Bytes()
}

func unsignedChunkBody(parts [][]byte, trailer string) []byte {
	var b bytes.Buffer
	for _, p := range parts {
		writeChunkLine(&b, len(p), "", p)
	}
	b.WriteString("0\r\n")
	if trailer != "" {
		b.WriteString(trailer)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

func writeChunkLine(b *bytes.Buffer, n int, sig string, data []byte) {
	b.WriteString(strconv.FormatInt(int64(n), 16))
	if sig != "" {
		b.WriteString(";chunk-signature=")
		b.WriteString(sig)
	}
	b.WriteString("\r\n")
	b.Write(data)
	b.WriteString("\r\n")
}

func md5Sum(s string) []byte {
	sum := md5.Sum([]byte(s))
	return sum[:]
}

func md5Hex(s string) string {
	return hex.EncodeToString(md5Sum(s))
}

func escapeKey(key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

func itoa(n int) string {
	return strconvItoa(n)
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
