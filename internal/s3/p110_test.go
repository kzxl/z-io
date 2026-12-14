package s3_test

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kzxl/z-io/internal/meta"
	"github.com/kzxl/z-io/internal/s3"
	"github.com/kzxl/z-io/internal/sigv4"
)

func TestWebsiteRouting(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, map[string]string{"X-Amz-Acl": "public-read"})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("bucket %d", res.StatusCode)
	}
	putPublic := func(key, body string) {
		t.Helper()
		res := e.do(t, http.MethodPut, "/bkt/"+key, "", strings.NewReader(body), map[string]string{"X-Amz-Acl": "public-read"})
		_ = readBody(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("put %s %d", key, res.StatusCode)
		}
	}
	putPublic("index.html", "INDEX")
	putPublic("dir/index.html", "DIR")
	putPublic("error.html", "ERR")
	res = e.do(t, http.MethodPut, "/bkt/secret", "", strings.NewReader("nope"), nil)
	_ = readBody(t, res)

	web := `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><ErrorDocument><Key>error.html</Key></ErrorDocument><RoutingRules><RoutingRule><Condition><KeyPrefixEquals>go/</KeyPrefixEquals></Condition><Redirect><HostName>example.com</HostName><Protocol>https</Protocol><ReplaceKeyPrefixWith>moved/</ReplaceKeyPrefixWith></Redirect></RoutingRule></RoutingRules></WebsiteConfiguration>`
	res = putMD5(t, e, http.MethodPut, "/bkt?website", web)
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put website %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt?website", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("index.html")) || !bytes.Contains(body, []byte("error.html")) || !bytes.Contains(body, []byte("example.com")) {
		t.Fatalf("get website %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodPut, "/bkt?website", "", strings.NewReader(web), nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing md5 %d %s", res.StatusCode, body)
	}

	if body, status := unsigned(t, e, http.MethodGet, "/bkt"); status != http.StatusOK || string(body) != "INDEX" {
		t.Fatalf("root %d %q", status, body)
	}
	if body, status := unsigned(t, e, http.MethodGet, "/bkt/dir/"); status != http.StatusOK || string(body) != "DIR" {
		t.Fatalf("dir %d %q", status, body)
	}
	if body, status := unsigned(t, e, http.MethodHead, "/bkt/dir/"); status != http.StatusOK {
		t.Fatalf("head dir %d %s", status, body)
	}
	if body, status := unsigned(t, e, http.MethodGet, "/bkt/missing"); status != http.StatusNotFound || string(body) != "ERR" {
		t.Fatalf("error doc %d %q", status, body)
	}
	if body, status := unsigned(t, e, http.MethodGet, "/bkt/secret"); status != http.StatusForbidden {
		t.Fatalf("secret %d %s", status, body)
	}
	if body, status := unsigned(t, e, http.MethodGet, "/bkt?list-type=2"); status != http.StatusOK || !bytes.Contains(body, []byte("<Key>index.html</Key>")) {
		t.Fatalf("list still works %d %s", status, body)
	}
	res = e.do(t, http.MethodGet, "/bkt", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("<Key>secret</Key>")) {
		t.Fatalf("auth list %d %s", res.StatusCode, body)
	}
	status, loc := noFollow(t, e, "/bkt/go/a")
	if status != http.StatusMovedPermanently || loc != "https://example.com/moved/a" {
		t.Fatalf("route %d %s", status, loc)
	}

	all := `<WebsiteConfiguration><RedirectAllRequestsTo><HostName>other.example</HostName><Protocol>https</Protocol></RedirectAllRequestsTo></WebsiteConfiguration>`
	res = putMD5(t, e, http.MethodPut, "/bkt?website", all)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("redirect all %d", res.StatusCode)
	}
	status, loc = noFollow(t, e, "/bkt/index.html")
	if status != http.StatusMovedPermanently || loc != "https://other.example/index.html" {
		t.Fatalf("all %d %s", status, loc)
	}
	res = putMD5(t, e, http.MethodPut, "/bkt?website", `<WebsiteConfiguration><Nope/></WebsiteConfiguration>`)
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad website %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodDelete, "/bkt?website", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt?website", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusNotFound || !bytes.Contains(body, []byte("NoSuchWebsiteConfiguration")) {
		t.Fatalf("gone %d %s", res.StatusCode, body)
	}
	if body, status := unsigned(t, e, http.MethodGet, "/bkt"); status != http.StatusOK || !bytes.Contains(body, []byte("<Key>index.html</Key>")) {
		t.Fatalf("list after delete %d %s", status, body)
	}
}

func TestNotificationAndLifecycleConfig(t *testing.T) {
	dir := t.TempDir()
	cred := sigv4.Credentials{AccessKey: "AKIATEST", SecretKey: "secret-key", Region: "us-east-1", Service: "s3"}
	hook := make(chan string, 1)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		hook <- string(b)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hs.Close()
	st, err := meta.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	h := s3.New(st, cred, 0)
	h.SetNotifyWebhook(hs.URL)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	e := &env{srv: srv, cred: cred, dir: dir}

	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/bkt?notification", "", nil, nil)
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("NotificationConfiguration")) {
		t.Fatalf("empty note %d %s", res.StatusCode, body)
	}
	note := `<NotificationConfiguration><TopicConfiguration><Topic>arn:example</Topic><Event>s3:ObjectCreated:*</Event></TopicConfiguration></NotificationConfiguration>`
	res = putMD5(t, e, http.MethodPut, "/bkt?notification", note)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put note %d", res.StatusCode)
	}
	res = e.do(t, http.MethodPut, "/bkt/hello", "", strings.NewReader("hi"), nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put obj %d", res.StatusCode)
	}
	select {
	case got := <-hook:
		if !strings.Contains(got, `"bucket":"bkt"`) || !strings.Contains(got, `"key":"hello"`) || !strings.Contains(got, "ObjectCreated:Put") {
			t.Fatalf("hook %s", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("webhook timed out")
	}
	res = e.do(t, http.MethodGet, "/bkt?notification", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("TopicConfiguration")) {
		t.Fatalf("get note %d %s", res.StatusCode, body)
	}
	srv.Close()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = meta.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	doc, err := st.Notification("bkt")
	if err != nil || !strings.Contains(doc, "arn:example") {
		t.Fatalf("persist %v %s", err, doc)
	}

	h = s3.New(st, cred, 0)
	srv = httptest.NewServer(h)
	defer srv.Close()
	e = &env{srv: srv, cred: cred, dir: dir}
	life := `<LifecycleConfiguration><Rule><ID>a</ID><Status>Enabled</Status><Prefix>logs/</Prefix><Expiration><Days>30</Days></Expiration><AbortIncompleteMultipartUpload><DaysAfterInitiation>7</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>`
	res = putMD5(t, e, http.MethodPut, "/bkt?lifecycle", life)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put life %d %s", res.StatusCode, body)
	}
	res = putMD5(t, e, http.MethodPut, "/bkt?lifecycle", `<LifecycleConfiguration><Rule><Status>Enabled</Status><Expiration><Date>2020-01-01T00:00:00.000Z</Date></Expiration></Rule></LifecycleConfiguration>`)
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("date %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt?lifecycle", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("logs/")) || !bytes.Contains(body, []byte(">30<")) || !bytes.Contains(body, []byte(">7<")) {
		t.Fatalf("get life %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodDelete, "/bkt?lifecycle", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("del life %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt?lifecycle", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusNotFound || !bytes.Contains(body, []byte("NoSuchLifecycleConfiguration")) {
		t.Fatalf("life gone %d %s", res.StatusCode, body)
	}
}

func TestSSERoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	dir := t.TempDir()
	st, srv, e := openSSE(t, dir, key)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	plain := "sse-plain-secret-text"
	sum := sha256.Sum256([]byte(plain))
	res = e.do(t, http.MethodPut, "/bkt/secret", "", strings.NewReader(plain), map[string]string{
		"X-Amz-Server-Side-Encryption": "AES256",
		"X-Amz-Checksum-Sha256":        base64.StdEncoding.EncodeToString(sum[:]),
		"Content-Md5":                  base64.StdEncoding.EncodeToString(md5Sum(plain)),
	})
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Server-Side-Encryption") != "AES256" || res.Header.Get("ETag") != `"`+md5Hex(plain)+`"` {
		t.Fatalf("put %d etag %s sse %s", res.StatusCode, res.Header.Get("ETag"), res.Header.Get("X-Amz-Server-Side-Encryption"))
	}
	_ = readBody(t, res)
	vol, err := os.ReadFile(filepath.Join(dir, "volume.dat"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(vol, []byte(plain)) {
		t.Fatal("plaintext stored in the volume")
	}
	res = e.do(t, http.MethodGet, "/bkt/secret", "", nil, map[string]string{"X-Amz-Checksum-Mode": "ENABLED"})
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK || string(body) != plain || res.Header.Get("X-Amz-Server-Side-Encryption") != "AES256" {
		t.Fatalf("get %d %q %s", res.StatusCode, body, res.Header.Get("X-Amz-Server-Side-Encryption"))
	}
	if res.Header.Get("X-Amz-Checksum-Sha256") != base64.StdEncoding.EncodeToString(sum[:]) {
		t.Fatalf("checksum %s", res.Header.Get("X-Amz-Checksum-Sha256"))
	}
	res = e.do(t, http.MethodHead, "/bkt/secret", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Server-Side-Encryption") != "AES256" || res.Header.Get("Content-Length") != "21" {
		t.Fatalf("head %d len %s", res.StatusCode, res.Header.Get("Content-Length"))
	}
	res = e.do(t, http.MethodGet, "/bkt/secret", "", nil, map[string]string{"Range": "bytes=4-8"})
	body = readBody(t, res)
	if res.StatusCode != http.StatusPartialContent || string(body) != "plain" {
		t.Fatalf("range %d %q", res.StatusCode, body)
	}
	res = e.do(t, http.MethodPut, "/bkt/copy", "", nil, map[string]string{"X-Amz-Copy-Source": "/bkt/secret"})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Server-Side-Encryption") != "AES256" {
		t.Fatalf("copy %d %s", res.StatusCode, res.Header.Get("X-Amz-Server-Side-Encryption"))
	}
	res = e.do(t, http.MethodGet, "/bkt/copy", "", nil, nil)
	body = readBody(t, res)
	if string(body) != plain {
		t.Fatalf("copy get %q", body)
	}
	res = e.do(t, http.MethodPut, "/bkt/plain", "", strings.NewReader("clear"), nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/reenc", "", nil, map[string]string{
		"X-Amz-Copy-Source":            "/bkt/plain",
		"X-Amz-Server-Side-Encryption": "AES256",
	})
	body = readBody(t, res)
	if res.StatusCode != http.StatusNotImplemented {
		t.Fatalf("reenc %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodPut, "/bkt/kms", "", strings.NewReader("x"), map[string]string{"X-Amz-Server-Side-Encryption": "aws:kms"})
	body = readBody(t, res)
	if res.StatusCode != http.StatusNotImplemented || !bytes.Contains(body, []byte("NotImplemented")) {
		t.Fatalf("kms %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodPost, "/bkt/mp?uploads", "", nil, map[string]string{"X-Amz-Server-Side-Encryption": "AES256"})
	body = readBody(t, res)
	if res.StatusCode != http.StatusNotImplemented {
		t.Fatalf("mp %d %s", res.StatusCode, body)
	}

	ckey := bytes.Repeat([]byte{9}, 32)
	res = e.do(t, http.MethodPut, "/bkt/c", "", strings.NewReader("customer-secret"), customerHeaders(ckey, false))
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Server-Side-Encryption-Customer-Algorithm") != "AES256" {
		t.Fatalf("sse-c put %d %s", res.StatusCode, res.Header.Get("X-Amz-Server-Side-Encryption-Customer-Algorithm"))
	}
	res = e.do(t, http.MethodGet, "/bkt/c", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("sse-c missing %d %s", res.StatusCode, body)
	}
	wrong := customerHeaders(bytes.Repeat([]byte{8}, 32), false)
	res = e.do(t, http.MethodGet, "/bkt/c", "", nil, wrong)
	body = readBody(t, res)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("sse-c wrong %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt/c", "", nil, customerHeaders(ckey, false))
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || string(body) != "customer-secret" {
		t.Fatalf("sse-c get %d %q", res.StatusCode, body)
	}
	hdr := customerHeaders(ckey, true)
	hdr["X-Amz-Copy-Source"] = "/bkt/c"
	res = e.do(t, http.MethodPut, "/bkt/c-copy", "", nil, hdr)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Server-Side-Encryption-Customer-Algorithm") != "AES256" {
		t.Fatalf("sse-c copy2 %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodGet, "/bkt/c-copy", "", nil, customerHeaders(ckey, false))
	body = readBody(t, res)
	if string(body) != "customer-secret" {
		t.Fatalf("sse-c copy get %q", body)
	}

	if _, err := st.GC(); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, srv, e = openSSE(t, dir, key)
	res = e.do(t, http.MethodGet, "/bkt/secret", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || string(body) != plain {
		t.Fatalf("after gc %d %q", res.StatusCode, body)
	}
	srv.Close()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, srv, e = openSSE(t, dir, nil)
	defer srv.Close()
	defer st.Close()
	res = e.do(t, http.MethodGet, "/bkt/secret", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing server key %d %s", res.StatusCode, body)
	}
	res = e.do(t, http.MethodPut, "/bkt/no-key", "", strings.NewReader("x"), map[string]string{"X-Amz-Server-Side-Encryption": "AES256"})
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("put without key %d %s", res.StatusCode, body)
	}
}

func openSSE(t *testing.T, dir string, key []byte) (*meta.Store, *httptest.Server, *env) {
	t.Helper()
	st, err := meta.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cred := sigv4.Credentials{AccessKey: "AKIATEST", SecretKey: "secret-key", Region: "us-east-1", Service: "s3"}
	h := s3.New(st, cred, 0)
	if err := h.SetSSEKey(key); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	return st, srv, &env{srv: srv, cred: cred, dir: dir}
}

func putMD5(t *testing.T, e *env, method, path, body string) *http.Response {
	t.Helper()
	sum := md5.Sum([]byte(body))
	return e.do(t, method, path, "", strings.NewReader(body), map[string]string{
		"Content-Md5": base64.StdEncoding.EncodeToString(sum[:]),
	})
}

func noFollow(t *testing.T, e *env, path string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode, res.Header.Get("Location")
}

func customerHeaders(key []byte, copySource bool) map[string]string {
	sum := md5.Sum(key)
	prefix := "X-Amz-Server-Side-Encryption-Customer-"
	if copySource {
		prefix = "X-Amz-Copy-Source-Server-Side-Encryption-Customer-"
	}
	return map[string]string{
		prefix + "Algorithm": "AES256",
		prefix + "Key":       base64.StdEncoding.EncodeToString(key),
		prefix + "Key-Md5":   base64.StdEncoding.EncodeToString(sum[:]),
	}
}
