package s3_test

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kzxl/z-io/internal/sigv4"
)

func TestACLAndTagging(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, map[string]string{"X-Amz-Acl": "public-read"})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("create %d", res.StatusCode)
	}
	res = e.do(t, http.MethodPut, "/bkt/hello", "", strings.NewReader("hello"), map[string]string{
		"X-Amz-Acl":     "public-read",
		"X-Amz-Tagging": "env=prod&team=zio",
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put %d", res.StatusCode)
	}
	res = e.do(t, http.MethodPut, "/bkt/secret", "", strings.NewReader("nope"), nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("secret put %d", res.StatusCode)
	}

	if body, status := unsigned(t, e, http.MethodGet, "/bkt/hello"); status != http.StatusOK || string(body) != "hello" {
		t.Fatalf("anon get %d %q", status, body)
	}
	if _, status := unsigned(t, e, http.MethodHead, "/bkt/hello"); status != http.StatusOK {
		t.Fatalf("anon head %d", status)
	}
	if body, status := unsigned(t, e, http.MethodGet, "/bkt/secret"); status != http.StatusForbidden || !bytes.Contains(body, []byte("AccessDenied")) {
		t.Fatalf("anon secret %d %s", status, body)
	}
	if body, status := unsigned(t, e, http.MethodPut, "/bkt/hello", strings.NewReader("x")); status != http.StatusForbidden || !bytes.Contains(body, []byte("AccessDenied")) {
		t.Fatalf("anon put %d %s", status, body)
	}
	if body, status := unsigned(t, e, http.MethodGet, "/bkt"); status != http.StatusOK || !bytes.Contains(body, []byte("<Key>hello</Key>")) {
		t.Fatalf("anon list %d %s", status, body)
	}
	if body, status := unsigned(t, e, http.MethodGet, "/"); status != http.StatusForbidden {
		t.Fatalf("anon list buckets %d %s", status, body)
	}

	res = e.do(t, http.MethodPut, "/bkt?acl", "", nil, map[string]string{"X-Amz-Acl": "private"})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put bucket acl %d", res.StatusCode)
	}
	if body, status := unsigned(t, e, http.MethodGet, "/bkt"); status != http.StatusForbidden || !bytes.Contains(body, []byte("AccessDenied")) {
		t.Fatalf("list after private %d %s", status, body)
	}
	if body, status := unsigned(t, e, http.MethodGet, "/bkt/hello"); status != http.StatusOK || string(body) != "hello" {
		t.Fatalf("object still public %d %q", status, body)
	}

	res = e.do(t, http.MethodGet, "/bkt/hello?acl", "", nil, nil)
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Acl") != "public-read" || !bytes.Contains(body, []byte("AllUsers")) || !bytes.Contains(body, []byte("READ")) {
		t.Fatalf("get acl %d %s %s", res.StatusCode, res.Header.Get("X-Amz-Acl"), body)
	}
	res = e.do(t, http.MethodPut, "/bkt/hello?acl", "", nil, map[string]string{"X-Amz-Acl": "private"})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put object acl %d", res.StatusCode)
	}
	if _, status := unsigned(t, e, http.MethodGet, "/bkt/hello"); status != http.StatusForbidden {
		t.Fatalf("acl revoke %d", status)
	}
	res = e.do(t, http.MethodPut, "/bkt/hello?acl", "", nil, map[string]string{"X-Amz-Acl": "nope"})
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(body, []byte("InvalidArgument")) {
		t.Fatalf("bad acl %d %s", res.StatusCode, body)
	}

	res = e.do(t, http.MethodGet, "/bkt/hello?tagging", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(">env<")) || !bytes.Contains(body, []byte(">prod<")) || !bytes.Contains(body, []byte(">team<")) {
		t.Fatalf("get tags %d %s", res.StatusCode, body)
	}
	tagXML := `<Tagging><TagSet><Tag><Key>color</Key><Value>blue</Value></Tag></TagSet></Tagging>`
	sum := md5.Sum([]byte(tagXML))
	res = e.do(t, http.MethodPut, "/bkt/hello?tagging", "", strings.NewReader(tagXML), map[string]string{
		"Content-Md5": base64.StdEncoding.EncodeToString(sum[:]),
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put tags %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/hello?tagging", "", nil, nil)
	body = readBody(t, res)
	if !bytes.Contains(body, []byte(">color<")) || bytes.Contains(body, []byte(">env<")) {
		t.Fatalf("replaced tags %s", body)
	}
	res = e.do(t, http.MethodDelete, "/bkt/hello?tagging", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete tags %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/hello?tagging", "", nil, nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK || bytes.Contains(body, []byte("<Key>")) {
		t.Fatalf("empty tags %d %s", res.StatusCode, body)
	}

	bktXML := `<Tagging><TagSet><Tag><Key>site</Key><Value>lab</Value></Tag></TagSet></Tagging>`
	bsum := md5.Sum([]byte(bktXML))
	res = e.do(t, http.MethodPut, "/bkt?tagging", "", strings.NewReader(bktXML), map[string]string{
		"Content-Md5": base64.StdEncoding.EncodeToString(bsum[:]),
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("bucket tags %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt?tagging", "", nil, nil)
	body = readBody(t, res)
	if !bytes.Contains(body, []byte(">site<")) || !bytes.Contains(body, []byte(">lab<")) {
		t.Fatalf("get bucket tags %s", body)
	}
	res = e.do(t, http.MethodPut, "/bkt?tagging", "", strings.NewReader(bktXML), nil)
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(body, []byte("Content-MD5")) {
		t.Fatalf("missing md5 %d %s", res.StatusCode, body)
	}

	res = e.do(t, http.MethodPut, "/bkt/copied", "", nil, map[string]string{
		"X-Amz-Copy-Source":        "/bkt/hello",
		"X-Amz-Tagging-Directive":  "REPLACE",
		"X-Amz-Tagging":            "color=red",
		"X-Amz-Metadata-Directive": "COPY",
		"X-Amz-Acl":                "public-read",
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("copy %d", res.StatusCode)
	}
	if body, status := unsigned(t, e, http.MethodGet, "/bkt/copied"); status != http.StatusOK || string(body) != "hello" {
		t.Fatalf("copied anon %d %q", status, body)
	}
	res = e.do(t, http.MethodGet, "/bkt/copied?tagging", "", nil, nil)
	body = readBody(t, res)
	if !bytes.Contains(body, []byte(">red<")) {
		t.Fatalf("copy tags %s", body)
	}
	res = e.do(t, http.MethodPut, "/bkt/copied2", "", nil, map[string]string{
		"X-Amz-Copy-Source": "/bkt/copied",
		"X-Amz-Tagging":     "should=fail",
	})
	body = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("copy tagging without replace %d %s", res.StatusCode, body)
	}

	res = e.do(t, http.MethodPost, "/bkt/mp?uploads", "", nil, map[string]string{
		"X-Amz-Acl":     "public-read",
		"X-Amz-Tagging": "mp=1",
	})
	body = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("initiate %d %s", res.StatusCode, body)
	}
	uploadID := xmlTag(t, string(body), "UploadId")
	res = e.do(t, http.MethodPut, "/bkt/mp?partNumber=1&uploadId="+uploadID, "", strings.NewReader("xyz"), nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("part %d", res.StatusCode)
	}
	etag := res.Header.Get("ETag")
	complete := "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + etag + "</ETag></Part></CompleteMultipartUpload>"
	res = e.do(t, http.MethodPost, "/bkt/mp?uploadId="+uploadID, "", strings.NewReader(complete), nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("complete %d", res.StatusCode)
	}
	if body, status := unsigned(t, e, http.MethodGet, "/bkt/mp"); status != http.StatusOK || string(body) != "xyz" {
		t.Fatalf("mp anon %d %q", status, body)
	}
	res = e.do(t, http.MethodGet, "/bkt/mp?tagging", "", nil, nil)
	body = readBody(t, res)
	if !bytes.Contains(body, []byte(">mp<")) {
		t.Fatalf("mp tags %s", body)
	}

	bad := e.cred
	bad.SecretKey = "nope"
	req, err := http.NewRequest(http.MethodGet, e.srv.URL+"/bkt/hello", nil)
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
		t.Fatalf("bad sig on public object %d %s", res.StatusCode, body)
	}
}

func unsigned(t *testing.T, e *env, method, path string, body ...io.Reader) ([]byte, int) {
	t.Helper()
	var r io.Reader
	if len(body) > 0 {
		r = body[0]
	}
	req, err := http.NewRequest(method, e.srv.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b := readBody(t, res)
	return b, res.StatusCode
}
