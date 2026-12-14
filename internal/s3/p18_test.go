package s3_test

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kzxl/z-io/internal/meta"
	"github.com/kzxl/z-io/internal/sigv4"
)

func b64(p []byte) string { return base64.StdEncoding.EncodeToString(p) }

func sha1B64(p []byte) string {
	sum := sha1.Sum(p)
	return b64(sum[:])
}

func crc64B64(p []byte) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], meta.CRC64NVME(p))
	return b64(b[:])
}

func compositeSHA1(parts ...[]byte) string {
	var buf []byte
	for _, p := range parts {
		sum := sha1.Sum(p)
		buf = append(buf, sum[:]...)
	}
	sum := sha1.Sum(buf)
	return b64(sum[:]) + "-" + strconv.Itoa(len(parts))
}

func putCORS(t *testing.T, e *env, bucket, doc string) *http.Response {
	t.Helper()
	sum := md5.Sum([]byte(doc))
	return e.do(t, http.MethodPut, "/"+bucket+"?cors", "", strings.NewReader(doc), map[string]string{
		"Content-Md5":  b64(sum[:]),
		"Content-Type": "application/xml",
	})
}

func TestSHA1AndCRC64NVME(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	body := []byte("123456789")
	sha := sha1B64(body)
	crc := crc64B64(body)
	if crc64 := meta.CRC64NVME(body); crc64 != 0xAE8B14860A799888 {
		t.Fatalf("vector %x", crc64)
	}

	res = e.do(t, http.MethodPut, "/bkt/sha-bad", "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Sha1": b64(bytes.Repeat([]byte{1}, 20)),
	})
	msg := readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("BadDigest")) {
		t.Fatalf("sha1 mismatch %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodGet, "/bkt/sha-bad", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNotFound {
		t.Fatal("sha1 mismatch stored")
	}

	res = e.do(t, http.MethodPut, "/bkt/sha", "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Sha1": sha,
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Sha1") != sha || res.Header.Get("X-Amz-Checksum-Type") != "FULL_OBJECT" {
		t.Fatalf("sha1 put %d %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Sha1"))
	}
	res = e.do(t, http.MethodGet, "/bkt/sha", "", nil, map[string]string{"X-Amz-Checksum-Mode": "ENABLED"})
	if string(readBody(t, res)) != string(body) || res.Header.Get("X-Amz-Checksum-Sha1") != sha {
		t.Fatalf("sha1 get %s", res.Header.Get("X-Amz-Checksum-Sha1"))
	}
	res = e.do(t, http.MethodPut, "/bkt/sha-copy", "", nil, map[string]string{"X-Amz-Copy-Source": "/bkt/sha"})
	_ = readBody(t, res)
	res = e.do(t, http.MethodHead, "/bkt/sha-copy", "", nil, map[string]string{"X-Amz-Checksum-Mode": "ENABLED"})
	_ = readBody(t, res)
	if res.Header.Get("X-Amz-Checksum-Sha1") != sha {
		t.Fatalf("sha1 copy %s", res.Header.Get("X-Amz-Checksum-Sha1"))
	}

	res = e.do(t, http.MethodPut, "/bkt/crc", "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Crc64nvme": crc,
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Crc64nvme") != crc {
		t.Fatalf("crc64 put %d %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Crc64nvme"))
	}
	res = e.do(t, http.MethodGet, "/bkt/crc", "", nil, nil)
	if string(readBody(t, res)) != string(body) || res.Header.Get("X-Amz-Checksum-Crc64nvme") != "" {
		t.Fatal("crc64 without mode")
	}
	res = e.do(t, http.MethodHead, "/bkt/crc", "", nil, map[string]string{"X-Amz-Checksum-Mode": "ENABLED"})
	_ = readBody(t, res)
	if res.Header.Get("X-Amz-Checksum-Crc64nvme") != crc || res.Header.Get("X-Amz-Checksum-Type") != "FULL_OBJECT" {
		t.Fatalf("crc64 head %s %s", res.Header.Get("X-Amz-Checksum-Crc64nvme"), res.Header.Get("X-Amz-Checksum-Type"))
	}
	res = e.do(t, http.MethodPut, "/bkt/crc-comp", "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Algorithm": "CRC64NVME",
		"X-Amz-Checksum-Type":      "COMPOSITE",
	})
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("Composite")) {
		t.Fatalf("crc64 composite put %d %s", res.StatusCode, msg)
	}

	plain := []byte("hello world")
	req, err := http.NewRequest(http.MethodPut, e.srv.URL+"/bkt/sha-trail", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(len(plain)))
	req.Header.Set("X-Amz-Trailer", "x-amz-checksum-sha1")
	if err := sigv4.Sign(req, e.cred, sigv4.StreamingUnsignedTrailer, time.Now()); err != nil {
		t.Fatal(err)
	}
	raw := unsignedChunkBody([][]byte{plain}, "x-amz-checksum-sha1:"+sha1B64(plain))
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.ContentLength = int64(len(raw))
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Sha1") != sha1B64(plain) {
		t.Fatalf("sha1 trailer %d %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Sha1"))
	}
}

func TestMultipartChecksumMemory(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)

	res = e.do(t, http.MethodPost, "/bkt/sha?uploads", "", nil, map[string]string{
		"X-Amz-Checksum-Algorithm": "CRC64NVME",
		"X-Amz-Checksum-Type":      "COMPOSITE",
	})
	msg := readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("checksum type")) {
		t.Fatalf("create crc64 composite %d %s", res.StatusCode, msg)
	}

	body := []byte("123456789")
	sum := sha1B64(body)
	one := compositeSHA1(body)
	res = e.do(t, http.MethodPost, "/bkt/sha?uploads", "", nil, map[string]string{
		"X-Amz-Checksum-Algorithm": "SHA1",
	})
	msg = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Algorithm") != "SHA1" || res.Header.Get("X-Amz-Checksum-Type") != "COMPOSITE" {
		t.Fatalf("create sha1 %d %s %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Algorithm"), res.Header.Get("X-Amz-Checksum-Type"))
	}
	uploadID := xmlTag(t, string(msg), "UploadId")
	res = e.do(t, http.MethodGet, "/bkt?uploads", "", nil, nil)
	list := string(readBody(t, res))
	if !strings.Contains(list, "<ChecksumAlgorithm>SHA1</ChecksumAlgorithm>") || !strings.Contains(list, "<ChecksumType>COMPOSITE</ChecksumType>") {
		t.Fatalf("list uploads %s", list)
	}
	res = e.do(t, http.MethodPut, "/bkt/sha?partNumber=1&uploadId="+uploadID, "", bytes.NewReader(body), nil)
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("part checksum")) {
		t.Fatalf("part missing checksum %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodPut, "/bkt/sha?partNumber=1&uploadId="+uploadID, "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Crc32": "y/Q5Jg==",
	})
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("part wrong algo %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodPut, "/bkt/sha?partNumber=1&uploadId="+uploadID, "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Sha1": sum,
	})
	etag := res.Header.Get("ETag")
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Sha1") != sum {
		t.Fatalf("part sha1 %d %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Sha1"))
	}
	res = e.do(t, http.MethodGet, "/bkt/sha?uploadId="+uploadID, "", nil, nil)
	parts := string(readBody(t, res))
	if !strings.Contains(parts, "<ChecksumAlgorithm>SHA1</ChecksumAlgorithm>") || !strings.Contains(parts, "<ChecksumSHA1>"+sum+"</ChecksumSHA1>") {
		t.Fatalf("list parts %s", parts)
	}
	complete := "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + etag + "</ETag></Part></CompleteMultipartUpload>"
	res = e.do(t, http.MethodPost, "/bkt/sha?uploadId="+uploadID, "", strings.NewReader(complete), nil)
	msg = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Sha1") != one || res.Header.Get("X-Amz-Checksum-Type") != "COMPOSITE" || !bytes.Contains(msg, []byte("<ChecksumSHA1>"+one+"</ChecksumSHA1>")) {
		t.Fatalf("complete sha1 %d %s %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Sha1"), msg)
	}
	res = e.do(t, http.MethodGet, "/bkt/sha", "", nil, map[string]string{"X-Amz-Checksum-Mode": "ENABLED"})
	if string(readBody(t, res)) != string(body) || res.Header.Get("X-Amz-Checksum-Sha1") != one {
		t.Fatalf("stored sha1 composite %s", res.Header.Get("X-Amz-Checksum-Sha1"))
	}

	part1 := bytes.Repeat([]byte("a"), 5<<20)
	part2 := []byte("z")
	full := append(append([]byte{}, part1...), part2...)
	wantFull := crc64B64(full)
	res = e.do(t, http.MethodPost, "/bkt/crc?uploads", "", nil, map[string]string{
		"X-Amz-Checksum-Algorithm": "CRC64NVME",
	})
	msg = readBody(t, res)
	if res.Header.Get("X-Amz-Checksum-Type") != "FULL_OBJECT" {
		t.Fatalf("crc64 default type %s", res.Header.Get("X-Amz-Checksum-Type"))
	}
	uploadID = xmlTag(t, string(msg), "UploadId")
	res = e.do(t, http.MethodPut, "/bkt/crc?partNumber=1&uploadId="+uploadID, "", bytes.NewReader(part1), map[string]string{
		"X-Amz-Checksum-Crc64nvme": crc64B64(part1),
	})
	e1 := res.Header.Get("ETag")
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/crc?partNumber=2&uploadId="+uploadID, "", bytes.NewReader(part2), map[string]string{
		"X-Amz-Checksum-Crc64nvme": crc64B64(part2),
	})
	e2 := res.Header.Get("ETag")
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/bkt/crc?uploadId="+uploadID, "", nil, nil)
	listed := string(readBody(t, res))
	if !strings.Contains(listed, "<ChecksumCRC64NVME>"+crc64B64(part1)+"</ChecksumCRC64NVME>") || !strings.Contains(listed, "<ChecksumCRC64NVME>"+crc64B64(part2)+"</ChecksumCRC64NVME>") {
		t.Fatalf("crc64 parts %s", listed)
	}
	complete = "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + e1 + "</ETag></Part><Part><PartNumber>2</PartNumber><ETag>" + e2 + "</ETag></Part></CompleteMultipartUpload>"
	res = e.do(t, http.MethodPost, "/bkt/crc?uploadId="+uploadID, "", strings.NewReader(complete), map[string]string{
		"X-Amz-Checksum-Crc64nvme": wantFull + "-2",
		"X-Amz-Checksum-Type":      "COMPOSITE",
	})
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("crc64 composite complete %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodPost, "/bkt/crc?uploadId="+uploadID, "", strings.NewReader(complete), nil)
	msg = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Crc64nvme") != wantFull || res.Header.Get("X-Amz-Checksum-Type") != "FULL_OBJECT" {
		t.Fatalf("crc64 complete %d %s %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Crc64nvme"), msg)
	}
	res = e.do(t, http.MethodGet, "/bkt/crc", "", nil, map[string]string{"X-Amz-Checksum-Mode": "ENABLED"})
	got := readBody(t, res)
	if !bytes.Equal(got, full) || res.Header.Get("X-Amz-Checksum-Crc64nvme") != wantFull {
		t.Fatalf("crc64 get len %d %s", len(got), res.Header.Get("X-Amz-Checksum-Crc64nvme"))
	}

	res = e.do(t, http.MethodPost, "/bkt/loose?uploads", "", nil, nil)
	uploadID = xmlTag(t, string(readBody(t, res)), "UploadId")
	res = e.do(t, http.MethodPut, "/bkt/loose?partNumber=1&uploadId="+uploadID, "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Sha1": sum,
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("loose part %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/loose?uploadId="+uploadID, "", nil, nil)
	loose := string(readBody(t, res))
	if strings.Contains(loose, "<ChecksumAlgorithm>") || !strings.Contains(loose, "<ChecksumSHA1>"+sum+"</ChecksumSHA1>") {
		t.Fatalf("loose part checksum %s", loose)
	}
}

func TestBucketCORS(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt?cors", "", strings.NewReader("<CORSConfiguration></CORSConfiguration>"), nil)
	msg := readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("Content-MD5")) {
		t.Fatalf("missing md5 %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodGet, "/missing?cors", "", nil, nil)
	msg = readBody(t, res)
	if res.StatusCode != http.StatusNotFound || !bytes.Contains(msg, []byte("NoSuchBucket")) {
		t.Fatalf("missing bucket %d %s", res.StatusCode, msg)
	}
	preflight := func(origin, method string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodOptions, e.srv.URL+"/bkt/obj", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", method)
		req.Header.Set("Access-Control-Request-Headers", "authorization")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = readBody(t, res)
		return res
	}
	res = preflight("https://app.example", "PUT")
	if res.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("fallback %s", res.Header.Get("Access-Control-Allow-Origin"))
	}
	res = e.do(t, http.MethodGet, "/bkt?cors", "", nil, nil)
	msg = readBody(t, res)
	if res.StatusCode != http.StatusNotFound || !bytes.Contains(msg, []byte("NoSuchCORSConfiguration")) {
		t.Fatalf("no cors %d %s", res.StatusCode, msg)
	}
	bad := "<CORSConfiguration><CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>NOPE</AllowedMethod></CORSRule></CORSConfiguration>"
	res = putCORS(t, e, "bkt", bad)
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("MalformedXML")) {
		t.Fatalf("bad rule %d %s", res.StatusCode, msg)
	}
	doc := `<CORSConfiguration><CORSRule><AllowedOrigin>https://app.example</AllowedOrigin><AllowedOrigin>https://*.example.com</AllowedOrigin><AllowedMethod>GET</AllowedMethod><AllowedMethod>PUT</AllowedMethod><AllowedHeader>*</AllowedHeader><ExposeHeader>ETag</ExposeHeader><MaxAgeSeconds>300</MaxAgeSeconds></CORSRule></CORSConfiguration>`
	res = putCORS(t, e, "bkt", doc)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put cors %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt?cors", "", nil, nil)
	stored := string(readBody(t, res))
	if res.StatusCode != http.StatusOK || !strings.Contains(stored, "https://app.example") || !strings.Contains(stored, "https://*.example.com") {
		t.Fatalf("get cors %d %s", res.StatusCode, stored)
	}
	res = preflight("https://app.example", "PUT")
	if res.StatusCode != http.StatusNoContent || res.Header.Get("Access-Control-Allow-Origin") != "https://app.example" || !strings.Contains(res.Header.Get("Access-Control-Allow-Methods"), "PUT") || res.Header.Get("Access-Control-Max-Age") != "300" || res.Header.Get("Access-Control-Expose-Headers") != "ETag" {
		t.Fatalf("bucket preflight %d origin %s methods %s age %s expose %s", res.StatusCode, res.Header.Get("Access-Control-Allow-Origin"), res.Header.Get("Access-Control-Allow-Methods"), res.Header.Get("Access-Control-Max-Age"), res.Header.Get("Access-Control-Expose-Headers"))
	}
	res = preflight("https://a.example.com", "GET")
	if res.Header.Get("Access-Control-Allow-Origin") != "https://a.example.com" {
		t.Fatalf("wildcard %s", res.Header.Get("Access-Control-Allow-Origin"))
	}
	res = preflight("https://app.example", "DELETE")
	if res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("method miss %s", res.Header.Get("Access-Control-Allow-Origin"))
	}
	res = preflight("https://evil.example", "GET")
	if res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("origin miss %s", res.Header.Get("Access-Control-Allow-Origin"))
	}
	res = e.do(t, http.MethodPut, "/bkt/obj", "", strings.NewReader("x"), map[string]string{"Origin": "https://app.example"})
	_ = readBody(t, res)
	if res.Header.Get("Access-Control-Allow-Origin") != "https://app.example" {
		t.Fatalf("actual %s", res.Header.Get("Access-Control-Allow-Origin"))
	}
	res = e.do(t, http.MethodPost, "/zio/v1/gc", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/bkt?cors", "", nil, nil)
	if !strings.Contains(string(readBody(t, res)), "https://app.example") {
		t.Fatal("cors dropped by gc")
	}
	res = e.do(t, http.MethodDelete, "/bkt?cors", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete cors %d", res.StatusCode)
	}
	res = preflight("https://evil.example", "GET")
	if res.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("fallback after delete %s", res.Header.Get("Access-Control-Allow-Origin"))
	}

	off := newEnvCORS(t, "off")
	res = off.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	res = putCORS(t, off, "bkt", doc)
	_ = readBody(t, res)
	req, err := http.NewRequest(http.MethodOptions, off.srv.URL+"/bkt/obj", nil)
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
	if res.Header.Get("Access-Control-Allow-Origin") != "https://app.example" {
		t.Fatalf("bucket cors with global off %s", res.Header.Get("Access-Control-Allow-Origin"))
	}
}
