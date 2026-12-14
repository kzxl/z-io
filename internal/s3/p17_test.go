package s3_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func compositeCRC32(parts ...[]byte) string {
	var buf []byte
	for _, p := range parts {
		sum := crc32.ChecksumIEEE(p)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], sum)
		buf = append(buf, b[:]...)
	}
	sum := crc32.ChecksumIEEE(buf)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], sum)
	return base64.StdEncoding.EncodeToString(b[:]) + "-" + strconv.Itoa(len(parts))
}

func xmlTags(body, tag string) []string {
	var out []string
	rest := body
	open := "<" + tag + ">"
	close := "</" + tag + ">"
	for {
		i := strings.Index(rest, open)
		if i < 0 {
			break
		}
		rest = rest[i+len(open):]
		j := strings.Index(rest, close)
		if j < 0 {
			break
		}
		out = append(out, rest[:j])
		rest = rest[j+len(close):]
	}
	return out
}

func TestListMultipartUploadsAndParts(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodGet, "/missing?uploads", "", nil, nil)
	msg := readBody(t, res)
	if res.StatusCode != http.StatusNotFound || !bytes.Contains(msg, []byte("NoSuchBucket")) {
		t.Fatalf("missing bucket %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/bkt?uploads", "", nil, nil)
	body := string(readBody(t, res))
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "<IsTruncated>false</IsTruncated>") || strings.Contains(body, "<Upload>") {
		t.Fatalf("empty list %d %s", res.StatusCode, body)
	}

	keys := []string{"a/x", "a/y", "b", "same", "same"}
	ids := map[string][]string{}
	for _, key := range keys {
		res = e.do(t, http.MethodPost, "/bkt/"+key+"?uploads", "", nil, nil)
		id := xmlTag(t, string(readBody(t, res)), "UploadId")
		ids[key] = append(ids[key], id)
		res = e.do(t, http.MethodPut, "/bkt/"+key+"?partNumber=1&uploadId="+id, "", strings.NewReader("p"), nil)
		_ = readBody(t, res)
	}
	res = e.do(t, http.MethodGet, "/bkt?uploads&max-uploads=1", "", nil, nil)
	var got []string
	for page := 0; page < 8; page++ {
		body = string(readBody(t, res))
		if res.StatusCode != http.StatusOK {
			t.Fatalf("page %d %s", res.StatusCode, body)
		}
		for _, k := range xmlTags(body, "Key") {
			got = append(got, k)
		}
		if !strings.Contains(body, "<IsTruncated>true</IsTruncated>") {
			break
		}
		nextKey := xmlTag(t, body, "NextKeyMarker")
		nextID := xmlTag(t, body, "NextUploadIdMarker")
		res = e.do(t, http.MethodGet, "/bkt?uploads&max-uploads=1&key-marker="+url.QueryEscape(nextKey)+"&upload-id-marker="+url.QueryEscape(nextID), "", nil, nil)
	}
	want := []string{"a/x", "a/y", "b", "same", "same"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("pages %v", got)
	}
	if ids["same"][0] > ids["same"][1] {
		ids["same"][0], ids["same"][1] = ids["same"][1], ids["same"][0]
	}
	res = e.do(t, http.MethodGet, "/bkt?uploads&prefix=same&max-uploads=1", "", nil, nil)
	body = string(readBody(t, res))
	if xmlTag(t, body, "Key") != "same" || xmlTag(t, body, "UploadId") != ids["same"][0] {
		t.Fatalf("same order %s", body)
	}

	res = e.do(t, http.MethodGet, "/bkt?uploads&delimiter=/", "", nil, nil)
	body = string(readBody(t, res))
	if !strings.Contains(body, "<CommonPrefixes><Prefix>a/</Prefix></CommonPrefixes>") || xmlTags(body, "Key")[0] != "b" {
		t.Fatalf("delimiter %s", body)
	}
	res = e.do(t, http.MethodGet, "/bkt?uploads&prefix=a/&encoding-type=url", "", nil, nil)
	body = string(readBody(t, res))
	if !strings.Contains(body, "<Key>a%2Fx</Key>") || !strings.Contains(body, "<Key>a%2Fy</Key>") || strings.Contains(body, "<Key>b</Key>") {
		t.Fatalf("encoded prefix %s", body)
	}
	res = e.do(t, http.MethodGet, "/bkt?uploads&max-uploads=nope", "", nil, nil)
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("InvalidArgument")) {
		t.Fatalf("bad max %d %s", res.StatusCode, msg)
	}

	res = e.do(t, http.MethodDelete, "/bkt/b?uploadId="+ids["b"][0], "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/bkt?uploads&prefix=b", "", nil, nil)
	body = string(readBody(t, res))
	if strings.Contains(body, "<Upload>") {
		t.Fatalf("aborted still listed %s", body)
	}

	id := ids["a/x"][0]
	for _, n := range []int{1, 2, 3} {
		res = e.do(t, http.MethodPut, "/bkt/a/x?partNumber="+strconv.Itoa(n)+"&uploadId="+id, "", strings.NewReader("p"+strconv.Itoa(n)), nil)
		_ = readBody(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("part %d %d", n, res.StatusCode)
		}
	}
	res = e.do(t, http.MethodGet, "/bkt/a/x?uploadId="+id+"&max-parts=1", "", nil, nil)
	var parts []string
	var modified string
	for page := 0; page < 6; page++ {
		body = string(readBody(t, res))
		if res.StatusCode != http.StatusOK || !strings.Contains(body, "<ListPartsResult") {
			t.Fatalf("parts %d %s", res.StatusCode, body)
		}
		parts = append(parts, xmlTags(body, "PartNumber")...)
		if modified == "" && strings.Contains(body, "<LastModified>") {
			modified = xmlTag(t, body, "LastModified")
		}
		if !strings.Contains(body, "<IsTruncated>true</IsTruncated>") {
			break
		}
		next := xmlTag(t, body, "NextPartNumberMarker")
		res = e.do(t, http.MethodGet, "/bkt/a/x?uploadId="+id+"&max-parts=1&part-number-marker="+next, "", nil, nil)
	}
	if strings.Join(parts, ",") != "1,2,3" || modified == "" {
		t.Fatalf("part pages %v modified %q", parts, modified)
	}
	res = e.do(t, http.MethodGet, "/bkt/a/x?uploadId="+id+"&part-number-marker=1", "", nil, nil)
	body = string(readBody(t, res))
	if strings.Join(xmlTags(body, "PartNumber"), ",") != "2,3" || !strings.Contains(body, "<ETag>&#34;") {
		t.Fatalf("marker %s", body)
	}
	res = e.do(t, http.MethodPost, "/zio/v1/gc", "", nil, nil)
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("gc %d", res.StatusCode)
	}
	res = e.do(t, http.MethodGet, "/bkt/a/x?uploadId="+id+"&max-parts=1", "", nil, nil)
	body = string(readBody(t, res))
	if xmlTag(t, body, "LastModified") != modified {
		t.Fatalf("part time after gc %s want %s", xmlTag(t, body, "LastModified"), modified)
	}
	res = e.do(t, http.MethodGet, "/bkt/a/x?uploadId=missing", "", nil, nil)
	msg = readBody(t, res)
	if res.StatusCode != http.StatusNotFound || !bytes.Contains(msg, []byte("NoSuchUpload")) {
		t.Fatalf("missing upload %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodGet, "/bkt/a/x?uploadId="+id+"&part-number-marker=-1", "", nil, nil)
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad marker %d %s", res.StatusCode, msg)
	}
}

func TestCompositeChecksumAndRetrieval(t *testing.T) {
	e := newEnv(t, 0)
	res := e.do(t, http.MethodPut, "/bkt", "", nil, nil)
	_ = readBody(t, res)
	body := []byte("123456789")
	sum := crcSumB64(crc32.IEEE, body)
	res = e.do(t, http.MethodPut, "/bkt/obj", "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Crc32": sum + "-1",
	})
	msg := readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("Composite")) {
		t.Fatalf("put composite %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodPut, "/bkt/obj", "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Crc32":     sum,
		"X-Amz-Checksum-Algorithm": "CRC32",
		"X-Amz-Checksum-Type":      "FULL_OBJECT",
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Crc32") != sum {
		t.Fatalf("put %d %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Crc32"))
	}
	res = e.do(t, http.MethodGet, "/bkt/obj", "", nil, nil)
	if string(readBody(t, res)) != string(body) || res.Header.Get("X-Amz-Checksum-Crc32") != "" {
		t.Fatal("checksum without mode")
	}
	res = e.do(t, http.MethodGet, "/bkt/obj", "", nil, map[string]string{"X-Amz-Checksum-Mode": "ENABLED"})
	_ = readBody(t, res)
	if res.Header.Get("X-Amz-Checksum-Crc32") != sum || res.Header.Get("X-Amz-Checksum-Type") != "FULL_OBJECT" {
		t.Fatalf("get mode %s %s", res.Header.Get("X-Amz-Checksum-Crc32"), res.Header.Get("X-Amz-Checksum-Type"))
	}
	res = e.do(t, http.MethodHead, "/bkt/obj", "", nil, map[string]string{"X-Amz-Checksum-Mode": "enabled"})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Crc32") != sum {
		t.Fatalf("head %d %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Crc32"))
	}
	res = e.do(t, http.MethodPut, "/bkt/plain", "", bytes.NewReader(body), nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/bkt/plain", "", nil, map[string]string{"X-Amz-Checksum-Mode": "ENABLED"})
	_ = readBody(t, res)
	if res.Header.Get("X-Amz-Checksum-Crc32") != "" || res.Header.Get("X-Amz-Checksum-Type") != "" {
		t.Fatal("unstored checksum returned")
	}
	res = e.do(t, http.MethodPut, "/bkt/copy", "", nil, map[string]string{"X-Amz-Copy-Source": "/bkt/obj"})
	_ = readBody(t, res)
	res = e.do(t, http.MethodHead, "/bkt/copy", "", nil, map[string]string{"X-Amz-Checksum-Mode": "ENABLED"})
	_ = readBody(t, res)
	if res.Header.Get("X-Amz-Checksum-Crc32") != sum {
		t.Fatalf("copy kept %s", res.Header.Get("X-Amz-Checksum-Crc32"))
	}
	res = e.do(t, http.MethodPost, "/zio/v1/gc", "", nil, nil)
	_ = readBody(t, res)
	res = e.do(t, http.MethodGet, "/bkt/obj", "", nil, map[string]string{"X-Amz-Checksum-Mode": "ENABLED"})
	if string(readBody(t, res)) != string(body) || res.Header.Get("X-Amz-Checksum-Crc32") != sum {
		t.Fatal("checksum after gc")
	}

	one := compositeCRC32(body)
	if one == sum+"-1" {
		t.Fatal("composite collapsed to the part checksum")
	}
	res = e.do(t, http.MethodPost, "/bkt/mp?uploads", "", nil, nil)
	uploadID := xmlTag(t, string(readBody(t, res)), "UploadId")
	res = e.do(t, http.MethodPut, "/bkt/mp?partNumber=1&uploadId="+uploadID, "", bytes.NewReader(body), map[string]string{
		"X-Amz-Checksum-Crc32": sum,
	})
	etag := res.Header.Get("ETag")
	_ = readBody(t, res)
	complete := "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + etag + "</ETag><ChecksumCRC32>" + sum + "</ChecksumCRC32></Part></CompleteMultipartUpload>"
	res = e.do(t, http.MethodPost, "/bkt/mp?uploadId="+uploadID, "", strings.NewReader(complete), map[string]string{
		"X-Amz-Checksum-Crc32": strings.TrimSuffix(one, "-1") + "-2",
		"X-Amz-Checksum-Type":  "COMPOSITE",
	})
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("part count")) {
		t.Fatalf("part count %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodPost, "/bkt/mp?uploadId="+uploadID, "", strings.NewReader(complete), map[string]string{
		"X-Amz-Checksum-Crc32": sum,
		"X-Amz-Checksum-Type":  "COMPOSITE",
	})
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("not valid")) {
		t.Fatalf("composite without suffix %d %s", res.StatusCode, msg)
	}
	badPart := strings.Replace(complete, "<ChecksumCRC32>"+sum+"</ChecksumCRC32>", "<ChecksumCRC32>AAAAAA==</ChecksumCRC32>", 1)
	res = e.do(t, http.MethodPost, "/bkt/mp?uploadId="+uploadID, "", strings.NewReader(badPart), map[string]string{
		"X-Amz-Checksum-Crc32":     one,
		"X-Amz-Checksum-Type":      "COMPOSITE",
		"X-Amz-Checksum-Algorithm": "CRC32",
	})
	msg = readBody(t, res)
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("BadDigest")) {
		t.Fatalf("bad part xml %d %s", res.StatusCode, msg)
	}
	res = e.do(t, http.MethodPost, "/bkt/mp?uploadId="+uploadID, "", strings.NewReader(complete), map[string]string{
		"X-Amz-Checksum-Algorithm": "CRC32",
		"X-Amz-Checksum-Type":      "COMPOSITE",
	})
	msg = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Crc32") != one || res.Header.Get("X-Amz-Checksum-Type") != "COMPOSITE" || !bytes.Contains(msg, []byte("<ChecksumCRC32>"+one+"</ChecksumCRC32>")) {
		t.Fatalf("composite complete %d %s %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Crc32"), msg)
	}
	res = e.do(t, http.MethodHead, "/bkt/mp", "", nil, map[string]string{"X-Amz-Checksum-Mode": "ENABLED"})
	_ = readBody(t, res)
	if res.Header.Get("X-Amz-Checksum-Crc32") != one || res.Header.Get("X-Amz-Checksum-Type") != "COMPOSITE" {
		t.Fatalf("stored composite %s %s", res.Header.Get("X-Amz-Checksum-Crc32"), res.Header.Get("X-Amz-Checksum-Type"))
	}

	part1 := bytes.Repeat([]byte("a"), 5<<20)
	part2 := []byte("z")
	two := compositeCRC32(part1, part2)
	res = e.do(t, http.MethodPost, "/bkt/two?uploads", "", nil, nil)
	uploadID = xmlTag(t, string(readBody(t, res)), "UploadId")
	res = e.do(t, http.MethodPut, "/bkt/two?partNumber=2&uploadId="+uploadID, "", bytes.NewReader(part2), nil)
	etag2 := res.Header.Get("ETag")
	_ = readBody(t, res)
	res = e.do(t, http.MethodPut, "/bkt/two?partNumber=1&uploadId="+uploadID, "", bytes.NewReader(part1), nil)
	etag1 := res.Header.Get("ETag")
	_ = readBody(t, res)
	complete = "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + etag1 + "</ETag></Part><Part><PartNumber>2</PartNumber><ETag>" + etag2 + "</ETag></Part></CompleteMultipartUpload>"
	res = e.do(t, http.MethodPost, "/bkt/two?uploadId="+uploadID, "", strings.NewReader(complete), map[string]string{
		"X-Amz-Checksum-Crc32": two,
		"X-Amz-Checksum-Type":  "COMPOSITE",
	})
	_ = readBody(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Amz-Checksum-Crc32") != two {
		t.Fatalf("two part %d %s", res.StatusCode, res.Header.Get("X-Amz-Checksum-Crc32"))
	}
	res = e.do(t, http.MethodGet, "/bkt/two", "", nil, map[string]string{"X-Amz-Checksum-Mode": "ENABLED"})
	got := readBody(t, res)
	if len(got) != len(part1)+1 || got[len(got)-1] != 'z' || res.Header.Get("X-Amz-Checksum-Crc32") != two {
		t.Fatalf("two get len %d checksum %s", len(got), res.Header.Get("X-Amz-Checksum-Crc32"))
	}
}
