package meta

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kzxl/z-io/internal/volume"
)

func TestLifecycleExpireAndAbort(t *testing.T) {
	st, dir := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`<LifecycleConfiguration>
  <Rule>
    <ID>logs</ID>
    <Status>Enabled</Status>
    <Filter><Prefix>logs/</Prefix></Filter>
    <Expiration><Days>1</Days></Expiration>
    <AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload>
  </Rule>
  <Rule>
    <ID>off</ID>
    <Status>Disabled</Status>
    <Prefix>off/</Prefix>
    <Expiration><Days>1</Days></Expiration>
    <AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload>
  </Rule>
</LifecycleConfiguration>`)
	doc, err := CanonicalLifecycle(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutLifecycle("bkt", doc); err != nil {
		t.Fatal(err)
	}
	if _, err := CanonicalLifecycle([]byte(`<LifecycleConfiguration><Rule><Status>Enabled</Status><Transition><Days>1</Days><StorageClass>GLACIER</StorageClass></Transition></Rule></LifecycleConfiguration>`)); !errors.Is(err, ErrBadLifecycle) {
		t.Fatalf("transition %v", err)
	}
	if _, err := CanonicalLifecycle([]byte(`<LifecycleConfiguration><Rule><Status>Enabled</Status><Prefix>a</Prefix><Filter><Prefix>b</Prefix></Filter><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`)); !errors.Is(err, ErrBadLifecycle) {
		t.Fatalf("both prefixes %v", err)
	}
	if _, err := st.Put("bkt", "logs/old", "", strings.NewReader("old")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "keep", "", strings.NewReader("stay")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "off/x", "", strings.NewReader("disabled-rule")); err != nil {
		t.Fatal(err)
	}
	logsID, err := st.CreateUpload("bkt", "logs/mp", "", "", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	offID, err := st.CreateUpload("bkt", "off/mp", "", "", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	stats, err := st.ApplyLifecycle(now)
	if err != nil || stats.Expired != 0 || stats.Aborted != 0 {
		t.Fatalf("fresh %+v %v", stats, err)
	}
	stats, err = st.ApplyLifecycle(now.Add(48 * time.Hour))
	if err != nil || stats.Expired != 1 || stats.Aborted != 1 {
		t.Fatalf("due %+v %v", stats, err)
	}
	if _, err := st.Head("bkt", "logs/old"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("expired %v", err)
	}
	if _, err := st.Head("bkt", "keep"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Head("bkt", "off/x"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LookupUpload("bkt", "logs/mp", logsID); !errors.Is(err, ErrNoUpload) {
		t.Fatalf("aborted %v", err)
	}
	if _, err := st.LookupUpload("bkt", "off/mp", offID); err != nil {
		t.Fatal(err)
	}

	web := `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<WebsiteConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IndexDocument><Suffix>index.html</Suffix></IndexDocument></WebsiteConfiguration>`
	note := `<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TopicConfiguration><Topic>arn:example</Topic></TopicConfiguration></NotificationConfiguration>`
	if err := st.PutWebsite("bkt", web); err != nil {
		t.Fatal(err)
	}
	if err := st.PutNotification("bkt", note); err != nil {
		t.Fatal(err)
	}
	res, err := st.WriteNeedle(strings.NewReader("cipher-meta"), nil)
	if err != nil {
		t.Fatal(err)
	}
	iv := bytes.Repeat([]byte{9}, 16)
	if err := st.CommitObject("bkt", Object{
		Key: "enc", ETag: hex.EncodeToString(res.MD5), Size: res.Size, ContentType: "text/plain",
		CRC32: res.CRC32, Extents: []volume.Extent{res.Extent}, SSE: SSEAES256, SSEIV: iv,
	}); err != nil {
		t.Fatal(err)
	}
	res, err = st.WriteNeedle(strings.NewReader("nope"), nil)
	if err != nil {
		t.Fatal(err)
	}
	bad := Object{
		Key: "bad", ETag: hex.EncodeToString(res.MD5), Size: res.Size, ContentType: "text/plain",
		CRC32: res.CRC32, Extents: []volume.Extent{res.Extent}, SSE: "NOPE", SSEIV: iv,
	}
	if err := st.CommitObject("bkt", bad); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("bad sse %v", err)
	}
	st.Abandon(res.Extent)
	if _, err := st.Put("bkt", "gone", "", strings.NewReader("orphan")); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("bkt", "gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GC(); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	got, err := st.Lifecycle("bkt")
	if err != nil || !strings.Contains(got, "logs/") || !strings.Contains(got, "<Days>1</Days>") {
		t.Fatalf("life %v %s", err, got)
	}
	if got, err = st.Website("bkt"); err != nil || !strings.Contains(got, "index.html") {
		t.Fatalf("web %v %s", err, got)
	}
	if got, err = st.Notification("bkt"); err != nil || !strings.Contains(got, "TopicConfiguration") {
		t.Fatalf("note %v %s", err, got)
	}
	obj, err := st.Head("bkt", "enc")
	if err != nil || obj.SSE != SSEAES256 || !bytes.Equal(obj.SSEIV, iv) || len(obj.SSEKeyMD5) != 0 {
		t.Fatalf("sse %+v %v", obj, err)
	}
	if readObj(t, st, "bkt", "enc") != "cipher-meta" {
		t.Fatal("payload changed")
	}
	if _, err := st.Head("bkt", "keep"); err != nil {
		t.Fatal(err)
	}
}

func TestRecordV5RoundTrip(t *testing.T) {
	iv := string(bytes.Repeat([]byte{3}, 16))
	rec := record{
		op: opPut, bucket: "bkt", key: "a", contentType: "text/plain",
		etag: "abc", size: 4, mtime: 99, crc: 7,
		extents: []volume.Extent{{Vol: 2, Offset: 8, Size: 4}},
		sse:     SSEAES256, sseIV: iv,
	}
	frame, err := encodeFrame(rec)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeRecord(frame[8:])
	if err != nil {
		t.Fatal(err)
	}
	if got.sse != SSEAES256 || got.sseIV != iv || got.extents[0].Vol != 2 || got.acl != "" {
		t.Fatalf("%+v", got)
	}
}
