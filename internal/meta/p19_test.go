package meta

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/kzxl/z-io/internal/volume"
)

func TestRecordV4RoundTrip(t *testing.T) {
	tags, err := encodeTags([]Tag{{Key: "env", Value: "prod"}, {Key: "team", Value: "zio"}})
	if err != nil {
		t.Fatal(err)
	}
	rec := record{
		op: opPut, bucket: "bkt", key: "a/b", contentType: "text/plain",
		etag: "abc", size: 4, mtime: 99, crc: 7,
		extents: []volume.Extent{{Vol: 2, Offset: 8, Size: 4}},
		ckAlgo:  "CRC32", ckType: "FULL_OBJECT", ckSum: []byte{1, 2, 3, 4},
		acl: "public-read", tags: tags,
	}
	frame, err := encodeFrame(rec)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeRecord(frame[8:])
	if err != nil {
		t.Fatal(err)
	}
	if got.extents[0] != rec.extents[0] || got.acl != rec.acl || got.tags != tags || got.ckAlgo != "CRC32" || got.ckParts != 0 {
		t.Fatalf("%+v", got)
	}
	decoded, err := decodeTags(got.tags)
	if err != nil || len(decoded) != 2 || decoded[1].Value != "zio" {
		t.Fatalf("%v %+v", err, decoded)
	}
}

func TestVolumeRotationCopyGCAndMultipart(t *testing.T) {
	st, dir := testStore(t)
	if err := st.SetVolumeMaxSize(1); err != nil {
		t.Fatal(err)
	}
	if err := st.SetVolumeMaxSize(-1); err == nil {
		t.Fatal("negative max accepted")
	}
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	bodies := []string{"alpha", "beta", "gamma"}
	for i, body := range bodies {
		obj, err := st.Put("bkt", body, "text/plain", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if len(obj.Extents) != 1 || obj.Extents[0].Vol != uint32(i) {
			t.Fatalf("put %s ext %+v", body, obj.Extents)
		}
		if readObj(t, st, "bkt", body) != body {
			t.Fatalf("get %s", body)
		}
	}
	if st.VolumeCount() != 3 {
		t.Fatalf("volumes %d", st.VolumeCount())
	}
	for id := uint32(1); id <= 2; id++ {
		if _, err := os.Stat(volumePath(dir, id)); err != nil {
			t.Fatal(err)
		}
	}

	if err := st.PutObjectACL("bkt", "alpha", ACLPublicRead); err != nil {
		t.Fatal(err)
	}
	if err := st.PutObjectTags("bkt", "alpha", []Tag{{Key: "env", Value: "prod"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutBucketACL("bkt", ACLPublicRead); err != nil {
		t.Fatal(err)
	}
	if err := st.PutBucketTags("bkt", []Tag{{Key: "owner", Value: "zio"}}); err != nil {
		t.Fatal(err)
	}
	copied, err := st.CopyObject("bkt", "gamma-copy", "bkt", "gamma", CopySpec{})
	if err != nil {
		t.Fatal(err)
	}
	if copied.Extents[0] != mustHead(t, st, "bkt", "gamma").Extents[0] {
		t.Fatal("copy did not share the extent")
	}
	if copied.ACL != ACLPrivate {
		t.Fatalf("copy acl %s", copied.ACL)
	}
	replaced, err := st.CopyObject("bkt", "alpha-copy", "bkt", "alpha", CopySpec{
		ACL:         ACLPublicRead,
		ReplaceTags: true,
		Tags:        []Tag{{Key: "env", Value: "dev"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if replaced.ACL != ACLPublicRead || len(replaced.Tags) != 1 || replaced.Tags[0].Value != "dev" {
		t.Fatalf("replaced %+v", replaced)
	}
	if err := st.Delete("bkt", "gamma"); err != nil {
		t.Fatal(err)
	}

	id, err := st.CreateUpload("bkt", "mp", "text/plain", "", "", ACLPublicRead, []Tag{{Key: "part", Value: "yes"}})
	if err != nil {
		t.Fatal(err)
	}
	p1, err := st.WriteNeedle(strings.NewReader("AAAA"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := st.WriteNeedle(strings.NewReader("BBBB"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if p1.Extent.Vol == p2.Extent.Vol {
		t.Fatalf("parts share volume %d", p1.Extent.Vol)
	}
	if err := st.AddPart("bkt", "mp", id, 1, md5Hex("AAAA"), p1.Size, p1.Extent, "", nil); err != nil {
		t.Fatal(err)
	}
	if err := st.AddPart("bkt", "mp", id, 2, md5Hex("BBBB"), p2.Size, p2.Extent, "", nil); err != nil {
		t.Fatal(err)
	}
	up, err := st.LookupUpload("bkt", "mp", id)
	if err != nil {
		t.Fatal(err)
	}
	exts := []volume.Extent{up.Parts[1].Extent, up.Parts[2].Extent}
	sum, n, err := st.ChecksumExtents(exts)
	if err != nil {
		t.Fatal(err)
	}
	if n != 8 {
		t.Fatalf("size %d", n)
	}
	if err := st.CommitUpload("bkt", Object{
		Key: "mp", ETag: "00112233445566778899aabbccddeeff-2", Size: n,
		ContentType: up.ContentType, CRC32: sum, Extents: exts,
		ACL: up.ACL, Tags: up.Tags,
	}, id, up.Gen); err != nil {
		t.Fatal(err)
	}
	if readObj(t, st, "bkt", "mp") != "AAAABBBB" {
		t.Fatal("multipart body")
	}
	_, r, err := st.GetRange("bkt", "mp", 2, 5)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := io.ReadAll(r)
	if c, ok := r.(io.Closer); ok {
		_ = c.Close()
	}
	if err != nil || string(rb) != "AABB" {
		t.Fatalf("range %q %v", rb, err)
	}

	if _, err := st.GC(); err != nil {
		t.Fatal(err)
	}
	if readObj(t, st, "bkt", "gamma-copy") != "gamma" {
		t.Fatal("shared copy lost")
	}
	if readObj(t, st, "bkt", "mp") != "AAAABBBB" {
		t.Fatal("multipart lost after gc")
	}
	if _, _, err := st.Get("bkt", "gamma"); !errors.Is(err, ErrNoKey) {
		t.Fatal("deleted key returned")
	}
	assertACLTags(t, st)

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	if st2.VolumeCount() < 3 {
		t.Fatalf("reopen volumes %d", st2.VolumeCount())
	}
	if readObj(t, st2, "bkt", "alpha") != "alpha" || readObj(t, st2, "bkt", "mp") != "AAAABBBB" || readObj(t, st2, "bkt", "gamma-copy") != "gamma" {
		t.Fatal("reopen lost bytes")
	}
	assertACLTags(t, st2)
	if err := st2.DeleteObjectTags("bkt", "alpha"); err != nil {
		t.Fatal(err)
	}
	left, err := st2.ObjectTags("bkt", "alpha")
	if err != nil || len(left) != 0 {
		t.Fatalf("tags after delete %+v %v", left, err)
	}
}

func TestPendingRemapAcrossVolumes(t *testing.T) {
	st, _ := testStore(t)
	if err := st.SetVolumeMaxSize(80); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "keep", "", strings.NewReader("aaaa")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "drop", "", strings.NewReader("bbbb")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "other", "", strings.NewReader("cccc")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "trash", "", strings.NewReader("dddd")); err != nil {
		t.Fatal(err)
	}
	res, err := st.WriteNeedle(strings.NewReader("eeee"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Extent.Vol == 0 {
		t.Fatalf("pending stayed on volume 0: %+v", res.Extent)
	}
	if err := st.Delete("bkt", "drop"); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("bkt", "trash"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GC(); err != nil {
		t.Fatal(err)
	}
	if err := st.CommitObject("bkt", Object{
		Key: "later", ETag: md5Hex("eeee"), Size: res.Size,
		ContentType: "application/octet-stream", CRC32: res.CRC32,
		Extents: []volume.Extent{res.Extent},
	}); err != nil {
		t.Fatal(err)
	}
	if readObj(t, st, "bkt", "later") != "eeee" || readObj(t, st, "bkt", "keep") != "aaaa" || readObj(t, st, "bkt", "other") != "cccc" {
		t.Fatal("pending remap or live object failed")
	}
}

func assertACLTags(t *testing.T, st *Store) {
	t.Helper()
	acl, err := st.ObjectACL("bkt", "alpha")
	if err != nil || acl != ACLPublicRead {
		t.Fatalf("object acl %s %v", acl, err)
	}
	tags, err := st.ObjectTags("bkt", "alpha")
	if err != nil || len(tags) != 1 || tags[0].Key != "env" || tags[0].Value != "prod" {
		t.Fatalf("object tags %+v %v", tags, err)
	}
	bacl, err := st.BucketACL("bkt")
	if err != nil || bacl != ACLPublicRead {
		t.Fatalf("bucket acl %s %v", bacl, err)
	}
	bt, err := st.BucketTags("bkt")
	if err != nil || len(bt) != 1 || bt[0].Value != "zio" {
		t.Fatalf("bucket tags %+v %v", bt, err)
	}
	mpACL, err := st.ObjectACL("bkt", "mp")
	if err != nil || mpACL != ACLPublicRead {
		t.Fatalf("mp acl %s %v", mpACL, err)
	}
	mpTags, err := st.ObjectTags("bkt", "mp")
	if err != nil || len(mpTags) != 1 || mpTags[0].Value != "yes" {
		t.Fatalf("mp tags %+v %v", mpTags, err)
	}
}

func mustHead(t *testing.T, st *Store, bucket, key string) Object {
	t.Helper()
	o, err := st.Head(bucket, key)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestBadACLAndTags(t *testing.T) {
	st, _ := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "k", "", strings.NewReader("z")); err != nil {
		t.Fatal(err)
	}
	if err := st.PutObjectACL("bkt", "k", "not-an-acl"); !errors.Is(err, ErrBadACL) {
		t.Fatalf("acl %v", err)
	}
	if err := st.PutObjectACL("bkt", "k", ACLLogDeliveryWrite); !errors.Is(err, ErrBadACL) {
		t.Fatalf("object log acl %v", err)
	}
	if err := st.PutBucketACL("bkt", ACLAWSExecRead); !errors.Is(err, ErrBadACL) {
		t.Fatalf("bucket exec acl %v", err)
	}
	err := st.PutObjectTags("bkt", "k", []Tag{{Key: "a", Value: "1"}, {Key: "a", Value: "2"}})
	if !errors.Is(err, ErrBadTag) {
		t.Fatalf("dup %v", err)
	}
	tags := make([]Tag, MaxObjectTags+1)
	for i := range tags {
		tags[i] = Tag{Key: string(rune('a' + i)), Value: "v"}
	}
	if err := st.PutObjectTags("bkt", "k", tags); !errors.Is(err, ErrBadTag) {
		t.Fatalf("count %v", err)
	}
	if _, err := decodeTags("nope"); err == nil {
		t.Fatal("expected bad tag blob")
	}
	if !bytes.Equal([]byte(mustHead(t, st, "bkt", "k").ACL), []byte(ACLPrivate)) && mustHead(t, st, "bkt", "k").ACL != ACLPrivate {
		t.Fatal("acl changed")
	}
}
