package meta

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/kzxl/z-io/internal/volume"
)

func TestRecordRoundTrip(t *testing.T) {
	rec := record{
		op: opPut, bucket: "bkt", key: "a/b", contentType: "text/plain",
		etag: "abc", size: 4, mtime: 99, crc: 7,
		extents: []volume.Extent{{Offset: 8, Size: 4}},
	}
	frame, err := encodeFrame(rec)
	if err != nil {
		t.Fatal(err)
	}
	payload := frame[8:]
	got, err := decodeRecord(payload)
	if err != nil {
		t.Fatal(err)
	}
	if got.bucket != rec.bucket || got.key != rec.key || got.etag != rec.etag || got.size != rec.size || got.crc != rec.crc || len(got.extents) != 1 || got.extents[0] != rec.extents[0] {
		t.Fatalf("got %+v", got)
	}
}

func TestPutGetListDeleteReopen(t *testing.T) {
	st, dir := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("missing", "a", "", strings.NewReader("x")); !errors.Is(err, ErrNoBucket) {
		t.Fatalf("missing bucket %v", err)
	}
	obj, err := st.Put("bkt", "hello", "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if obj.ETag != md5Hex("hello") {
		t.Fatalf("etag %s", obj.ETag)
	}
	if _, err := crc32Of(t, st, "bkt", "hello"); err != nil {
		t.Fatal(err)
	}
	body := readObj(t, st, "bkt", "hello")
	if body != "hello" {
		t.Fatalf("body %q", body)
	}
	if _, err := st.Put("bkt", "hello", "", strings.NewReader("world")); err != nil {
		t.Fatal(err)
	}
	if readObj(t, st, "bkt", "hello") != "world" {
		t.Fatal("overwrite")
	}
	if _, err := st.Put("bkt", "../outside", "", strings.NewReader("nope")); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("data dir entries %d, want volume+meta only", len(entries))
	}

	page, err := st.List("bkt", ListOptions{MaxKeys: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 || page.IsTruncated {
		t.Fatalf("list %+v", page.Items)
	}
	if err := st.Delete("bkt", "missing"); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("bkt", "hello"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Get("bkt", "hello"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("deleted %v", err)
	}
	if err := st.DeleteBucket("bkt"); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("not empty %v", err)
	}

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	if readObj(t, st2, "bkt", "../outside") != "nope" {
		t.Fatal("reopen lost object")
	}
}

func TestListPrefixDelimiterContinuation(t *testing.T) {
	st, _ := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"a", "a/b", "docs/a.txt", "photos/a.jpg", "photos/b.jpg", "readme.txt"} {
		if _, err := st.Put("bkt", k, "", strings.NewReader(k)); err != nil {
			t.Fatal(err)
		}
	}
	page, err := st.List("bkt", ListOptions{Delimiter: "/", MaxKeys: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !page.IsTruncated || names(page) != "a,a/" {
		t.Fatalf("page1 %s trunc %v", names(page), page.IsTruncated)
	}
	page, err = st.List("bkt", ListOptions{Delimiter: "/", MaxKeys: 2, Token: page.NextToken})
	if err != nil {
		t.Fatal(err)
	}
	if names(page) != "docs/,photos/" {
		t.Fatalf("page2 %s", names(page))
	}
	page, err = st.List("bkt", ListOptions{Delimiter: "/", MaxKeys: 2, Token: page.NextToken})
	if err != nil {
		t.Fatal(err)
	}
	if names(page) != "readme.txt" || page.IsTruncated {
		t.Fatalf("page3 %s trunc %v", names(page), page.IsTruncated)
	}
	photos, err := st.List("bkt", ListOptions{Prefix: "photos/", MaxKeys: 10})
	if err != nil {
		t.Fatal(err)
	}
	if names(photos) != "photos/a.jpg,photos/b.jpg" {
		t.Fatalf("prefix %s", names(photos))
	}
	after, err := st.List("bkt", ListOptions{Delimiter: "/", StartAfter: "docs/", MaxKeys: 10})
	if err != nil {
		t.Fatal(err)
	}
	if names(after) != "photos/,readme.txt" {
		t.Fatalf("start-after %s", names(after))
	}
	if _, err := st.List("bkt", ListOptions{Token: "@@@", MaxKeys: 10}); !errors.Is(err, ErrBadToken) {
		t.Fatalf("token %v", err)
	}
	zero, err := st.List("bkt", ListOptions{Delimiter: "/", MaxKeys: 0})
	if err != nil {
		t.Fatal(err)
	}
	if len(zero.Items) != 0 || !zero.IsTruncated || zero.NextToken == "" {
		t.Fatalf("max-keys 0 %+v", zero)
	}
	resumed, err := st.List("bkt", ListOptions{Delimiter: "/", MaxKeys: 1, Token: zero.NextToken})
	if err != nil {
		t.Fatal(err)
	}
	if names(resumed) != "a" {
		t.Fatalf("resume %s", names(resumed))
	}
}

func TestCrashBeforeMetaCommit(t *testing.T) {
	st, dir := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "keep", "", strings.NewReader("kept-body")); err != nil {
		t.Fatal(err)
	}
	metaEnd := fileSize(t, filepath.Join(dir, metaName))
	if _, err := st.Put("bkt", "drop", "", strings.NewReader("should-not-be-visible")); err != nil {
		t.Fatal(err)
	}
	volSize := fileSize(t, filepath.Join(dir, volumeName))
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(dir, metaName), metaEnd); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	if _, _, err := st2.Get("bkt", "drop"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("uncommitted object visible: %v", err)
	}
	if readObj(t, st2, "bkt", "keep") != "kept-body" {
		t.Fatal("committed object was truncated")
	}
	if fileSize(t, filepath.Join(dir, volumeName)) != volSize {
		t.Fatal("orphan needle was discarded from the volume")
	}
}

func TestTornMetaTailAndFailedBody(t *testing.T) {
	st, dir := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "keep", "", strings.NewReader("kept-body")); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, metaName), os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte{1, 2, 3, 4, 5, 6, 7}); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	if readObj(t, st2, "bkt", "keep") != "kept-body" {
		t.Fatal("torn tail hid a committed object")
	}
	if _, err := st2.Put("bkt", "next", "", strings.NewReader("next")); err != nil {
		t.Fatal(err)
	}
	before := fileSize(t, filepath.Join(dir, volumeName))
	_, err = st2.Put("bkt", "bad", "", &errAfter{n: 4})
	if err == nil {
		t.Fatal("expected body error")
	}
	if _, _, err := st2.Get("bkt", "bad"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("partial put visible: %v", err)
	}
	if fileSize(t, filepath.Join(dir, volumeName)) != before {
		t.Fatal("failed put left a published tail")
	}
	if readObj(t, st2, "bkt", "next") != "next" {
		t.Fatal("later object broken by failed put")
	}
}

func TestBitrotAndConcurrentPut(t *testing.T) {
	st, dir := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "rot", "", strings.NewReader("hello")); err != nil {
		t.Fatal(err)
	}
	obj, err := st.Head("bkt", "rot")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, volumeName), os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{0xff}, obj.Extents[0].Offset+volume.HeaderSize); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	_, r, err := st.Get("bkt", "rot")
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, r)
	if !errors.Is(err, volume.ErrCRC) {
		t.Fatalf("crc %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := fmt.Sprintf("k-%d", i)
			val := fmt.Sprintf("v-%d", i)
			if _, err := st.Put("bkt", key, "", strings.NewReader(val)); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if readObj(t, st, "bkt", fmt.Sprintf("k-%d", i)) != fmt.Sprintf("v-%d", i) {
			t.Fatalf("concurrent key %d", i)
		}
	}
}

func testStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, dir
}

func readObj(t *testing.T, st *Store, bucket, key string) string {
	t.Helper()
	_, r, err := st.Get(bucket, key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func names(p ListPage) string {
	out := make([]string, len(p.Items))
	for i, it := range p.Items {
		out[i] = it.Name
	}
	return stringsJoin(out)
}

func stringsJoin(ss []string) string {
	if len(ss) == 0 {
		return ""
	}
	s := ss[0]
	for _, n := range ss[1:] {
		s += "," + n
	}
	return s
}

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func crc32Of(t *testing.T, st *Store, bucket, key string) (uint32, error) {
	t.Helper()
	obj, err := st.Head(bucket, key)
	if err != nil {
		return 0, err
	}
	sum, n, err := st.ChecksumExtents(obj.Extents)
	if err != nil {
		return 0, err
	}
	if n != obj.Size || sum != obj.CRC32 {
		t.Fatalf("stored crc %x computed %x", obj.CRC32, sum)
	}
	return sum, nil
}

type errAfter struct{ n, read int }

func (e *errAfter) Read(p []byte) (int, error) {
	if e.read >= e.n {
		return 0, io.ErrUnexpectedEOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = 'x'
	e.read++
	return 1, nil
}
