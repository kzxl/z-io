package meta

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kzxl/z-io/internal/volume"
)

func TestGCReclaimsOrphansAndKeepsLive(t *testing.T) {
	st, dir := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "keep", "text/plain", strings.NewReader("kept-body")); err != nil {
		t.Fatal(err)
	}
	dropped, err := st.Put("bkt", "drop", "", strings.NewReader("orphan-payload-xxxxx"))
	if err != nil {
		t.Fatal(err)
	}
	orphanExt := dropped.Extents[0]
	if err := st.Delete("bkt", "drop"); err != nil {
		t.Fatal(err)
	}
	before := fileSize(t, filepath.Join(dir, volumeName))
	stats, err := st.GC()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Orphans < 1 || stats.Reclaimed <= 0 {
		t.Fatalf("stats %+v", stats)
	}
	after := fileSize(t, filepath.Join(dir, volumeName))
	if after >= before {
		t.Fatalf("volume %d -> %d", before, after)
	}
	if readObj(t, st, "bkt", "keep") != "kept-body" {
		t.Fatal("live object lost")
	}
	if _, _, err := st.Get("bkt", "drop"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("deleted key returned: %v", err)
	}
	if orphanStill(t, st, orphanExt, "orphan-payload-xxxxx") {
		t.Fatal("orphan needle still readable")
	}
	assertDataFiles(t, dir)

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	if readObj(t, st2, "bkt", "keep") != "kept-body" {
		t.Fatal("reopen after gc")
	}
	if fileSize(t, filepath.Join(dir, volumeName)) != after {
		t.Fatal("reopen changed volume size")
	}
}

func TestGCNoopAndPendingRemap(t *testing.T) {
	st, _ := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "only", "", strings.NewReader("solo")); err != nil {
		t.Fatal(err)
	}
	before := st.vol.End()
	stats, err := st.GC()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Reclaimed != 0 || stats.Orphans != 0 || st.vol.End() != before {
		t.Fatalf("noop %+v end %d", stats, st.vol.End())
	}
	if readObj(t, st, "bkt", "only") != "solo" {
		t.Fatal("noop gc broke the object")
	}

	if _, err := st.Put("bkt", "gone", "", strings.NewReader("delete-me-please")); err != nil {
		t.Fatal(err)
	}
	res, err := st.WriteNeedle(strings.NewReader("ghost-body"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("bkt", "gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GC(); err != nil {
		t.Fatal(err)
	}
	sum := md5Hex("ghost-body")
	if err := st.CommitObject("bkt", Object{
		Key:         "later",
		ETag:        sum,
		Size:        res.Size,
		ContentType: "application/octet-stream",
		CRC32:       res.CRC32,
		Extents:     []volume.Extent{res.Extent},
	}); err != nil {
		t.Fatal(err)
	}
	if readObj(t, st, "bkt", "later") != "ghost-body" {
		t.Fatal("pending extent was not remapped")
	}
	if readObj(t, st, "bkt", "only") != "solo" {
		t.Fatal("older object lost")
	}
}

func TestGCSharedExtentAndMultipart(t *testing.T) {
	st, dir := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	res, err := st.WriteNeedle(strings.NewReader("same-bytes"), nil)
	if err != nil {
		t.Fatal(err)
	}
	obj := Object{
		Key: "a", ETag: md5Hex("same-bytes"), Size: res.Size, ContentType: "text/plain",
		CRC32: res.CRC32, Extents: []volume.Extent{res.Extent},
	}
	if err := st.CommitObject("bkt", obj); err != nil {
		t.Fatal(err)
	}
	obj.Key = "b"
	if err := st.CommitObject("bkt", obj); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("bkt", "a"); err != nil {
		t.Fatal(err)
	}

	p1, err := st.WriteNeedle(strings.NewReader("aaaa"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := st.WriteNeedle(strings.NewReader("bbbb"), nil)
	if err != nil {
		t.Fatal(err)
	}
	exts := []volume.Extent{p1.Extent, p2.Extent}
	sum, n, err := st.ChecksumExtents(exts)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CommitObject("bkt", Object{
		Key: "multi", ETag: "00112233445566778899aabbccddeeff-2", Size: n,
		ContentType: "application/octet-stream", CRC32: sum, Extents: exts,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "trash", "", strings.NewReader("trash-trash-trash")); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("bkt", "trash"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GC(); err != nil {
		t.Fatal(err)
	}
	if readObj(t, st, "bkt", "b") != "same-bytes" {
		t.Fatal("shared extent dropped")
	}
	if readObj(t, st, "bkt", "multi") != "aaaabbbb" {
		t.Fatal("multipart extents dropped")
	}
	assertDataFiles(t, dir)
}

func TestGCKeepsUploadAndCrashOrphan(t *testing.T) {
	st, dir := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "keep", "", strings.NewReader("kept-body")); err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateUpload("bkt", "big", "application/octet-stream", "", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	part, err := st.WriteNeedle(strings.NewReader("part-bytes"), nil)
	if err != nil {
		t.Fatal(err)
	}
	etag := md5Hex("part-bytes")
	if err := st.AddPart("bkt", "big", id, 1, etag, part.Size, part.Extent, "", nil); err != nil {
		t.Fatal(err)
	}
	ghost, err := st.WriteNeedle(strings.NewReader("ghost-not-committed"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	if _, err := st2.GC(); err != nil {
		t.Fatal(err)
	}
	if readObj(t, st2, "bkt", "keep") != "kept-body" {
		t.Fatal("keep lost")
	}
	if orphanStill(t, st2, ghost.Extent, "ghost-not-committed") {
		t.Fatal("uncommitted needle survived restart and gc")
	}
	up, err := st2.LookupUpload("bkt", "big", id)
	if err != nil {
		t.Fatal(err)
	}
	if len(up.Parts) != 1 || up.Parts[1].ETag != etag {
		t.Fatalf("upload %+v", up.Parts)
	}
	r, err := st2.vol.NewReader(up.Parts[1].Extent)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil || string(body) != "part-bytes" {
		t.Fatalf("part %q %v", body, err)
	}
}

func TestGCPhaseRollbackOnOpen(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(dir, volumeName+".new"), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, gcPhase), []byte(phaseVol), 0o644); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	if readObj(t, st2, "bkt", "keep") != "kept-body" {
		t.Fatal("rollback hid the object")
	}
	if _, err := os.Stat(filepath.Join(dir, volumeName+".new")); !os.IsNotExist(err) {
		t.Fatal("volume.new survived rollback")
	}
	if _, err := os.Stat(filepath.Join(dir, gcPhase)); !os.IsNotExist(err) {
		t.Fatal("phase file survived rollback")
	}
}

func TestGCPhaseMetaRollsForward(t *testing.T) {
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
	vol := filepath.Join(dir, volumeName)
	mf := filepath.Join(dir, metaName)
	if err := copyFile(vol, vol+".new"); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(mf, mf+".new"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(vol, vol+".bak"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(vol+".new", vol); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, gcPhase), []byte(phaseMeta), 0o644); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	if readObj(t, st2, "bkt", "keep") != "kept-body" {
		t.Fatal("roll forward lost the object")
	}
	for _, name := range []string{gcPhase, volumeName + ".bak", metaName + ".bak", volumeName + ".new", metaName + ".new"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s still present", name)
		}
	}
}

func copyFile(src, dst string) error {
	in, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, in, 0o644)
}

func TestV1RecordStillDecodes(t *testing.T) {
	rec := record{
		op: opPut, bucket: "bkt", key: "a/b", contentType: "text/plain",
		etag: "abc", size: 4, mtime: 99, crc: 7,
		extents: []volume.Extent{{Offset: 8, Size: 4}},
	}
	payload := encodeV1(t, rec)
	got, err := decodeRecord(payload)
	if err != nil {
		t.Fatal(err)
	}
	if got.part != 0 || got.key != rec.key || got.etag != rec.etag || len(got.extents) != 1 || got.extents[0] != rec.extents[0] {
		t.Fatalf("%+v", got)
	}
}

func encodeV1(t *testing.T, rec record) []byte {
	t.Helper()
	var b bytes.Buffer
	b.WriteByte(1)
	b.WriteByte(rec.op)
	_, _ = b.Write([]byte{0, 0})
	for _, s := range []string{rec.bucket, rec.key, rec.contentType, rec.etag} {
		var n [2]byte
		binary.LittleEndian.PutUint16(n[:], uint16(len(s)))
		_, _ = b.Write(n[:])
		_, _ = b.WriteString(s)
	}
	var num [8]byte
	binary.LittleEndian.PutUint64(num[:], uint64(rec.size))
	_, _ = b.Write(num[:])
	binary.LittleEndian.PutUint64(num[:], uint64(rec.mtime))
	_, _ = b.Write(num[:])
	var crc [4]byte
	binary.LittleEndian.PutUint32(crc[:], rec.crc)
	_, _ = b.Write(crc[:])
	var n [2]byte
	binary.LittleEndian.PutUint16(n[:], uint16(len(rec.extents)))
	_, _ = b.Write(n[:])
	for _, e := range rec.extents {
		binary.LittleEndian.PutUint64(num[:], uint64(e.Offset))
		_, _ = b.Write(num[:])
		binary.LittleEndian.PutUint64(num[:], uint64(e.Size))
		_, _ = b.Write(num[:])
	}
	return b.Bytes()
}

func orphanStill(t *testing.T, st *Store, ext volume.Extent, payload string) bool {
	t.Helper()
	r, err := st.vol.NewReader(ext)
	if err != nil {
		return false
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		return false
	}
	return string(b) == payload
}

func assertDataFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != volumeName && e.Name() != metaName {
			t.Fatalf("leftover %s", e.Name())
		}
	}
}
