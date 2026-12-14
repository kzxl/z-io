package meta

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/kzxl/z-io/internal/volume"
)

func TestChecksumRecordRoundTrip(t *testing.T) {
	rec := record{
		op: opPut, bucket: "bkt", key: "a/b", contentType: "text/plain",
		etag: "abc", size: 4, mtime: 99, crc: 7,
		extents: []volume.Extent{{Offset: 8, Size: 4}},
		ckAlgo:  "CRC32", ckType: "COMPOSITE", ckSum: []byte{9, 8, 7, 6}, ckParts: 2,
	}
	frame, err := encodeFrame(rec)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeRecord(frame[8:])
	if err != nil {
		t.Fatal(err)
	}
	if got.ckAlgo != rec.ckAlgo || got.ckType != rec.ckType || got.ckParts != 2 || !bytes.Equal(got.ckSum, rec.ckSum) || got.etag != rec.etag || len(got.extents) != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestChecksumSurvivesReopenAndGC(t *testing.T) {
	st, dir := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	res, err := st.WriteNeedle(strings.NewReader("hello"), nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := []byte{1, 2, 3, 4}
	obj := Object{
		Key: "a", ETag: hex.EncodeToString(res.MD5), Size: res.Size,
		ContentType: "text/plain", CRC32: res.CRC32,
		ChecksumAlgo: "CRC32", ChecksumType: "COMPOSITE", Checksum: sum, ChecksumParts: 2,
		Extents: []volume.Extent{res.Extent},
	}
	if err := st.CommitObject("bkt", obj); err != nil {
		t.Fatal(err)
	}
	bad := obj
	bad.Key = "bad"
	bad.ChecksumAlgo = "NOPE"
	if err := st.CommitObject("bkt", bad); err == nil {
		t.Fatal("invalid checksum committed")
	}
	if _, err := st.GC(); err != nil {
		t.Fatal(err)
	}
	checkSum := func(st *Store) {
		t.Helper()
		got, err := st.Head("bkt", "a")
		if err != nil {
			t.Fatal(err)
		}
		if got.ChecksumAlgo != "CRC32" || got.ChecksumType != "COMPOSITE" || got.ChecksumParts != 2 || !bytes.Equal(got.Checksum, sum) {
			t.Fatalf("checksum %+v", got)
		}
	}
	checkSum(st)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	checkSum(st2)
}
