package meta

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestExpireUploadsThenGC(t *testing.T) {
	st, dir := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateBucket("empty"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put("bkt", "keep", "", strings.NewReader("kept-body")); err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateUpload("bkt", "mp", "text/plain", "", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := st.WriteNeedle(strings.NewReader("part-bytes-orphan!!"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddPart("bkt", "mp", id, 1, hex.EncodeToString(res.MD5), res.Size, res.Extent, "", nil); err != nil {
		t.Fatal(err)
	}
	up, err := st.LookupUpload("bkt", "mp", id)
	if err != nil {
		t.Fatal(err)
	}
	created := up.Created
	if created.IsZero() {
		t.Fatal("missing created")
	}
	n, err := st.ExpireUploads(created, time.Hour)
	if err != nil || n != 0 {
		t.Fatalf("early expire n=%d err=%v", n, err)
	}
	n, err = st.ExpireUploads(time.Now().Add(time.Hour), 0)
	if err != nil || n != 0 {
		t.Fatalf("disabled ttl n=%d err=%v", n, err)
	}
	if _, err := st.Put("bkt", "drop", "", strings.NewReader("orphan-payload-xxxxx")); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("bkt", "drop"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GC(); err != nil {
		t.Fatal(err)
	}
	up, err = st.LookupUpload("bkt", "mp", id)
	if err != nil {
		t.Fatal(err)
	}
	if !up.Created.Equal(created) {
		t.Fatalf("gc refreshed upload clock %v -> %v", created, up.Created)
	}
	if _, err := st.Put("bkt", "drop2", "", strings.NewReader("second-orphan-body")); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("bkt", "drop2"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GC(); err != nil {
		t.Fatal(err)
	}
	up, err = st.LookupUpload("bkt", "mp", id)
	if err != nil {
		t.Fatal(err)
	}
	if !up.Created.Equal(created) {
		t.Fatalf("second gc refreshed upload clock %v -> %v", created, up.Created)
	}
	n, err = st.ExpireUploads(created.Add(time.Second), time.Millisecond)
	if err != nil || n != 1 {
		t.Fatalf("expire n=%d err=%v", n, err)
	}
	if _, err := st.LookupUpload("bkt", "mp", id); !errors.Is(err, ErrNoUpload) {
		t.Fatalf("upload still active: %v", err)
	}
	stats, err := st.GC()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Orphans < 1 || stats.Reclaimed <= 0 {
		t.Fatalf("gc after expire %+v", stats)
	}
	if readObj(t, st, "bkt", "keep") != "kept-body" {
		t.Fatal("live object lost")
	}
	if st.UploadCount() != 0 {
		t.Fatalf("uploads %d", st.UploadCount())
	}

	emptyID, err := st.CreateUpload("empty", "k", "", "", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteBucket("empty"); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("delete with upload: %v", err)
	}
	if _, err := st.ExpireUploads(time.Now().Add(time.Hour), time.Second); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteBucket("empty"); err != nil {
		t.Fatalf("delete after expire: %v", err)
	}
	if _, err := st.LookupUpload("empty", "k", emptyID); !errors.Is(err, ErrNoUpload) {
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
	if readObj(t, st2, "bkt", "keep") != "kept-body" {
		t.Fatal("reopen lost keep")
	}
	if st2.UploadCount() != 0 {
		t.Fatal("expired upload returned after reopen")
	}
}
