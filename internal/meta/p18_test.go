package meta

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestCORSAndUploadChecksumSurvive(t *testing.T) {
	st, dir := testStore(t)
	if err := st.CreateBucket("bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetCORS("bkt"); err != ErrNoCORS {
		t.Fatalf("empty cors %v", err)
	}
	doc := `<CORSConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>GET</AllowedMethod></CORSRule></CORSConfiguration>`
	if err := st.PutCORS("bkt", doc); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUpload("bkt", "k", "text/plain", "CRC64NVME", "COMPOSITE", "", nil); err == nil {
		t.Fatal("crc64 composite accepted")
	}
	id, err := st.CreateUpload("bkt", "k", "text/plain", "SHA1", "COMPOSITE", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := st.WriteNeedle(bytes.NewReader([]byte("part-bytes")), nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := bytes.Repeat([]byte{0xab}, 20)
	if err := st.AddPart("bkt", "k", id, 1, hex.EncodeToString(res.MD5), res.Size, res.Extent, "SHA1", sum); err != nil {
		t.Fatal(err)
	}
	if err := st.AddPart("bkt", "k", id, 2, hex.EncodeToString(res.MD5), res.Size, res.Extent, "CRC32", []byte{1, 2, 3, 4}); err == nil {
		t.Fatal("part algorithm ignored the upload")
	}
	if _, err := st.GC(); err != nil {
		t.Fatal(err)
	}
	check := func(st *Store) {
		t.Helper()
		got, err := st.GetCORS("bkt")
		if err != nil || got != doc {
			t.Fatalf("cors %v %q", err, got)
		}
		up, err := st.LookupUpload("bkt", "k", id)
		if err != nil {
			t.Fatal(err)
		}
		if up.ChecksumAlgo != "SHA1" || up.ChecksumType != "COMPOSITE" {
			t.Fatalf("upload checksum %s %s", up.ChecksumAlgo, up.ChecksumType)
		}
		part := up.Parts[1]
		if part.ChecksumAlgo != "SHA1" || !bytes.Equal(part.Checksum, sum) {
			t.Fatalf("part checksum %s %x", part.ChecksumAlgo, part.Checksum)
		}
		listed, err := st.ListUploads("bkt")
		if err != nil || len(listed) != 1 || listed[0].ChecksumAlgo != "SHA1" {
			t.Fatalf("list %+v %v", listed, err)
		}
	}
	check(st)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	check(st2)
	if err := st2.DeleteCORS("bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := st2.GetCORS("bkt"); err != ErrNoCORS {
		t.Fatalf("deleted %v", err)
	}
}
