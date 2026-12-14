package volume

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestVolumeAppendReadAndCRC(t *testing.T) {
	vol := openVol(t)
	hello := []byte("hello")
	a, err := vol.AppendAndSync(bytes.NewReader(hello), nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Size != int64(len(hello)) || len(a.MD5) != 16 || len(a.SHA256) != 32 {
		t.Fatalf("result %+v", a)
	}
	empty, err := vol.AppendAndSync(bytes.NewReader(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if empty.Size != 0 {
		t.Fatalf("empty size %d", empty.Size)
	}
	world := []byte("world!!")
	b, err := vol.AppendAndSync(bytes.NewReader(world), nil)
	if err != nil {
		t.Fatal(err)
	}

	got := readAll(t, vol, a.Extent)
	if !bytes.Equal(got, hello) {
		t.Fatalf("got %q", got)
	}
	got = readAll(t, vol, b.Extent)
	if !bytes.Equal(got, world) {
		t.Fatalf("got %q", got)
	}
	got = readAll(t, vol, empty.Extent)
	if len(got) != 0 {
		t.Fatalf("empty %q", got)
	}

	across, err := vol.OpenRange([]Extent{a.Extent, b.Extent}, 3, 6)
	if err != nil {
		t.Fatal(err)
	}
	buf, err := io.ReadAll(across)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, []byte("lo"+"worl")) {
		t.Fatalf("range %q", buf)
	}

	path := volPath(t, vol)
	flip, err := os.OpenFile(path, os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := flip.WriteAt([]byte{0xff}, a.Extent.Offset+HeaderSize); err != nil {
		t.Fatal(err)
	}
	_ = flip.Close()
	r, err := vol.NewReader(a.Extent)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, r)
	if !errors.Is(err, ErrCRC) {
		t.Fatalf("crc err %v", err)
	}
}

func TestVolumeFailedAppendDoesNotPublish(t *testing.T) {
	vol := openVol(t)
	before := vol.End()
	_, err := vol.AppendAndSync(&errAfter{n: 8}, nil)
	if err == nil {
		t.Fatal("expected read error")
	}
	if vol.End() != before {
		t.Fatalf("end moved to %d", vol.End())
	}
	fi, err := os.Stat(volPath(t, vol))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != before {
		t.Fatalf("file size %d want %d", fi.Size(), before)
	}
	res, err := vol.AppendAndSync(bytes.NewReader([]byte("ok")), func(res AppendResult) error {
		if res.Size != 2 {
			t.Fatalf("size %d", res.Size)
		}
		return errors.New("reject")
	})
	if err == nil || res.Size != 0 {
		t.Fatal("validate should reject before publish")
	}
	if vol.End() != before {
		t.Fatalf("end after reject %d", vol.End())
	}
}

type errAfter struct{ n, read int }

func (e *errAfter) Read(p []byte) (int, error) {
	if e.read >= e.n {
		return 0, io.ErrUnexpectedEOF
	}
	p[0] = 'x'
	e.read++
	return 1, nil
}

func openVol(t *testing.T) *Volume {
	t.Helper()
	v, err := Open(filepath.Join(t.TempDir(), "volume.dat"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v
}

func volPath(t *testing.T, v *Volume) string {
	t.Helper()
	return v.f.Name()
}

func readAll(t *testing.T, v *Volume, ext Extent) []byte {
	t.Helper()
	r, err := v.NewReader(ext)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
