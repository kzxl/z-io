package volume

import (
	"bytes"
	"hash/crc32"
	"testing"
)

func TestNeedleHeaderRoundTrip(t *testing.T) {
	const size = uint64(1 << 20)
	sum := crc32.ChecksumIEEE([]byte("payload"))
	hdr := EncodeHeader(size, sum)
	if len(hdr) != HeaderSize {
		t.Fatalf("header %d", len(hdr))
	}
	gotSize, gotCRC, err := DecodeHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	if gotSize != size || gotCRC != sum {
		t.Fatalf("size %d crc %x", gotSize, gotCRC)
	}
	hdr[0] ^= 0xff
	if _, _, err := DecodeHeader(hdr); err == nil {
		t.Fatal("bad magic accepted")
	}
	if _, _, err := DecodeHeader([]byte{1, 2, 3}); err == nil {
		t.Fatal("short header accepted")
	}
}

func TestEncodeHeaderDoesNotIncludePayload(t *testing.T) {
	body := bytes.Repeat([]byte("abc"), 100)
	sum := crc32.ChecksumIEEE(body)
	hdr := EncodeHeader(uint64(len(body)), sum)
	if bytes.Contains(hdr, body[:3]) {
		t.Fatal("header contains payload bytes")
	}
}
