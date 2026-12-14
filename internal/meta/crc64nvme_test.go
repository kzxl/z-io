package meta

import (
	"encoding/binary"
	"testing"
)

func TestCRC64NVMEVector(t *testing.T) {
	const want = uint64(0xAE8B14860A799888)
	if got := CRC64NVME([]byte("123456789")); got != want {
		t.Fatalf("crc64nvme %x", got)
	}
	h := NewCRC64NVME()
	_, _ = h.Write([]byte("123456789"))
	if h.Sum64() != want {
		t.Fatalf("hash %x", h.Sum64())
	}
	sum := h.Sum(nil)
	if len(sum) != 8 || binary.BigEndian.Uint64(sum) != want {
		t.Fatalf("sum bytes %x", sum)
	}
	if CRC64NVME(nil) != 0 {
		t.Fatalf("empty %x", CRC64NVME(nil))
	}
}
