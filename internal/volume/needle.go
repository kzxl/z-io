package volume

import (
	"encoding/binary"
	"errors"
)

const (
	// HeaderSize is the on-disk needle prefix stored ahead of the payload.
	HeaderSize = 32
	// fileMagic identifies a z-io volume file. Needles start after these 8 bytes.
	fileMagic = "ZIOVOL01"
	// needleMagic is 'ZND1' little-endian.
	needleMagic uint32 = 0x31444E5A
)

// Extent locates one needle. Vol selects the volume file.
// Volume 0 is volume.dat. Later files are volume-000001.dat and so on.
// Offset is the file offset of the needle header. Size is the payload length.
type Extent struct {
	Vol    uint32
	Offset int64
	Size   int64
}

// ErrCRC is returned when a needle payload does not match its header CRC.
var ErrCRC = errors.New("volume: crc mismatch")

// EncodeHeader serializes a needle header. The payload CRC is independent of the S3 MD5 ETag.
func EncodeHeader(size uint64, crc uint32) []byte {
	var hdr [HeaderSize]byte
	binary.LittleEndian.PutUint32(hdr[0:4], needleMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], crc)
	binary.LittleEndian.PutUint64(hdr[8:16], size)
	return hdr[:]
}

// DecodeHeader reads a needle header.
func DecodeHeader(b []byte) (size uint64, crc uint32, err error) {
	if len(b) < HeaderSize {
		return 0, 0, errors.New("volume: short needle header")
	}
	if binary.LittleEndian.Uint32(b[0:4]) != needleMagic {
		return 0, 0, errors.New("volume: bad needle magic")
	}
	return binary.LittleEndian.Uint64(b[8:16]), binary.LittleEndian.Uint32(b[4:8]), nil
}

func align8(n int64) int64 {
	const a = 8
	if n <= 0 {
		return 0
	}
	return (n + a - 1) &^ (a - 1)
}
