package meta

import (
	"hash"
	"hash/crc64"
	"math/bits"
)

// crc64NVMEPoly is the CRC-64/NVME polynomial from the NVM Express base
// specification. hash/crc64 takes the reflected form (init and xorout are
// all-ones). The check value for "123456789" is 0xAE8B14860A799888.
const crc64NVMEPoly = 0xAD93D23594C93659

var crc64NVMETable = crc64.MakeTable(bits.Reverse64(crc64NVMEPoly))

// NewCRC64NVME returns a hash over the CRC-64/NVME parameters.
func NewCRC64NVME() hash.Hash64 {
	return crc64.New(crc64NVMETable)
}

// CRC64NVME is the CRC-64/NVME of p.
func CRC64NVME(p []byte) uint64 {
	return crc64.Checksum(p, crc64NVMETable)
}
