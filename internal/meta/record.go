package meta

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"

	"github.com/kzxl/z-io/internal/volume"
)

const (
	opCreate       byte = 1
	opDeleteBucket byte = 2
	opPut          byte = 3
	opDelete       byte = 4
	opUploadCreate byte = 5
	opUploadPart   byte = 6
	opUploadDrop   byte = 7

	maxRecord = 1 << 20
)

type record struct {
	op          byte
	bucket      string
	key         string
	contentType string
	etag        string
	size        int64
	mtime       int64
	crc         uint32
	part        uint32
	extents     []volume.Extent
}

func encodeFrame(rec record) ([]byte, error) {
	payload, err := encodeRecord(rec)
	if err != nil {
		return nil, err
	}
	if len(payload) > maxRecord {
		return nil, errors.New("meta: record too large")
	}
	frame := make([]byte, 8+len(payload))
	binary.LittleEndian.PutUint32(frame[0:4], uint32(len(payload)))
	binary.LittleEndian.PutUint32(frame[4:8], crc32.ChecksumIEEE(payload))
	copy(frame[8:], payload)
	return frame, nil
}

func encodeRecord(rec record) ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte(2)
	b.WriteByte(rec.op)
	var reserved [2]byte
	_, _ = b.Write(reserved[:])
	if err := writeStr(&b, rec.bucket); err != nil {
		return nil, err
	}
	if err := writeStr(&b, rec.key); err != nil {
		return nil, err
	}
	if err := writeStr(&b, rec.contentType); err != nil {
		return nil, err
	}
	if err := writeStr(&b, rec.etag); err != nil {
		return nil, err
	}
	var num [8]byte
	binary.LittleEndian.PutUint64(num[:], uint64(rec.size))
	_, _ = b.Write(num[:])
	binary.LittleEndian.PutUint64(num[:], uint64(rec.mtime))
	_, _ = b.Write(num[:])
	var crc [4]byte
	binary.LittleEndian.PutUint32(crc[:], rec.crc)
	_, _ = b.Write(crc[:])
	binary.LittleEndian.PutUint32(crc[:], rec.part)
	_, _ = b.Write(crc[:])
	if len(rec.extents) > 10000 {
		return nil, errors.New("meta: too many extents")
	}
	var n [2]byte
	binary.LittleEndian.PutUint16(n[:], uint16(len(rec.extents)))
	_, _ = b.Write(n[:])
	for _, e := range rec.extents {
		binary.LittleEndian.PutUint64(num[:], uint64(e.Offset))
		_, _ = b.Write(num[:])
		binary.LittleEndian.PutUint64(num[:], uint64(e.Size))
		_, _ = b.Write(num[:])
	}
	return b.Bytes(), nil
}

func decodeRecord(p []byte) (record, error) {
	if len(p) < 4 || (p[0] != 1 && p[0] != 2) {
		return record{}, errors.New("meta: bad record")
	}
	ver := p[0]
	rec := record{op: p[1]}
	p = p[4:]
	var err error
	if rec.bucket, p, err = readStr(p); err != nil {
		return record{}, err
	}
	if rec.key, p, err = readStr(p); err != nil {
		return record{}, err
	}
	if rec.contentType, p, err = readStr(p); err != nil {
		return record{}, err
	}
	if rec.etag, p, err = readStr(p); err != nil {
		return record{}, err
	}
	if len(p) < 22 {
		return record{}, errors.New("meta: short record")
	}
	rec.size = int64(binary.LittleEndian.Uint64(p[:8]))
	rec.mtime = int64(binary.LittleEndian.Uint64(p[8:16]))
	rec.crc = binary.LittleEndian.Uint32(p[16:20])
	var n int
	if ver == 2 {
		if len(p) < 26 {
			return record{}, errors.New("meta: short record")
		}
		rec.part = binary.LittleEndian.Uint32(p[20:24])
		n = int(binary.LittleEndian.Uint16(p[24:26]))
		p = p[26:]
	} else {
		n = int(binary.LittleEndian.Uint16(p[20:22]))
		p = p[22:]
	}
	if n > 10000 || len(p) != n*16 {
		return record{}, errors.New("meta: bad extents")
	}
	if n > 0 {
		rec.extents = make([]volume.Extent, n)
		for i := 0; i < n; i++ {
			rec.extents[i] = volume.Extent{
				Offset: int64(binary.LittleEndian.Uint64(p[:8])),
				Size:   int64(binary.LittleEndian.Uint64(p[8:16])),
			}
			p = p[16:]
		}
	}
	return rec, nil
}

func writeStr(b *bytes.Buffer, s string) error {
	if len(s) > 65535 {
		return errors.New("meta: string too long")
	}
	var n [2]byte
	binary.LittleEndian.PutUint16(n[:], uint16(len(s)))
	_, _ = b.Write(n[:])
	_, _ = b.WriteString(s)
	return nil
}

func readStr(p []byte) (string, []byte, error) {
	if len(p) < 2 {
		return "", nil, errors.New("meta: short string")
	}
	n := int(binary.LittleEndian.Uint16(p[:2]))
	p = p[2:]
	if len(p) < n {
		return "", nil, errors.New("meta: short string")
	}
	return string(p[:n]), p[n:], nil
}
