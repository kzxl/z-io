package meta

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"

	"github.com/kzxl/z-io/internal/volume"
)

const (
	opCreate          byte = 1
	opDeleteBucket    byte = 2
	opPut             byte = 3
	opDelete          byte = 4
	opUploadCreate    byte = 5
	opUploadPart      byte = 6
	opUploadDrop      byte = 7
	opPutCORS         byte = 8
	opDeleteCORS      byte = 9
	opSetObjectACL    byte = 10
	opSetBucketACL    byte = 11
	opSetObjectTag    byte = 12
	opSetBucketTag    byte = 13
	opPutWebsite      byte = 14
	opDeleteWebsite   byte = 15
	opPutNotify       byte = 16
	opDeleteNotify    byte = 17
	opPutLifecycle    byte = 18
	opDeleteLifecycle byte = 19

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
	// ck* is set only for opPut when the client supplied an additional checksum.
	ckAlgo  string
	ckType  string
	ckSum   []byte
	ckParts uint32
	// acl and tags are set on v4 records. Empty acl means private.
	acl  string
	tags string
	// sse, sseMD5, and sseIV are set on v5 object records.
	// sse is "AES256" or "C". The encryption key is not stored.
	sse    string
	sseMD5 string
	sseIV  string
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

func recordVer(rec record) byte {
	if rec.sse != "" || rec.sseMD5 != "" || rec.sseIV != "" {
		return 5
	}
	if rec.acl != "" || rec.tags != "" || extentsHaveVol(rec.extents) {
		return 4
	}
	if rec.ckAlgo != "" {
		return 3
	}
	return 2
}

func extentsHaveVol(exts []volume.Extent) bool {
	for _, e := range exts {
		if e.Vol != 0 {
			return true
		}
	}
	return false
}

func encodeRecord(rec record) ([]byte, error) {
	ver := recordVer(rec)
	var b bytes.Buffer
	b.WriteByte(ver)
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
	if ver >= 3 {
		if ver >= 4 {
			var vol [4]byte
			for _, e := range rec.extents {
				binary.LittleEndian.PutUint32(vol[:], e.Vol)
				_, _ = b.Write(vol[:])
			}
		}
		if err := writeStr(&b, rec.ckAlgo); err != nil {
			return nil, err
		}
		if err := writeStr(&b, rec.ckType); err != nil {
			return nil, err
		}
		if err := writeStr(&b, string(rec.ckSum)); err != nil {
			return nil, err
		}
		binary.LittleEndian.PutUint32(crc[:], rec.ckParts)
		_, _ = b.Write(crc[:])
		if ver >= 4 {
			if err := writeStr(&b, rec.acl); err != nil {
				return nil, err
			}
			if err := writeStr(&b, rec.tags); err != nil {
				return nil, err
			}
		}
		if ver >= 5 {
			if err := writeStr(&b, rec.sse); err != nil {
				return nil, err
			}
			if err := writeStr(&b, rec.sseMD5); err != nil {
				return nil, err
			}
			if err := writeStr(&b, rec.sseIV); err != nil {
				return nil, err
			}
		}
	}
	return b.Bytes(), nil
}

func decodeRecord(p []byte) (record, error) {
	if len(p) < 4 || p[0] < 1 || p[0] > 5 {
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
	if ver >= 2 {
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
	need := n * 16
	if n > 10000 || (ver < 3 && len(p) != need) || (ver >= 3 && len(p) < need) {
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
	if ver >= 4 {
		if len(p) < n*4 {
			return record{}, errors.New("meta: bad extents")
		}
		for i := 0; i < n; i++ {
			rec.extents[i].Vol = binary.LittleEndian.Uint32(p[:4])
			p = p[4:]
		}
	}
	if ver >= 3 {
		var sum string
		if rec.ckAlgo, p, err = readStr(p); err != nil {
			return record{}, err
		}
		if rec.ckType, p, err = readStr(p); err != nil {
			return record{}, err
		}
		if sum, p, err = readStr(p); err != nil {
			return record{}, err
		}
		rec.ckSum = []byte(sum)
		if len(p) < 4 {
			return record{}, errors.New("meta: bad checksum")
		}
		rec.ckParts = binary.LittleEndian.Uint32(p[:4])
		p = p[4:]
		if ver == 3 && len(p) != 0 {
			return record{}, errors.New("meta: bad checksum")
		}
	}
	if ver >= 4 {
		if rec.acl, p, err = readStr(p); err != nil {
			return record{}, err
		}
		if rec.tags, p, err = readStr(p); err != nil {
			return record{}, err
		}
		if ver == 4 && len(p) != 0 {
			return record{}, errors.New("meta: bad record")
		}
	}
	if ver >= 5 {
		if rec.sse, p, err = readStr(p); err != nil {
			return record{}, err
		}
		if rec.sseMD5, p, err = readStr(p); err != nil {
			return record{}, err
		}
		if rec.sseIV, p, err = readStr(p); err != nil {
			return record{}, err
		}
		if len(p) != 0 {
			return record{}, errors.New("meta: bad record")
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
