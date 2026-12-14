// Package volume stores object bytes as append-only needles in one file.
// A needle is a fixed header (magic, CRC32, size) plus the payload.
// The CRC is an internal integrity check and is not the S3 ETag.
package volume

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"os"
	"sync"
)

const copyBufSize = 128 << 10

// AppendResult is a durable needle. The volume file has been fsynced.
type AppendResult struct {
	Extent Extent
	MD5    []byte
	SHA256 []byte
	CRC32  uint32
	Size   int64
}

// Volume is one append-only data file.
type Volume struct {
	mu   sync.Mutex
	f    *os.File
	path string
	end  int64
}

// Open creates or opens a volume file.
func Open(path string) (*Volume, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if fi.Size() == 0 {
		if _, err := f.Write([]byte(fileMagic)); err != nil {
			_ = f.Close()
			return nil, err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return nil, err
		}
		return &Volume{f: f, path: path, end: int64(len(fileMagic))}, nil
	}
	if fi.Size() < int64(len(fileMagic)) {
		_ = f.Close()
		return nil, fmt.Errorf("volume: file too small")
	}
	hdr := make([]byte, len(fileMagic))
	if _, err := f.ReadAt(hdr, 0); err != nil {
		_ = f.Close()
		return nil, err
	}
	if string(hdr) != fileMagic {
		_ = f.Close()
		return nil, fmt.Errorf("volume: bad magic")
	}
	end := align8(fi.Size())
	if end < int64(len(fileMagic)) {
		end = int64(len(fileMagic))
	}
	return &Volume{f: f, path: path, end: end}, nil
}

// Close closes the volume file.
func (v *Volume) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.f == nil {
		return nil
	}
	err := v.f.Close()
	v.f = nil
	return err
}

// End is the next append offset.
func (v *Volume) End() int64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.end
}

// HasPayload reports whether the file contains at least one needle.
// A volume that only has the file header is not full, so rotation will not
// skip an empty file when the configured max size is smaller than the header.
func (v *Volume) HasPayload() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.end > int64(len(fileMagic))
}

// AppendAndSync streams r into a new needle and fsyncs the volume.
// validate runs before the fsync and must not call back into Volume.
// A failing read or validate truncates the tail so the needle is not published.
func (v *Volume) AppendAndSync(r io.Reader, validate func(AppendResult) error) (AppendResult, error) {
	if r == nil {
		r = bytes.NewReader(nil)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	old := v.end
	res, end, err := v.writeNeedle(old, r)
	if err != nil {
		_ = v.f.Truncate(old)
		return AppendResult{}, err
	}
	if validate != nil {
		if err := validate(res); err != nil {
			_ = v.f.Truncate(old)
			return AppendResult{}, err
		}
	}
	if err := v.f.Truncate(end); err != nil {
		_ = v.f.Truncate(old)
		return AppendResult{}, err
	}
	if err := v.f.Sync(); err != nil {
		_ = v.f.Truncate(old)
		return AppendResult{}, err
	}
	v.end = end
	return res, nil
}

func (v *Volume) writeNeedle(off int64, r io.Reader) (AppendResult, int64, error) {
	payloadAt := off + HeaderSize
	crcH := crc32.NewIEEE()
	md := md5.New()
	sh := sha256.New()
	buf := make([]byte, copyBufSize)
	n, err := io.CopyBuffer(io.MultiWriter(&atWriter{w: v.f, off: payloadAt}, crcH, md, sh), r, buf)
	if err != nil {
		return AppendResult{}, off, err
	}
	var hdr [HeaderSize]byte
	binary.LittleEndian.PutUint32(hdr[0:4], needleMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], crcH.Sum32())
	binary.LittleEndian.PutUint64(hdr[8:16], uint64(n))
	if _, err := v.f.WriteAt(hdr[:], off); err != nil {
		return AppendResult{}, off, err
	}
	end := align8(payloadAt + n)
	return AppendResult{
		Extent: Extent{Offset: off, Size: n},
		MD5:    md.Sum(nil),
		SHA256: sh.Sum(nil),
		CRC32:  crcH.Sum32(),
		Size:   n,
	}, end, nil
}

// Scan walks complete needles. covered is the offset after the last good needle.
// A torn tail sets covered before end and is not returned as a needle.
func (v *Volume) Scan() (needles []Extent, covered, end int64, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	end = v.end
	covered = int64(len(fileMagic))
	off := covered
	for off+HeaderSize <= end {
		var hdr [HeaderSize]byte
		if _, err := v.f.ReadAt(hdr[:], off); err != nil {
			if err == io.EOF {
				return needles, off, end, nil
			}
			return nil, off, end, err
		}
		if binary.LittleEndian.Uint32(hdr[0:4]) != needleMagic {
			return needles, off, end, nil
		}
		size := int64(binary.LittleEndian.Uint64(hdr[8:16]))
		payloadEnd := off + HeaderSize + size
		if size < 0 || payloadEnd < off || payloadEnd > end {
			return needles, off, end, nil
		}
		next := align8(payloadEnd)
		if next < payloadEnd || next > end {
			return needles, off, end, nil
		}
		needles = append(needles, Extent{Offset: off, Size: size})
		off = next
		covered = off
	}
	return needles, covered, end, nil
}

// OpenExtents returns a reader over whole needles. Each needle CRC is checked at EOF.
// The reader has its own file handle so a later volume swap does not invalidate it.
func (v *Volume) OpenExtents(exts []Extent) (io.ReadCloser, error) {
	if len(exts) == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	readers, closer, err := v.OpenEach(exts)
	if err != nil {
		return nil, err
	}
	f, ok := closer.(*os.File)
	if !ok {
		_ = closer.Close()
		return nil, fmt.Errorf("volume: bad closer")
	}
	return &fileReader{f: f, r: io.MultiReader(readers...)}, nil
}

// OpenEach returns one reader per extent. The readers share a file handle.
// Each reader checks its needle CRC. Close the closer after the readers are done.
func (v *Volume) OpenEach(exts []Extent) ([]io.Reader, io.Closer, error) {
	if len(exts) == 0 {
		return nil, io.NopCloser(nil), nil
	}
	f, err := v.openFile()
	if err != nil {
		return nil, nil, err
	}
	rs := make([]io.Reader, len(exts))
	for i, ext := range exts {
		r, err := crcSection(f, ext)
		if err != nil {
			_ = f.Close()
			return nil, nil, err
		}
		rs[i] = r
	}
	return rs, f, nil
}

// OpenRange reads length payload bytes starting at the logical offset start.
// Partial reads do not check the full needle CRC; the header is still validated.
func (v *Volume) OpenRange(exts []Extent, start, length int64) (io.ReadCloser, error) {
	if length == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if start < 0 || length < 0 {
		return nil, fmt.Errorf("volume: bad range")
	}
	f, err := v.openFile()
	if err != nil {
		return nil, err
	}
	var rs []io.Reader
	var pos int64
	remain := length
	for _, ext := range exts {
		if remain == 0 {
			break
		}
		next := pos + ext.Size
		if next <= start {
			pos = next
			continue
		}
		skip := int64(0)
		if start > pos {
			skip = start - pos
		}
		take := ext.Size - skip
		if take > remain {
			take = remain
		}
		r, err := rawSection(f, ext, skip, take)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		rs = append(rs, r)
		remain -= take
		pos = next
	}
	if remain != 0 {
		_ = f.Close()
		return nil, io.ErrUnexpectedEOF
	}
	if len(rs) == 0 {
		_ = f.Close()
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return &fileReader{f: f, r: io.MultiReader(rs...)}, nil
}

// NewReader reads one full needle and verifies CRC32 at the end.
func (v *Volume) NewReader(ext Extent) (io.ReadCloser, error) {
	return v.OpenExtents([]Extent{ext})
}

func (v *Volume) openFile() (*os.File, error) {
	path := v.path
	if path == "" && v.f != nil {
		path = v.f.Name()
	}
	if path == "" {
		return nil, fmt.Errorf("volume: closed")
	}
	return os.Open(path)
}

func crcSection(f *os.File, ext Extent) (io.Reader, error) {
	size, crc, err := readHeaderAt(f, ext)
	if err != nil {
		return nil, err
	}
	if size != ext.Size {
		return nil, fmt.Errorf("volume: needle size mismatch")
	}
	sr := io.NewSectionReader(f, ext.Offset+HeaderSize, ext.Size)
	return &crcReader{r: sr, h: crc32.NewIEEE(), expect: crc, left: ext.Size}, nil
}

func rawSection(f *os.File, ext Extent, skip, n int64) (io.Reader, error) {
	size, _, err := readHeaderAt(f, ext)
	if err != nil {
		return nil, err
	}
	if size != ext.Size || skip < 0 || n < 0 || skip+n > ext.Size {
		return nil, fmt.Errorf("volume: bad section")
	}
	return io.NewSectionReader(f, ext.Offset+HeaderSize+skip, n), nil
}

func readHeaderAt(f *os.File, ext Extent) (int64, uint32, error) {
	if ext.Offset < int64(len(fileMagic)) || ext.Size < 0 {
		return 0, 0, fmt.Errorf("volume: bad extent")
	}
	var hdr [HeaderSize]byte
	if _, err := f.ReadAt(hdr[:], ext.Offset); err != nil {
		return 0, 0, err
	}
	size, crc, err := DecodeHeader(hdr[:])
	if err != nil {
		return 0, 0, err
	}
	return int64(size), crc, nil
}

type fileReader struct {
	f      *os.File
	r      io.Reader
	closed bool
}

func (c *fileReader) Read(p []byte) (int, error) {
	if c.closed {
		return 0, io.EOF
	}
	n, err := c.r.Read(p)
	if err == io.EOF || errors.Is(err, ErrCRC) {
		_ = c.Close()
	}
	return n, err
}

func (c *fileReader) Close() error {
	if c.closed {
		return nil
	}
	c.closed = true
	if c.f == nil {
		return nil
	}
	return c.f.Close()
}

type atWriter struct {
	w   io.WriterAt
	off int64
}

func (a *atWriter) Write(p []byte) (int, error) {
	n, err := a.w.WriteAt(p, a.off)
	a.off += int64(n)
	return n, err
}

type crcReader struct {
	r      io.Reader
	h      hash.Hash32
	expect uint32
	left   int64
	done   bool
	err    error
}

func (c *crcReader) Read(p []byte) (int, error) {
	if c.done {
		return 0, c.err
	}
	if c.left == 0 {
		return c.finish(0)
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	if n > 0 {
		_, _ = c.h.Write(p[:n])
		c.left -= int64(n)
	}
	if c.left == 0 && n > 0 {
		if c.h.Sum32() != c.expect {
			c.done = true
			c.err = ErrCRC
			return n, ErrCRC
		}
		if err == io.EOF {
			err = nil
		}
		return n, err
	}
	if n == 0 && err == nil {
		return 0, io.ErrNoProgress
	}
	if err == io.EOF && c.left > 0 {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

func (c *crcReader) finish(n int) (int, error) {
	c.done = true
	if c.h.Sum32() != c.expect {
		c.err = ErrCRC
		return n, ErrCRC
	}
	c.err = io.EOF
	return n, io.EOF
}
