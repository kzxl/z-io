// Package meta is the durable bucket/object index.
//
// Object bytes live in one or more append-only volume files. This package
// appends a meta record only after the needle has been fsynced. A crash before
// that record is durable leaves the needle unreachable, so Get cannot return a
// short body. Orphan needles stay until Store.GC compacts the volumes. Open
// does not collect them.
package meta

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/kzxl/z-io/internal/volume"
)

const (
	volumeName = "volume.dat"
	metaName   = "meta.log"
)

var (
	// ErrNoBucket means the bucket has not been created.
	ErrNoBucket = errors.New("no such bucket")
	// ErrNoKey means the object key is not committed.
	ErrNoKey = errors.New("no such key")
	// ErrNotEmpty means DeleteBucket saw remaining objects.
	ErrNotEmpty = errors.New("bucket not empty")
	// ErrBadToken means a list continuation token could not be decoded.
	ErrBadToken = errors.New("bad continuation token")
	// ErrInvalidName means a bucket or key failed validation.
	ErrInvalidName = errors.New("invalid name")
	// ErrRange means the requested byte range cannot be satisfied.
	ErrRange = errors.New("invalid range")
	// ErrNoUpload means the multipart upload id is not active.
	ErrNoUpload = errors.New("no such upload")
	// ErrStale means a volume generation changed between lookup and commit.
	ErrStale = errors.New("stale generation")
	// ErrClosed means the store has been closed.
	ErrClosed = errors.New("store closed")
	// ErrBadACL means the canned ACL is missing or not one this server accepts.
	ErrBadACL = errors.New("bad acl")
	// ErrBadTag means a tag key or value failed validation.
	ErrBadTag = errors.New("bad tag")
)

const (
	// SSEAES256 is SSE-S3 (AES-256-CTR with the server key).
	SSEAES256 = "AES256"
	// SSEC is SSE-C. The customer key is not stored; SSEKeyMD5 identifies it.
	SSEC = "C"
)

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

// PayloadDigest is the checksum of concatenated object bytes.
type PayloadDigest struct {
	CRC32  uint32
	CRC32C uint32
	SHA256 []byte
	SHA1   []byte
	CRC64  uint64
	Size   int64
}

// ObjectChecksum is an additional checksum stored with an object.
// Algo is CRC32, CRC32C, SHA1, SHA256, or CRC64NVME.
// Type is FULL_OBJECT or COMPOSITE. CRC64NVME is FULL_OBJECT only.
// Parts is the multipart part count for a composite checksum.
type ObjectChecksum struct {
	Algo  string
	Type  string
	Sum   []byte
	Parts int
}

// Object is one committed object. Extents point at volume needles.
type Object struct {
	Key           string
	ETag          string
	Size          int64
	ContentType   string
	ModTime       time.Time
	CRC32         uint32
	ChecksumAlgo  string
	ChecksumType  string
	Checksum      []byte
	ChecksumParts int
	Extents       []volume.Extent
	ACL           string
	Tags          []Tag
	// SSE is "", SSEAES256, or SSEC. SSEKeyMD5 and SSEIV are empty when SSE is empty.
	// The encryption key is not stored.
	SSE       string
	SSEKeyMD5 []byte
	SSEIV     []byte
}

// BucketInfo is a bucket list entry.
type BucketInfo struct {
	Name    string
	Created time.Time
}

type bucket struct {
	created time.Time
	objects map[string]*Object
	cors    string
	acl     string
	tags    []Tag
	website string
	notify  string
	life    string
}

// Store is the on-disk index plus the volumes it references.
type Store struct {
	mu      sync.RWMutex
	cond    *sync.Cond
	vols    *volumeSet
	vol     *volume.Volume // volume 0; tests read it directly
	meta    *os.File
	dir     string
	buckets map[string]*bucket
	uploads map[string]*liveUpload
	// pending maps a WriteNeedle extent to its current location.
	// GC may move the bytes; CommitObject and AddPart resolve the caller's extent.
	pending map[extKey]volume.Extent
	writing int
	gen     uint64
	maxVol  int64
}

// Open creates the data directory, opens the volume and replays the meta log.
// A torn final record is truncated and ignored.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if _, err := recoverGC(dir); err != nil {
		return nil, err
	}
	vols, err := openVolumeSet(dir)
	if err != nil {
		return nil, err
	}
	mf, err := os.OpenFile(filepath.Join(dir, metaName), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		_ = vols.Close()
		return nil, err
	}
	s := &Store{
		vols:    vols,
		vol:     vols.files[0],
		meta:    mf,
		dir:     dir,
		buckets: map[string]*bucket{},
		uploads: map[string]*liveUpload{},
		pending: map[extKey]volume.Extent{},
		gen:     1,
	}
	s.cond = sync.NewCond(&s.mu)
	if err := s.replay(); err != nil {
		_ = mf.Close()
		_ = vols.Close()
		return nil, err
	}
	return s, nil
}

// Close syncs and closes the meta log and the volume.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.writing > 0 {
		s.cond.Wait()
	}
	var err error
	if s.meta != nil {
		if e := s.meta.Sync(); e != nil && err == nil {
			err = e
		}
		if e := s.meta.Close(); e != nil && err == nil {
			err = e
		}
		s.meta = nil
	}
	if s.vols != nil {
		if e := s.vols.Close(); e != nil && err == nil {
			err = e
		}
		s.vols = nil
		s.vol = nil
	}
	return err
}

// CreateBucket records a bucket. Repeating the call is a no-op.
func (s *Store) CreateBucket(name string) error {
	if !ValidBucket(name) {
		return ErrInvalidName
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.buckets[name]; ok {
		return nil
	}
	return s.appendLocked(record{op: opCreate, bucket: name, mtime: time.Now().UnixNano()})
}

// DeleteBucket removes an empty bucket.
func (s *Store) DeleteBucket(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.buckets[name]
	if !ok {
		return ErrNoBucket
	}
	if len(b.objects) > 0 || s.uploadsInLocked(name) {
		return ErrNotEmpty
	}
	return s.appendLocked(record{op: opDeleteBucket, bucket: name, mtime: time.Now().UnixNano()})
}

// HasBucket reports whether the bucket exists.
func (s *Store) HasBucket(name string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.buckets[name]; !ok {
		return ErrNoBucket
	}
	return nil
}

// Usage is a point-in-time count of committed objects and the volume end offset.
type Usage struct {
	VolumeBytes int64
	Objects     int
	Buckets     int
}

// Usage reports committed objects and the sum of volume end offsets.
func (s *Store) Usage() (Usage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.vols == nil {
		return Usage{}, ErrClosed
	}
	n := 0
	for _, b := range s.buckets {
		n += len(b.objects)
	}
	return Usage{
		VolumeBytes: s.vols.totalEnd(),
		Objects:     n,
		Buckets:     len(s.buckets),
	}, nil
}

// ListBuckets returns buckets sorted by name.
func (s *Store) ListBuckets() []BucketInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]BucketInfo, 0, len(s.buckets))
	for name, b := range s.buckets {
		out = append(out, BucketInfo{Name: name, Created: b.created})
	}
	sortBuckets(out)
	return out
}

// Put streams one object: needle, fsync volume, meta record, fsync meta.
func (s *Store) Put(bucket, key, contentType string, r io.Reader) (Object, error) {
	if err := s.HasBucket(bucket); err != nil {
		return Object{}, err
	}
	if !ValidKey(key) {
		return Object{}, ErrInvalidName
	}
	res, err := s.WriteNeedle(r, nil)
	if err != nil {
		return Object{}, err
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	obj := Object{
		Key:         key,
		ETag:        hex.EncodeToString(res.MD5),
		Size:        res.Size,
		ContentType: contentType,
		ModTime:     time.Now().UTC(),
		CRC32:       res.CRC32,
		Extents:     []volume.Extent{res.Extent},
	}
	if err := s.CommitObject(bucket, obj); err != nil {
		return Object{}, err
	}
	return obj, nil
}

// WriteNeedle appends a needle and fsyncs the volume without publishing metadata.
// The extent stays pending until CommitObject, AddPart, or Abandon.
func (s *Store) WriteNeedle(r io.Reader, validate func(volume.AppendResult) error) (volume.AppendResult, error) {
	s.mu.Lock()
	if s.vols == nil {
		s.mu.Unlock()
		return volume.AppendResult{}, ErrClosed
	}
	s.writing++
	vol, id, err := s.vols.pick()
	if err != nil {
		s.writing--
		if s.writing == 0 {
			s.cond.Broadcast()
		}
		s.mu.Unlock()
		return volume.AppendResult{}, err
	}
	s.mu.Unlock()

	res, err := vol.AppendAndSync(r, validate)
	if err == nil {
		res.Extent.Vol = id
	}

	s.mu.Lock()
	if err == nil {
		if s.pending == nil {
			s.pending = map[extKey]volume.Extent{}
		}
		s.pending[keyOf(res.Extent)] = res.Extent
	}
	s.writing--
	if s.writing == 0 {
		s.cond.Broadcast()
	}
	s.mu.Unlock()
	return res, err
}

// Abandon drops a WriteNeedle result that will not be committed.
// The bytes stay on disk until GC.
func (s *Store) Abandon(ext volume.Extent) {
	s.mu.Lock()
	delete(s.pending, keyOf(ext))
	s.mu.Unlock()
}

// CommitObject appends the meta record and fsyncs it. The needle must already be durable.
func (s *Store) CommitObject(bucket string, obj Object) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	orig := obj.Extents
	obj.Extents = s.resolvePending(orig)
	if err := s.commitObjectLocked(bucket, obj); err != nil {
		return err
	}
	s.clearPending(orig)
	return nil
}

func (s *Store) commitObjectLocked(bucket string, obj Object) error {
	if !ValidBucket(bucket) || !ValidKey(obj.Key) {
		return ErrInvalidName
	}
	if obj.ETag == "" || len(obj.ETag) > 128 || len(obj.ContentType) > 1024 {
		return ErrInvalidName
	}
	var sum int64
	for _, e := range obj.Extents {
		if e.Offset < int64(len("ZIOVOL01")) || e.Size < 0 {
			return fmt.Errorf("meta: bad extent")
		}
		sum += e.Size
	}
	if len(obj.Extents) == 0 || sum != obj.Size {
		return fmt.Errorf("meta: extent size mismatch")
	}
	if _, ok := s.buckets[bucket]; !ok {
		return ErrNoBucket
	}
	if obj.ModTime.IsZero() {
		obj.ModTime = time.Now().UTC()
	}
	if err := checkObjectChecksum(obj); err != nil {
		return err
	}
	if obj.ACL != "" {
		if _, err := ParseObjectACL(obj.ACL); err != nil {
			return err
		}
	}
	if err := ValidateTags(obj.Tags, MaxObjectTags); err != nil {
		return err
	}
	if err := checkObjectSSE(obj); err != nil {
		return err
	}
	return s.appendLocked(putRecord(bucket, obj))
}

func checkObjectSSE(obj Object) error {
	switch obj.SSE {
	case "":
		if len(obj.SSEKeyMD5) != 0 || len(obj.SSEIV) != 0 {
			return ErrInvalidName
		}
		return nil
	case SSEAES256:
		if len(obj.SSEKeyMD5) != 0 || len(obj.SSEIV) != 16 {
			return ErrInvalidName
		}
		return nil
	case SSEC:
		if len(obj.SSEKeyMD5) != 16 || len(obj.SSEIV) != 16 {
			return ErrInvalidName
		}
		return nil
	default:
		return ErrInvalidName
	}
}

func putRecord(bucket string, obj Object) record {
	parts := uint32(0)
	if obj.ChecksumParts > 0 {
		parts = uint32(obj.ChecksumParts)
	}
	tags, _ := encodeTags(obj.Tags)
	return record{
		op:          opPut,
		bucket:      bucket,
		key:         obj.Key,
		contentType: obj.ContentType,
		etag:        obj.ETag,
		size:        obj.Size,
		mtime:       obj.ModTime.UnixNano(),
		crc:         obj.CRC32,
		extents:     obj.Extents,
		ckAlgo:      obj.ChecksumAlgo,
		ckType:      obj.ChecksumType,
		ckSum:       obj.Checksum,
		ckParts:     parts,
		acl:         storedACL(obj.ACL),
		tags:        tags,
		sse:         obj.SSE,
		sseMD5:      string(obj.SSEKeyMD5),
		sseIV:       string(obj.SSEIV),
	}
}

func checkObjectChecksum(obj Object) error {
	if obj.ChecksumAlgo == "" && obj.ChecksumType == "" && len(obj.Checksum) == 0 && obj.ChecksumParts == 0 {
		return nil
	}
	var n int
	switch obj.ChecksumAlgo {
	case "CRC32", "CRC32C":
		n = 4
	case "CRC64NVME":
		n = 8
		if obj.ChecksumType == "COMPOSITE" {
			return fmt.Errorf("meta: bad checksum")
		}
	case "SHA1":
		n = 20
	case "SHA256":
		n = 32
	default:
		return fmt.Errorf("meta: bad checksum")
	}
	if len(obj.Checksum) != n {
		return fmt.Errorf("meta: bad checksum")
	}
	switch obj.ChecksumType {
	case "FULL_OBJECT":
		if obj.ChecksumParts != 0 {
			return fmt.Errorf("meta: bad checksum")
		}
	case "COMPOSITE":
		if obj.ChecksumParts < 1 || obj.ChecksumParts > 10000 {
			return fmt.Errorf("meta: bad checksum")
		}
	default:
		return fmt.Errorf("meta: bad checksum")
	}
	return nil
}

func (s *Store) resolvePending(exts []volume.Extent) []volume.Extent {
	out := append([]volume.Extent(nil), exts...)
	for i, e := range out {
		if cur, ok := s.pending[keyOf(e)]; ok {
			out[i] = cur
		}
	}
	return out
}

func (s *Store) clearPending(exts []volume.Extent) {
	for _, e := range exts {
		delete(s.pending, keyOf(e))
	}
}

// Head returns committed metadata.
func (s *Store) Head(bucket, key string) (Object, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.headLocked(bucket, key)
}

func (s *Store) headLocked(bucket, key string) (Object, error) {
	b, ok := s.buckets[bucket]
	if !ok {
		return Object{}, ErrNoBucket
	}
	o, ok := b.objects[key]
	if !ok {
		return Object{}, ErrNoKey
	}
	return cloneObj(o), nil
}

// Get returns metadata and a streaming reader. Needle CRCs are checked as the body is consumed.
func (s *Store) Get(bucket, key string) (Object, io.Reader, error) {
	s.mu.RLock()
	obj, err := s.headLocked(bucket, key)
	if err != nil {
		s.mu.RUnlock()
		return Object{}, nil, err
	}
	if s.vols == nil {
		s.mu.RUnlock()
		return Object{}, nil, ErrClosed
	}
	r, err := s.vols.OpenExtents(obj.Extents)
	s.mu.RUnlock()
	if err != nil {
		return Object{}, nil, err
	}
	return obj, r, nil
}

// GetRange returns a streaming reader for an inclusive byte range.
func (s *Store) GetRange(bucket, key string, start, end int64) (Object, io.Reader, error) {
	s.mu.RLock()
	obj, err := s.headLocked(bucket, key)
	if err != nil {
		s.mu.RUnlock()
		return Object{}, nil, err
	}
	if start < 0 || end < start || start >= obj.Size {
		s.mu.RUnlock()
		return Object{}, nil, ErrRange
	}
	if end >= obj.Size {
		end = obj.Size - 1
	}
	if s.vols == nil {
		s.mu.RUnlock()
		return Object{}, nil, ErrClosed
	}
	r, err := s.vols.OpenRange(obj.Extents, start, end-start+1)
	s.mu.RUnlock()
	if err != nil {
		return Object{}, nil, err
	}
	return obj, r, nil
}

// Delete removes a key. A missing key is success. The needle is left for a later GC.
func (s *Store) Delete(bucket, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.buckets[bucket]
	if !ok {
		return ErrNoBucket
	}
	if _, ok := b.objects[key]; !ok {
		return nil
	}
	return s.appendLocked(record{op: opDelete, bucket: bucket, key: key, mtime: time.Now().UnixNano()})
}

// ChecksumExtents streams extents and returns the IEEE CRC32 of the concatenation.
// Each needle CRC is verified. The buffer size is fixed.
func (s *Store) ChecksumExtents(exts []volume.Extent) (uint32, int64, error) {
	d, err := s.DigestExtents(exts)
	if err != nil {
		return 0, 0, err
	}
	return d.CRC32, d.Size, nil
}

// ChecksumMatch is ChecksumExtents guarded by the volume generation from LookupUpload.
func (s *Store) ChecksumMatch(exts []volume.Extent, gen uint64) (uint32, int64, error) {
	d, err := s.DigestMatch(exts, gen)
	if err != nil {
		return 0, 0, err
	}
	return d.CRC32, d.Size, nil
}

// DigestExtents streams extents and returns CRC32, CRC32C, SHA-1, SHA-256, and CRC64NVME.
func (s *Store) DigestExtents(exts []volume.Extent) (PayloadDigest, error) {
	s.mu.RLock()
	gen := s.gen
	s.mu.RUnlock()
	return s.digest(exts, gen)
}

// DigestMatch is DigestExtents guarded by the volume generation from LookupUpload.
func (s *Store) DigestMatch(exts []volume.Extent, gen uint64) (PayloadDigest, error) {
	return s.digest(exts, gen)
}

// PartDigest is the checksum of one multipart part.
type PartDigest struct {
	CRC32  uint32
	CRC32C uint32
	SHA256 []byte
	SHA1   []byte
	CRC64  uint64
	Size   int64
}

// DigestParts hashes each extent on its own and the concatenation of all of them.
// gen must match LookupUpload. A mismatch returns ErrStale.
func (s *Store) DigestParts(exts []volume.Extent, gen uint64) (PayloadDigest, []PartDigest, error) {
	s.mu.RLock()
	if s.vols == nil {
		s.mu.RUnlock()
		return PayloadDigest{}, nil, ErrClosed
	}
	if gen != s.gen {
		s.mu.RUnlock()
		return PayloadDigest{}, nil, ErrStale
	}
	readers, closer, err := s.vols.OpenEach(exts)
	s.mu.RUnlock()
	if err != nil {
		return PayloadDigest{}, nil, err
	}
	defer closer.Close()

	full32 := crc32.NewIEEE()
	full32c := crc32.New(crc32cTable)
	fullSHA := sha256.New()
	fullSHA1 := sha1.New()
	full64 := NewCRC64NVME()
	parts := make([]PartDigest, len(readers))
	buf := make([]byte, 128<<10)
	var total int64
	for i, r := range readers {
		p32 := crc32.NewIEEE()
		p32c := crc32.New(crc32cTable)
		pSHA := sha256.New()
		pSHA1 := sha1.New()
		p64 := NewCRC64NVME()
		n, err := io.CopyBuffer(io.MultiWriter(p32, p32c, pSHA, pSHA1, p64, full32, full32c, fullSHA, fullSHA1, full64), r, buf)
		if err != nil {
			return PayloadDigest{}, nil, err
		}
		parts[i] = PartDigest{
			CRC32: p32.Sum32(), CRC32C: p32c.Sum32(), SHA256: pSHA.Sum(nil),
			SHA1: pSHA1.Sum(nil), CRC64: p64.Sum64(), Size: n,
		}
		total += n
	}
	return PayloadDigest{
		CRC32:  full32.Sum32(),
		CRC32C: full32c.Sum32(),
		SHA256: fullSHA.Sum(nil),
		SHA1:   fullSHA1.Sum(nil),
		CRC64:  full64.Sum64(),
		Size:   total,
	}, parts, nil
}

func (s *Store) digest(exts []volume.Extent, gen uint64) (PayloadDigest, error) {
	s.mu.RLock()
	if s.vols == nil {
		s.mu.RUnlock()
		return PayloadDigest{}, ErrClosed
	}
	if gen != s.gen {
		s.mu.RUnlock()
		return PayloadDigest{}, ErrStale
	}
	r, err := s.vols.OpenExtents(exts)
	s.mu.RUnlock()
	if err != nil {
		return PayloadDigest{}, err
	}
	defer r.Close()
	c32 := crc32.NewIEEE()
	c32c := crc32.New(crc32cTable)
	sh := sha256.New()
	sh1 := sha1.New()
	c64 := NewCRC64NVME()
	buf := make([]byte, 128<<10)
	n, err := io.CopyBuffer(io.MultiWriter(c32, c32c, sh, sh1, c64), r, buf)
	if err != nil {
		return PayloadDigest{}, err
	}
	return PayloadDigest{
		CRC32:  c32.Sum32(),
		CRC32C: c32c.Sum32(),
		SHA256: sh.Sum(nil),
		SHA1:   sh1.Sum(nil),
		CRC64:  c64.Sum64(),
		Size:   n,
	}, nil
}

func (s *Store) uploadsInLocked(bucket string) bool {
	for _, up := range s.uploads {
		if up.bucket == bucket {
			return true
		}
	}
	return false
}

func (s *Store) appendLocked(rec record) error {
	frame, err := encodeFrame(rec)
	if err != nil {
		return err
	}
	off, err := s.meta.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	n, err := s.meta.Write(frame)
	if err != nil || n != len(frame) {
		_ = s.meta.Truncate(off)
		_, _ = s.meta.Seek(off, io.SeekStart)
		if err == nil {
			err = io.ErrShortWrite
		}
		return err
	}
	if err := s.meta.Sync(); err != nil {
		_ = s.meta.Truncate(off)
		_, _ = s.meta.Seek(off, io.SeekStart)
		return err
	}
	s.apply(rec)
	return nil
}

func (s *Store) replay() error {
	if _, err := s.meta.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var good int64
	for {
		var hdr [8]byte
		_, err := io.ReadFull(s.meta, hdr[:])
		if err == io.EOF {
			break
		}
		if err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return err
		}
		ln := int(binaryUint32(hdr[0:4]))
		sum := binaryUint32(hdr[4:8])
		if ln <= 0 || ln > maxRecord {
			break
		}
		payload := make([]byte, ln)
		if _, err := io.ReadFull(s.meta, payload); err != nil {
			break
		}
		if crc32.ChecksumIEEE(payload) != sum {
			break
		}
		rec, err := decodeRecord(payload)
		if err != nil {
			break
		}
		s.apply(rec)
		good += 8 + int64(ln)
	}
	if err := s.meta.Truncate(good); err != nil {
		return err
	}
	if err := s.meta.Sync(); err != nil {
		return err
	}
	_, err := s.meta.Seek(good, io.SeekStart)
	return err
}

func (s *Store) apply(rec record) {
	switch rec.op {
	case opCreate:
		if _, ok := s.buckets[rec.bucket]; ok {
			return
		}
		s.buckets[rec.bucket] = &bucket{
			created: time.Unix(0, rec.mtime).UTC(),
			objects: map[string]*Object{},
		}
	case opDeleteBucket:
		delete(s.buckets, rec.bucket)
	case opPut:
		b, ok := s.buckets[rec.bucket]
		if !ok {
			b = &bucket{created: time.Unix(0, rec.mtime).UTC(), objects: map[string]*Object{}}
			s.buckets[rec.bucket] = b
		}
		tags, err := decodeTags(rec.tags)
		if err != nil {
			return
		}
		b.objects[rec.key] = &Object{
			Key:           rec.key,
			ETag:          rec.etag,
			Size:          rec.size,
			ContentType:   rec.contentType,
			ModTime:       time.Unix(0, rec.mtime).UTC(),
			CRC32:         rec.crc,
			ChecksumAlgo:  rec.ckAlgo,
			ChecksumType:  rec.ckType,
			Checksum:      append([]byte(nil), rec.ckSum...),
			ChecksumParts: int(rec.ckParts),
			Extents:       append([]volume.Extent(nil), rec.extents...),
			ACL:           displayACL(rec.acl),
			Tags:          tags,
			SSE:           rec.sse,
			SSEKeyMD5:     append([]byte(nil), rec.sseMD5...),
			SSEIV:         append([]byte(nil), rec.sseIV...),
		}
	case opDelete:
		if b, ok := s.buckets[rec.bucket]; ok {
			delete(b.objects, rec.key)
		}
	case opUploadCreate:
		if s.uploads == nil {
			s.uploads = map[string]*liveUpload{}
		}
		id := rec.etag
		if id == "" {
			return
		}
		if _, ok := s.uploads[id]; ok {
			return
		}
		tags, err := decodeTags(rec.tags)
		if err != nil {
			return
		}
		s.uploads[id] = &liveUpload{
			bucket:  rec.bucket,
			key:     rec.key,
			ctype:   rec.contentType,
			created: time.Unix(0, rec.mtime).UTC(),
			ckAlgo:  rec.ckAlgo,
			ckType:  rec.ckType,
			acl:     displayACL(rec.acl),
			tags:    tags,
			parts:   map[int]UploadPart{},
		}
	case opUploadPart:
		up := s.uploads[rec.key]
		if up == nil || rec.part < 1 || rec.part > 10000 || len(rec.extents) != 1 {
			return
		}
		var mt time.Time
		if rec.mtime != 0 {
			mt = time.Unix(0, rec.mtime).UTC()
		}
		up.parts[int(rec.part)] = UploadPart{
			ETag:         rec.etag,
			Size:         rec.size,
			Extent:       rec.extents[0],
			ModTime:      mt,
			ChecksumAlgo: rec.ckAlgo,
			Checksum:     append([]byte(nil), rec.ckSum...),
		}
	case opUploadDrop:
		delete(s.uploads, rec.key)
	case opPutCORS:
		if b, ok := s.buckets[rec.bucket]; ok {
			b.cors = rec.contentType
		}
	case opDeleteCORS:
		if b, ok := s.buckets[rec.bucket]; ok {
			b.cors = ""
		}
	case opSetObjectACL:
		if b, ok := s.buckets[rec.bucket]; ok {
			if o, ok := b.objects[rec.key]; ok {
				o.ACL = displayACL(rec.contentType)
			}
		}
	case opSetBucketACL:
		if b, ok := s.buckets[rec.bucket]; ok {
			b.acl = displayACL(rec.contentType)
		}
	case opSetObjectTag:
		if b, ok := s.buckets[rec.bucket]; ok {
			if o, ok := b.objects[rec.key]; ok {
				tags, err := decodeTags(rec.contentType)
				if err != nil {
					return
				}
				o.Tags = tags
			}
		}
	case opSetBucketTag:
		if b, ok := s.buckets[rec.bucket]; ok {
			tags, err := decodeTags(rec.contentType)
			if err != nil {
				return
			}
			b.tags = tags
		}
	case opPutWebsite:
		if b, ok := s.buckets[rec.bucket]; ok {
			b.website = rec.contentType
		}
	case opDeleteWebsite:
		if b, ok := s.buckets[rec.bucket]; ok {
			b.website = ""
		}
	case opPutNotify:
		if b, ok := s.buckets[rec.bucket]; ok {
			b.notify = rec.contentType
		}
	case opDeleteNotify:
		if b, ok := s.buckets[rec.bucket]; ok {
			b.notify = ""
		}
	case opPutLifecycle:
		if b, ok := s.buckets[rec.bucket]; ok {
			b.life = rec.contentType
		}
	case opDeleteLifecycle:
		if b, ok := s.buckets[rec.bucket]; ok {
			b.life = ""
		}
	}
}

func cloneObj(o *Object) Object {
	cp := *o
	cp.Extents = append([]volume.Extent(nil), o.Extents...)
	cp.Checksum = append([]byte(nil), o.Checksum...)
	cp.Tags = cloneTags(o.Tags)
	cp.SSEKeyMD5 = append([]byte(nil), o.SSEKeyMD5...)
	cp.SSEIV = append([]byte(nil), o.SSEIV...)
	return cp
}

func binaryUint32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}
