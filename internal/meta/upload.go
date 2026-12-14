package meta

import (
	"crypto/rand"
	"encoding/hex"
	"sort"
	"time"

	"github.com/kzxl/z-io/internal/volume"
)

// UploadPart is one persisted multipart part.
type UploadPart struct {
	ETag    string
	Size    int64
	Extent  volume.Extent
	ModTime time.Time
}

// Upload is a multipart session reloaded from the meta log.
type Upload struct {
	ID          string
	Bucket      string
	Key         string
	ContentType string
	Created     time.Time
	Parts       map[int]UploadPart
	Gen         uint64
}

type liveUpload struct {
	bucket  string
	key     string
	ctype   string
	created time.Time
	parts   map[int]UploadPart
}

// CreateUpload records a multipart upload. The id survives process restart.
func (s *Store) CreateUpload(bucket, key, contentType string) (string, error) {
	if !ValidBucket(bucket) || !ValidKey(key) {
		return "", ErrInvalidName
	}
	if len(contentType) > 1024 {
		return "", ErrInvalidName
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.buckets[bucket]; !ok {
		return "", ErrNoBucket
	}
	id, err := newUploadID()
	if err != nil {
		return "", err
	}
	if _, ok := s.uploads[id]; ok {
		return "", errUploadID
	}
	if err := s.appendLocked(record{
		op:          opUploadCreate,
		bucket:      bucket,
		key:         key,
		contentType: contentType,
		etag:        id,
		mtime:       time.Now().UnixNano(),
	}); err != nil {
		return "", err
	}
	return id, nil
}

// AddPart journals one part. ext is the offset returned by WriteNeedle.
func (s *Store) AddPart(bucket, key, id string, part int, etag string, size int64, ext volume.Extent) error {
	if part < 1 || part > 10000 || etag == "" || size < 0 {
		return ErrInvalidName
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	up, ok := s.uploads[id]
	if !ok || up.bucket != bucket || up.key != key {
		return ErrNoUpload
	}
	cur := ext
	if moved, ok := s.pending[ext.Offset]; ok {
		cur = moved
	}
	if cur.Size != size {
		return errPartSize
	}
	if err := s.appendLocked(record{
		op:      opUploadPart,
		bucket:  bucket,
		key:     id,
		etag:    etag,
		size:    size,
		mtime:   time.Now().UnixNano(),
		part:    uint32(part),
		extents: []volume.Extent{cur},
	}); err != nil {
		return err
	}
	delete(s.pending, ext.Offset)
	return nil
}

// LookupUpload returns a copy of the upload and the volume generation.
func (s *Store) LookupUpload(bucket, key, id string) (Upload, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	up, ok := s.uploads[id]
	if !ok || up.bucket != bucket || up.key != key {
		return Upload{}, ErrNoUpload
	}
	parts := make(map[int]UploadPart, len(up.parts))
	for n, p := range up.parts {
		parts[n] = p
	}
	return Upload{
		ID:          id,
		Bucket:      up.bucket,
		Key:         up.key,
		ContentType: up.ctype,
		Created:     up.created,
		Parts:       parts,
		Gen:         s.gen,
	}, nil
}

// ListUploads returns incomplete uploads in the bucket, ordered by key then id.
func (s *Store) ListUploads(bucket string) ([]Upload, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.buckets[bucket]; !ok {
		return nil, ErrNoBucket
	}
	out := make([]Upload, 0)
	for id, up := range s.uploads {
		if up.bucket != bucket {
			continue
		}
		out = append(out, Upload{
			ID:          id,
			Bucket:      up.bucket,
			Key:         up.key,
			ContentType: up.ctype,
			Created:     up.created,
			Gen:         s.gen,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// UploadCount is the number of incomplete multipart uploads.
func (s *Store) UploadCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.uploads)
}

// ExpireUploads drops multipart uploads created before now-ttl.
// ttl <= 0 is a no-op. Dropped part needles become GC candidates.
func (s *Store) ExpireUploads(now time.Time, ttl time.Duration) (int, error) {
	if ttl <= 0 {
		return 0, nil
	}
	cutoff := now.Add(-ttl)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.meta == nil {
		return 0, ErrClosed
	}
	ids := make([]string, 0)
	for id, up := range s.uploads {
		if up.created.IsZero() || !up.created.After(cutoff) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	n := 0
	for _, id := range ids {
		up := s.uploads[id]
		if up == nil {
			continue
		}
		if err := s.dropUploadLocked(up.bucket, up.key, id); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// DropUpload forgets an upload. Its needles become GC candidates.
func (s *Store) DropUpload(bucket, key, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropUploadLocked(bucket, key, id)
}

func (s *Store) dropUploadLocked(bucket, key, id string) error {
	up, ok := s.uploads[id]
	if !ok || up.bucket != bucket || up.key != key {
		return ErrNoUpload
	}
	return s.appendLocked(record{op: opUploadDrop, key: id, mtime: time.Now().UnixNano()})
}

// CommitUpload commits the completed object and drops the upload in one lock.
// gen must match LookupUpload. A mismatch returns ErrStale and leaves the upload.
func (s *Store) CommitUpload(bucket string, obj Object, uploadID string, gen uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != s.gen {
		return ErrStale
	}
	up, ok := s.uploads[uploadID]
	if !ok || up.bucket != bucket || up.key != obj.Key {
		return ErrNoUpload
	}
	if err := s.commitObjectLocked(bucket, obj); err != nil {
		return err
	}
	return s.dropUploadLocked(bucket, obj.Key, uploadID)
}

// CopyObject commits dst as a new name for the source bytes.
// Extents are shared, so the ETag is unchanged. replace uses contentType;
// otherwise the source content type is kept.
func (s *Store) CopyObject(dstBucket, dstKey, srcBucket, srcKey, contentType string, replace bool, ck *ObjectChecksum) (Object, error) {
	if !ValidBucket(dstBucket) || !ValidKey(dstKey) {
		return Object{}, ErrInvalidName
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src, err := s.headLocked(srcBucket, srcKey)
	if err != nil {
		return Object{}, err
	}
	if _, ok := s.buckets[dstBucket]; !ok {
		return Object{}, ErrNoBucket
	}
	obj := src
	obj.Key = dstKey
	obj.ModTime = time.Now().UTC()
	if ck != nil {
		obj.ChecksumAlgo = ck.Algo
		obj.ChecksumType = ck.Type
		obj.Checksum = append([]byte(nil), ck.Sum...)
		obj.ChecksumParts = ck.Parts
	}
	if replace {
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		if len(contentType) > 1024 {
			return Object{}, ErrInvalidName
		}
		obj.ContentType = contentType
	}
	if err := s.commitObjectLocked(dstBucket, obj); err != nil {
		return Object{}, err
	}
	return obj, nil
}

func newUploadID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

var (
	errUploadID = errStr("upload id collision")
	errPartSize = errStr("part size mismatch")
)

type errStr string

func (e errStr) Error() string { return string(e) }
