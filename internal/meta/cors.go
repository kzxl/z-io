package meta

import "time"

// ErrNoCORS means the bucket exists and has no CORS document.
var ErrNoCORS = errStr("no such cors")

const maxCORSDocument = 65535

// PutCORS replaces the bucket CORS document. doc is canonical XML.
func (s *Store) PutCORS(bucket, doc string) error {
	if !ValidBucket(bucket) {
		return ErrInvalidName
	}
	if doc == "" || len(doc) > maxCORSDocument {
		return ErrInvalidName
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.buckets[bucket]; !ok {
		return ErrNoBucket
	}
	return s.appendLocked(record{
		op:          opPutCORS,
		bucket:      bucket,
		contentType: doc,
		mtime:       time.Now().UnixNano(),
	})
}

// GetCORS returns the stored CORS document.
func (s *Store) GetCORS(bucket string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.buckets[bucket]
	if !ok {
		return "", ErrNoBucket
	}
	if b.cors == "" {
		return "", ErrNoCORS
	}
	return b.cors, nil
}

// CORSDocument reports the bucket document when one is stored.
// A missing bucket or an empty document reports set=false so the caller
// can fall back to the process-wide CORS mode.
func (s *Store) CORSDocument(bucket string) (doc string, set bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.buckets[bucket]
	if !ok || b.cors == "" {
		return "", false
	}
	return b.cors, true
}

// DeleteCORS removes a bucket CORS document.
// A bucket with no document is success. A missing bucket is ErrNoBucket.
func (s *Store) DeleteCORS(bucket string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.buckets[bucket]
	if !ok {
		return ErrNoBucket
	}
	if b.cors == "" {
		return nil
	}
	return s.appendLocked(record{
		op:     opDeleteCORS,
		bucket: bucket,
		mtime:  time.Now().UnixNano(),
	})
}
