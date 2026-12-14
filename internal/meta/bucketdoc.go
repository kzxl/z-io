package meta

import "time"

// ErrNoWebsite means the bucket exists and has no website configuration.
var ErrNoWebsite = errStr("no such website")

// ErrNoNotification means the bucket exists and has no notification configuration.
var ErrNoNotification = errStr("no such notification")

// ErrNoLifecycle means the bucket exists and has no lifecycle configuration.
var ErrNoLifecycle = errStr("no such lifecycle")

// ErrBadLifecycle means the lifecycle document is not in the subset this server stores.
var ErrBadLifecycle = errStr("bad lifecycle")

const maxBucketDoc = 65535

// PutWebsite replaces the bucket website document. doc is canonical XML.
func (s *Store) PutWebsite(bucket, doc string) error {
	return s.putBucketDoc(bucket, doc, opPutWebsite)
}

// Website returns the stored website document.
func (s *Store) Website(name string) (string, error) {
	return s.bucketDoc(name, func(b *bucket) string { return b.website }, ErrNoWebsite)
}

// DeleteWebsite removes a website document.
// A bucket with no document is success. A missing bucket is ErrNoBucket.
func (s *Store) DeleteWebsite(name string) error {
	return s.deleteBucketDoc(name, func(b *bucket) bool { return b.website != "" }, opDeleteWebsite)
}

// PutNotification replaces the bucket notification document.
func (s *Store) PutNotification(bucket, doc string) error {
	return s.putBucketDoc(bucket, doc, opPutNotify)
}

// Notification returns the stored notification document.
func (s *Store) Notification(name string) (string, error) {
	return s.bucketDoc(name, func(b *bucket) string { return b.notify }, ErrNoNotification)
}

// DeleteNotification removes a notification document.
// A bucket with no document is success. A missing bucket is ErrNoBucket.
func (s *Store) DeleteNotification(name string) error {
	return s.deleteBucketDoc(name, func(b *bucket) bool { return b.notify != "" }, opDeleteNotify)
}

// PutLifecycle replaces the bucket lifecycle document. doc must be canonical XML.
func (s *Store) PutLifecycle(bucket, doc string) error {
	if _, err := parseLifecycle(doc); err != nil {
		return err
	}
	return s.putBucketDoc(bucket, doc, opPutLifecycle)
}

// Lifecycle returns the stored lifecycle document.
func (s *Store) Lifecycle(name string) (string, error) {
	return s.bucketDoc(name, func(b *bucket) string { return b.life }, ErrNoLifecycle)
}

// DeleteLifecycle removes a lifecycle document.
// A bucket with no document is success. A missing bucket is ErrNoBucket.
func (s *Store) DeleteLifecycle(name string) error {
	return s.deleteBucketDoc(name, func(b *bucket) bool { return b.life != "" }, opDeleteLifecycle)
}

func (s *Store) putBucketDoc(bucket, doc string, op byte) error {
	if !ValidBucket(bucket) || doc == "" || len(doc) > maxBucketDoc {
		return ErrInvalidName
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.buckets[bucket]; !ok {
		return ErrNoBucket
	}
	return s.appendLocked(record{
		op:          op,
		bucket:      bucket,
		contentType: doc,
		mtime:       time.Now().UnixNano(),
	})
}

func (s *Store) bucketDoc(bucket string, pick func(*bucket) string, missing error) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.buckets[bucket]
	if !ok {
		return "", ErrNoBucket
	}
	doc := pick(b)
	if doc == "" {
		return "", missing
	}
	return doc, nil
}

func (s *Store) deleteBucketDoc(bucket string, set func(*bucket) bool, op byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.buckets[bucket]
	if !ok {
		return ErrNoBucket
	}
	if !set(b) {
		return nil
	}
	return s.appendLocked(record{op: op, bucket: bucket, mtime: time.Now().UnixNano()})
}
