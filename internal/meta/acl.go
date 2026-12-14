package meta

import (
	"strings"
	"time"
)

const (
	// ACLPrivate is the default canned ACL.
	ACLPrivate = "private"
	// ACLPublicRead allows anonymous GET, HEAD, and List.
	ACLPublicRead = "public-read"
	// ACLPublicReadWrite allows the same anonymous reads. Writes still require SigV4.
	ACLPublicReadWrite = "public-read-write"
	// ACLAuthenticatedRead requires SigV4, same as private for this single-key server.
	ACLAuthenticatedRead = "authenticated-read"
	// ACLBucketOwnerRead is stored and enforced as an authenticated read.
	ACLBucketOwnerRead = "bucket-owner-read"
	// ACLBucketOwnerFull is stored and enforced as an authenticated read.
	ACLBucketOwnerFull = "bucket-owner-full-control"
	// ACLAWSExecRead is an object canned ACL. Reads require SigV4.
	ACLAWSExecRead = "aws-exec-read"
	// ACLLogDeliveryWrite is a bucket canned ACL. Reads require SigV4.
	ACLLogDeliveryWrite = "log-delivery-write"
)

// PublicRead reports whether anonymous GET, HEAD, and List are allowed.
func PublicRead(acl string) bool {
	switch acl {
	case ACLPublicRead, ACLPublicReadWrite:
		return true
	default:
		return false
	}
}

// ParseObjectACL accepts a canned object ACL. An empty value is private.
func ParseObjectACL(raw string) (string, error) {
	return parseACL(raw, false)
}

// ParseBucketACL accepts a canned bucket ACL. An empty value is private.
func ParseBucketACL(raw string) (string, error) {
	return parseACL(raw, true)
}

func parseACL(raw string, bucket bool) (string, error) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return ACLPrivate, nil
	}
	switch raw {
	case ACLPrivate, ACLPublicRead, ACLPublicReadWrite, ACLAuthenticatedRead, ACLBucketOwnerRead, ACLBucketOwnerFull:
		return raw, nil
	case ACLAWSExecRead:
		if bucket {
			return "", ErrBadACL
		}
		return raw, nil
	case ACLLogDeliveryWrite:
		if !bucket {
			return "", ErrBadACL
		}
		return raw, nil
	default:
		return "", ErrBadACL
	}
}

func storedACL(acl string) string {
	if acl == "" || acl == ACLPrivate {
		return ""
	}
	return acl
}

func displayACL(acl string) string {
	if acl == "" {
		return ACLPrivate
	}
	return acl
}

// PutObjectACL sets the canned ACL on an existing object.
func (s *Store) PutObjectACL(bucket, key, acl string) error {
	acl, err := ParseObjectACL(acl)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.buckets[bucket]
	if !ok {
		return ErrNoBucket
	}
	if _, ok := b.objects[key]; !ok {
		return ErrNoKey
	}
	return s.appendLocked(record{
		op:          opSetObjectACL,
		bucket:      bucket,
		key:         key,
		contentType: storedACL(acl),
		mtime:       time.Now().UnixNano(),
	})
}

// ObjectACL returns the canned ACL. A missing value is private.
func (s *Store) ObjectACL(bucket, key string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, err := s.headLocked(bucket, key)
	if err != nil {
		return "", err
	}
	return displayACL(o.ACL), nil
}

// PutBucketACL sets the canned ACL on an existing bucket.
func (s *Store) PutBucketACL(bucket, acl string) error {
	acl, err := ParseBucketACL(acl)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.buckets[bucket]; !ok {
		return ErrNoBucket
	}
	return s.appendLocked(record{
		op:          opSetBucketACL,
		bucket:      bucket,
		contentType: storedACL(acl),
		mtime:       time.Now().UnixNano(),
	})
}

// BucketACL returns the canned ACL. A missing value is private.
func (s *Store) BucketACL(bucket string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.buckets[bucket]
	if !ok {
		return "", ErrNoBucket
	}
	return displayACL(b.acl), nil
}
