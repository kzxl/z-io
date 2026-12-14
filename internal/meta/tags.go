package meta

import (
	"bytes"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxObjectTags is the S3 limit for one object.
	MaxObjectTags = 10
	// MaxBucketTags is the S3 limit for one bucket.
	MaxBucketTags = 50
)

// Tag is one object or bucket tag.
type Tag struct {
	Key   string
	Value string
}

// ValidateTags checks count, size, characters, and duplicate keys.
func ValidateTags(tags []Tag, max int) error {
	if len(tags) > max {
		return ErrBadTag
	}
	seen := make(map[string]struct{}, len(tags))
	for _, t := range tags {
		if t.Key == "" || utf8.RuneCountInString(t.Key) > 128 || utf8.RuneCountInString(t.Value) > 256 {
			return ErrBadTag
		}
		if !validTag(t.Key) || !validTag(t.Value) {
			return ErrBadTag
		}
		if _, ok := seen[t.Key]; ok {
			return ErrBadTag
		}
		seen[t.Key] = struct{}{}
	}
	return nil
}

func validTag(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == ' ' || r == '+' || r == '-' || r == '=' || r == '.' || r == '_' || r == ':' || r == '/' || r == '@' {
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		return false
	}
	return true
}

func encodeTags(tags []Tag) (string, error) {
	if len(tags) == 0 {
		return "", nil
	}
	var b bytes.Buffer
	for _, t := range tags {
		if err := writeStr(&b, t.Key); err != nil {
			return "", err
		}
		if err := writeStr(&b, t.Value); err != nil {
			return "", err
		}
	}
	return b.String(), nil
}

func decodeTags(s string) ([]Tag, error) {
	if s == "" {
		return nil, nil
	}
	p := []byte(s)
	var out []Tag
	for len(p) > 0 {
		var key, val string
		var err error
		if key, p, err = readStr(p); err != nil {
			return nil, err
		}
		if val, p, err = readStr(p); err != nil {
			return nil, err
		}
		out = append(out, Tag{Key: key, Value: val})
	}
	return out, nil
}

func cloneTags(tags []Tag) []Tag {
	if len(tags) == 0 {
		return nil
	}
	return append([]Tag(nil), tags...)
}

// PutObjectTags replaces the tag set. An empty set deletes every tag.
func (s *Store) PutObjectTags(bucket, key string, tags []Tag) error {
	if err := ValidateTags(tags, MaxObjectTags); err != nil {
		return err
	}
	enc, err := encodeTags(tags)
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
		op:          opSetObjectTag,
		bucket:      bucket,
		key:         key,
		contentType: enc,
		mtime:       time.Now().UnixNano(),
	})
}

// ObjectTags returns a copy of the object's tags.
func (s *Store) ObjectTags(bucket, key string) ([]Tag, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, err := s.headLocked(bucket, key)
	if err != nil {
		return nil, err
	}
	return cloneTags(o.Tags), nil
}

// DeleteObjectTags removes every tag from the object.
func (s *Store) DeleteObjectTags(bucket, key string) error {
	return s.PutObjectTags(bucket, key, nil)
}

// PutBucketTags replaces the bucket tag set.
func (s *Store) PutBucketTags(bucket string, tags []Tag) error {
	if err := ValidateTags(tags, MaxBucketTags); err != nil {
		return err
	}
	enc, err := encodeTags(tags)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.buckets[bucket]; !ok {
		return ErrNoBucket
	}
	return s.appendLocked(record{
		op:          opSetBucketTag,
		bucket:      bucket,
		contentType: enc,
		mtime:       time.Now().UnixNano(),
	})
}

// BucketTags returns a copy of the bucket's tags.
func (s *Store) BucketTags(bucket string) ([]Tag, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.buckets[bucket]
	if !ok {
		return nil, ErrNoBucket
	}
	return cloneTags(b.tags), nil
}

// DeleteBucketTags removes every tag from the bucket.
func (s *Store) DeleteBucketTags(bucket string) error {
	return s.PutBucketTags(bucket, nil)
}
