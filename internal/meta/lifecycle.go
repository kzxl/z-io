package meta

import (
	"bytes"
	"encoding/xml"
	"io"
	"sort"
	"strings"
	"time"
)

const maxLifecycleRules = 100
const maxLifecycleDays = 36500

// LifecycleStats counts objects deleted and multipart uploads aborted by one pass.
type LifecycleStats struct {
	Expired int
	Aborted int
}

type lifeDoc struct {
	XMLName xml.Name   `xml:"LifecycleConfiguration"`
	Rules   []lifeRule `xml:"Rule"`
}

type lifeRule struct {
	ID         string      `xml:"ID"`
	Status     string      `xml:"Status"`
	Prefix     string      `xml:"Prefix"`
	Filter     *lifeFilter `xml:"Filter"`
	Expiration *lifeDays   `xml:"Expiration"`
	Abort      *lifeAbort  `xml:"AbortIncompleteMultipartUpload"`
	useFilter  bool        `xml:"-"`
	prefix     string      `xml:"-"`
	expireDays int         `xml:"-"`
	abortDays  int         `xml:"-"`
	enabled    bool        `xml:"-"`
}

type lifeFilter struct {
	Prefix string `xml:"Prefix"`
}

type lifeDays struct {
	Days int `xml:"Days"`
}

type lifeAbort struct {
	Days int `xml:"DaysAfterInitiation"`
}

type lifeOut struct {
	XMLName xml.Name      `xml:"LifecycleConfiguration"`
	Xmlns   string        `xml:"xmlns,attr"`
	Rules   []lifeOutRule `xml:"Rule"`
}

type lifeOutRule struct {
	ID         string      `xml:"ID,omitempty"`
	Status     string      `xml:"Status"`
	Prefix     *string     `xml:"Prefix,omitempty"`
	Filter     *lifeFilter `xml:"Filter,omitempty"`
	Expiration *lifeDays   `xml:"Expiration,omitempty"`
	Abort      *lifeAbort  `xml:"AbortIncompleteMultipartUpload,omitempty"`
}

// CanonicalLifecycle checks the subset of lifecycle XML this server applies
// and returns a stable document. Unsupported elements are rejected.
func CanonicalLifecycle(raw []byte) (string, error) {
	if err := rejectUnknownLifecycle(raw); err != nil {
		return "", err
	}
	rules, err := parseLifecycleBytes(raw)
	if err != nil {
		return "", err
	}
	out := lifeOut{
		Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/",
		Rules: make([]lifeOutRule, len(rules)),
	}
	for i, rule := range rules {
		dst := lifeOutRule{ID: rule.ID, Status: rule.Status}
		if rule.useFilter {
			dst.Filter = &lifeFilter{Prefix: rule.prefix}
		} else if rule.prefix != "" {
			p := rule.prefix
			dst.Prefix = &p
		}
		if rule.expireDays > 0 {
			dst.Expiration = &lifeDays{Days: rule.expireDays}
		}
		if rule.abortDays > 0 {
			dst.Abort = &lifeAbort{Days: rule.abortDays}
		}
		out.Rules[i] = dst
	}
	var b bytes.Buffer
	b.WriteString(xml.Header)
	enc := xml.NewEncoder(&b)
	if err := enc.Encode(out); err != nil {
		return "", ErrBadLifecycle
	}
	if b.Len() > maxBucketDoc {
		return "", ErrBadLifecycle
	}
	return b.String(), nil
}

// ApplyLifecycle deletes current objects and aborts incomplete multipart uploads
// that match an Enabled rule. Days is ModTime or upload creation plus Days×24h.
// Overlapping rules all apply. Disabled rules are ignored. Versioning is not used.
func (s *Store) ApplyLifecycle(now time.Time) (LifecycleStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.meta == nil {
		return LifecycleStats{}, ErrClosed
	}
	var stats LifecycleStats
	names := make([]string, 0, len(s.buckets))
	for name := range s.buckets {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		b := s.buckets[name]
		if b == nil || b.life == "" {
			continue
		}
		rules, err := parseLifecycle(b.life)
		if err != nil {
			return stats, err
		}
		aborted, err := s.abortLifecycleLocked(name, rules, now)
		if err != nil {
			return stats, err
		}
		stats.Aborted += aborted
		expired, err := s.expireLifecycleLocked(name, rules, now)
		if err != nil {
			return stats, err
		}
		stats.Expired += expired
	}
	return stats, nil
}

func (s *Store) abortLifecycleLocked(bucket string, rules []lifeRule, now time.Time) (int, error) {
	ids := make([]string, 0)
	for id, up := range s.uploads {
		if up.bucket != bucket {
			continue
		}
		if lifecycleAbort(rules, up.key, up.created, now) {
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

func (s *Store) expireLifecycleLocked(bucket string, rules []lifeRule, now time.Time) (int, error) {
	b := s.buckets[bucket]
	if b == nil {
		return 0, nil
	}
	keys := make([]string, 0)
	for key, obj := range b.objects {
		if obj == nil {
			continue
		}
		if lifecycleExpire(rules, key, obj.ModTime, now) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	n := 0
	for _, key := range keys {
		if _, ok := b.objects[key]; !ok {
			continue
		}
		if err := s.appendLocked(record{op: opDelete, bucket: bucket, key: key, mtime: now.UnixNano()}); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func lifecycleAbort(rules []lifeRule, key string, created time.Time, now time.Time) bool {
	for _, rule := range rules {
		if rule.enabled && rule.abortDays > 0 && strings.HasPrefix(key, rule.prefix) && due(created, rule.abortDays, now) {
			return true
		}
	}
	return false
}

func lifecycleExpire(rules []lifeRule, key string, mod time.Time, now time.Time) bool {
	for _, rule := range rules {
		if rule.enabled && rule.expireDays > 0 && strings.HasPrefix(key, rule.prefix) && due(mod, rule.expireDays, now) {
			return true
		}
	}
	return false
}

func due(at time.Time, days int, now time.Time) bool {
	if days < 1 || at.IsZero() {
		return false
	}
	deadline := at.Add(time.Duration(days) * 24 * time.Hour)
	return !now.Before(deadline)
}

func parseLifecycle(doc string) ([]lifeRule, error) {
	return parseLifecycleBytes([]byte(doc))
}

func parseLifecycleBytes(raw []byte) ([]lifeRule, error) {
	var doc lifeDoc
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.CharsetReader = utf8Charset
	if err := dec.Decode(&doc); err != nil {
		return nil, ErrBadLifecycle
	}
	if len(doc.Rules) == 0 || len(doc.Rules) > maxLifecycleRules {
		return nil, ErrBadLifecycle
	}
	seenID := map[string]struct{}{}
	for i := range doc.Rules {
		rule := &doc.Rules[i]
		rule.ID = strings.TrimSpace(rule.ID)
		rule.Status = strings.TrimSpace(rule.Status)
		if rule.ID != "" {
			if len(rule.ID) > 255 {
				return nil, ErrBadLifecycle
			}
			if _, ok := seenID[rule.ID]; ok {
				return nil, ErrBadLifecycle
			}
			seenID[rule.ID] = struct{}{}
		}
		if rule.Status != "Enabled" && rule.Status != "Disabled" {
			return nil, ErrBadLifecycle
		}
		rule.enabled = rule.Status == "Enabled"
		if rule.Filter != nil && strings.TrimSpace(rule.Prefix) != "" {
			return nil, ErrBadLifecycle
		}
		if rule.Filter != nil {
			rule.useFilter = true
			rule.prefix = strings.TrimSpace(rule.Filter.Prefix)
		} else {
			rule.prefix = strings.TrimSpace(rule.Prefix)
		}
		if len(rule.prefix) > 1024 {
			return nil, ErrBadLifecycle
		}
		if rule.Expiration != nil {
			if rule.Expiration.Days < 1 || rule.Expiration.Days > maxLifecycleDays {
				return nil, ErrBadLifecycle
			}
			rule.expireDays = rule.Expiration.Days
		}
		if rule.Abort != nil {
			if rule.Abort.Days < 1 || rule.Abort.Days > maxLifecycleDays {
				return nil, ErrBadLifecycle
			}
			rule.abortDays = rule.Abort.Days
		}
		if rule.expireDays == 0 && rule.abortDays == 0 {
			return nil, ErrBadLifecycle
		}
	}
	return doc.Rules, nil
}

func rejectUnknownLifecycle(raw []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.CharsetReader = utf8Charset
	allowed := map[string]struct{}{
		"LifecycleConfiguration":         {},
		"Rule":                           {},
		"ID":                             {},
		"Status":                         {},
		"Prefix":                         {},
		"Filter":                         {},
		"Expiration":                     {},
		"Days":                           {},
		"AbortIncompleteMultipartUpload": {},
		"DaysAfterInitiation":            {},
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return ErrBadLifecycle
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if _, ok := allowed[se.Name.Local]; !ok {
			return ErrBadLifecycle
		}
	}
}

func utf8Charset(charset string, input io.Reader) (io.Reader, error) {
	if strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "us-ascii") {
		return input, nil
	}
	return nil, io.ErrUnexpectedEOF
}
