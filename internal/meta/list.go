package meta

import (
	"encoding/base64"
	"sort"
	"strings"
)

// ListOptions selects a page of ListObjectsV2.
type ListOptions struct {
	Prefix     string
	Delimiter  string
	Token      string
	StartAfter string
	MaxKeys    int
}

// ListItem is either an object or a common prefix.
type ListItem struct {
	Name         string
	CommonPrefix bool
	Object       Object
}

// ListPage is one page of a listing.
type ListPage struct {
	Items       []ListItem
	IsTruncated bool
	NextToken   string
}

// List returns a page of keys. Token, when set, overrides StartAfter.
func (s *Store) List(bucket string, opt ListOptions) (ListPage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.buckets[bucket]
	if !ok {
		return ListPage{}, ErrNoBucket
	}
	keys := make([]string, 0, len(b.objects))
	for k := range b.objects {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	items := make([]ListItem, 0)
	seenPrefix := map[string]struct{}{}
	for _, k := range keys {
		if !strings.HasPrefix(k, opt.Prefix) {
			continue
		}
		if opt.Delimiter != "" {
			rest := k[len(opt.Prefix):]
			if i := strings.Index(rest, opt.Delimiter); i >= 0 {
				cp := opt.Prefix + rest[:i+len(opt.Delimiter)]
				if _, ok := seenPrefix[cp]; ok {
					continue
				}
				seenPrefix[cp] = struct{}{}
				items = append(items, ListItem{Name: cp, CommonPrefix: true})
				continue
			}
		}
		items = append(items, ListItem{Name: k, Object: cloneObj(b.objects[k])})
	}

	start := 0
	switch {
	case opt.Token != "":
		name, exclusive, err := decodeToken(opt.Token)
		if err != nil {
			return ListPage{}, err
		}
		start = indexAfter(items, name, exclusive)
	case opt.StartAfter != "":
		start = indexAfter(items, opt.StartAfter, true)
	}
	if opt.MaxKeys < 0 {
		opt.MaxKeys = 0
	}
	end := start + opt.MaxKeys
	if end > len(items) {
		end = len(items)
	}
	page := append([]ListItem(nil), items[start:end]...)
	truncated := end < len(items)
	var next string
	if truncated {
		if len(page) == 0 {
			next = encodeToken(items[start].Name, false)
		} else {
			next = encodeToken(page[len(page)-1].Name, true)
		}
	}
	return ListPage{Items: page, IsTruncated: truncated, NextToken: next}, nil
}

func indexAfter(items []ListItem, name string, exclusive bool) int {
	for i := range items {
		if exclusive {
			if items[i].Name > name {
				return i
			}
			continue
		}
		if items[i].Name >= name {
			return i
		}
	}
	return len(items)
}

func encodeToken(name string, exclusive bool) string {
	flag := "0"
	if exclusive {
		flag = "1"
	}
	return flag + base64.RawURLEncoding.EncodeToString([]byte(name))
}

func decodeToken(s string) (string, bool, error) {
	if s == "" || (s[0] != '0' && s[0] != '1') {
		return "", false, ErrBadToken
	}
	b, err := base64.RawURLEncoding.DecodeString(s[1:])
	if err != nil {
		return "", false, ErrBadToken
	}
	return string(b), s[0] == '1', nil
}

func sortBuckets(in []BucketInfo) {
	sort.Slice(in, func(i, j int) bool { return in[i].Name < in[j].Name })
}
