package s3

import (
	"crypto/md5"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/kzxl/z-io/internal/meta"
)

type taggingDoc struct {
	XMLName xml.Name `xml:"Tagging"`
	Xmlns   string   `xml:"xmlns,attr,omitempty"`
	TagSet  tagSet   `xml:"TagSet"`
}

type tagSet struct {
	Tags []tagXML `xml:"Tag"`
}

type tagXML struct {
	Key   string `xml:"Key"`
	Value string `xml:"Value"`
}

func (h *Handler) taggingOp(w http.ResponseWriter, r *http.Request, bucket, key string) {
	switch {
	case r.Method == http.MethodPut && key == "":
		h.putBucketTagging(w, r, bucket)
	case r.Method == http.MethodGet && key == "":
		h.getBucketTagging(w, r, bucket)
	case r.Method == http.MethodDelete && key == "":
		h.deleteBucketTagging(w, r, bucket)
	case r.Method == http.MethodPut && key != "":
		h.putObjectTagging(w, r, bucket, key)
	case r.Method == http.MethodGet && key != "":
		h.getObjectTagging(w, r, bucket, key)
	case r.Method == http.MethodDelete && key != "":
		h.deleteObjectTagging(w, r, bucket, key)
	default:
		h.fail(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The tagging operation does not support this method.")
	}
}

func (h *Handler) putBucketTagging(w http.ResponseWriter, r *http.Request, bucket string) {
	tags, err := readTaggingBody(w, r, meta.MaxBucketTags)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if err := h.store.PutBucketTags(bucket, tags); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) getBucketTagging(w http.ResponseWriter, r *http.Request, bucket string) {
	tags, err := h.store.BucketTags(bucket)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeTagging(w, tags)
}

func (h *Handler) deleteBucketTagging(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.DeleteBucketTags(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) putObjectTagging(w http.ResponseWriter, r *http.Request, bucket, key string) {
	tags, err := readTaggingBody(w, r, meta.MaxObjectTags)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if err := h.store.PutObjectTags(bucket, key, tags); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) getObjectTagging(w http.ResponseWriter, r *http.Request, bucket, key string) {
	tags, err := h.store.ObjectTags(bucket, key)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeTagging(w, tags)
}

func (h *Handler) deleteObjectTagging(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if err := h.store.DeleteObjectTags(bucket, key); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func readTaggingBody(w http.ResponseWriter, r *http.Request, max int) ([]meta.Tag, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		return nil, meta.ErrBadTag
	}
	if _, present := normalizeMD5(r.Header.Get("Content-Md5")); !present {
		return nil, errMissingMD5
	}
	sum := md5.Sum(raw)
	if err := checkMD5(r.Header.Get("Content-Md5"), sum[:]); err != nil {
		return nil, err
	}
	return parseTaggingXML(raw, max)
}

func parseTaggingXML(raw []byte, max int) ([]meta.Tag, error) {
	var doc taggingDoc
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, meta.ErrBadTag
	}
	tags := make([]meta.Tag, 0, len(doc.TagSet.Tags))
	for _, t := range doc.TagSet.Tags {
		tags = append(tags, meta.Tag{Key: t.Key, Value: t.Value})
	}
	if err := meta.ValidateTags(tags, max); err != nil {
		return nil, err
	}
	return tags, nil
}

func writeTagging(w http.ResponseWriter, tags []meta.Tag) {
	doc := taggingDoc{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/"}
	for _, t := range tags {
		doc.TagSet.Tags = append(doc.TagSet.Tags, tagXML{Key: t.Key, Value: t.Value})
	}
	writeXML(w, http.StatusOK, doc)
}

// parseAmzTagging reads the x-amz-tagging header (key=value&key2=value2).
// An empty header is no tags.
func parseAmzTagging(raw string, max int) ([]meta.Tag, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, "&")
	tags := make([]meta.Tag, 0, len(parts))
	for _, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		if !ok || k == "" {
			return nil, meta.ErrBadTag
		}
		key, err := url.QueryUnescape(k)
		if err != nil {
			return nil, meta.ErrBadTag
		}
		val, err := url.QueryUnescape(v)
		if err != nil {
			return nil, meta.ErrBadTag
		}
		tags = append(tags, meta.Tag{Key: key, Value: val})
	}
	if err := meta.ValidateTags(tags, max); err != nil {
		return nil, err
	}
	return tags, nil
}

func taggingDirective(v string) (replace bool, err error) {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "", "COPY":
		return false, nil
	case "REPLACE":
		return true, nil
	default:
		return false, errBadCopy
	}
}
