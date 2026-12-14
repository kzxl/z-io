package s3

import (
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/kzxl/z-io/internal/meta"
)

type copyResult struct {
	XMLName      xml.Name `xml:"CopyObjectResult"`
	Xmlns        string   `xml:"xmlns,attr"`
	LastModified string
	ETag         string
}

func (h *Handler) copyObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	srcBucket, srcKey, err := parseCopySource(r.Header.Get("X-Amz-Copy-Source"))
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if !meta.ValidBucket(srcBucket) || !meta.ValidKey(srcKey) {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The copy source is not valid.")
		return
	}
	replace, err := metadataDirective(r.Header.Get("X-Amz-Metadata-Directive"))
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	ctype := r.Header.Get("Content-Type")
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	obj, err := h.store.CopyObject(bucket, key, srcBucket, srcKey, ctype, replace)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.Header().Set("ETag", quoteETag(obj.ETag))
	writeXML(w, http.StatusOK, copyResult{
		Xmlns:        "http://s3.amazonaws.com/doc/2006-03-01/",
		LastModified: obj.ModTime.UTC().Format("2006-01-02T15:04:05.000Z"),
		ETag:         quoteETag(obj.ETag),
	})
}

func parseCopySource(raw string) (bucket, key string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errBadCopy
	}
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		q := raw[i+1:]
		raw = raw[:i]
		if strings.Contains(strings.ToLower(q), "versionid=") {
			return "", "", errCopyVer
		}
	}
	decoded, uerr := url.PathUnescape(raw)
	if uerr != nil {
		return "", "", errBadCopy
	}
	decoded = strings.TrimLeft(decoded, "/")
	i := strings.IndexByte(decoded, '/')
	if i <= 0 || i == len(decoded)-1 {
		return "", "", errBadCopy
	}
	return decoded[:i], decoded[i+1:], nil
}

func metadataDirective(v string) (replace bool, err error) {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "", "COPY":
		return false, nil
	case "REPLACE":
		return true, nil
	default:
		return false, errBadCopy
	}
}
