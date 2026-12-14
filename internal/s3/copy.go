package s3

import (
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/kzxl/z-io/internal/meta"
	"github.com/kzxl/z-io/internal/volume"
)

type copyResult struct {
	XMLName      xml.Name `xml:"CopyObjectResult"`
	Xmlns        string   `xml:"xmlns,attr"`
	LastModified string
	ETag         string
}

type copyPartResult struct {
	XMLName      xml.Name `xml:"CopyPartResult"`
	Xmlns        string   `xml:"xmlns,attr"`
	LastModified string
	ETag         string
}

func (h *Handler) copyObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if !h.allowPut(w, r, bucket, key) {
		return
	}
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
	acl, err := meta.ParseObjectACL(r.Header.Get("X-Amz-Acl"))
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	tagReplace, err := taggingDirective(r.Header.Get("X-Amz-Tagging-Directive"))
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	var tags []meta.Tag
	if tagReplace {
		tags, err = parseAmzTagging(r.Header.Get("X-Amz-Tagging"), meta.MaxObjectTags)
		if err != nil {
			h.writeErr(w, r, err)
			return
		}
	} else if strings.TrimSpace(r.Header.Get("X-Amz-Tagging")) != "" {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "x-amz-tagging requires x-amz-tagging-directive REPLACE.")
		return
	}
	ck, err := parseChecksum(r, scopeObject)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	src, herr := h.store.Head(srcBucket, srcKey)
	if herr != nil {
		h.writeErr(w, r, herr)
		return
	}
	if err := h.checkCopySSE(r, src); err != nil {
		h.writeErr(w, r, err)
		return
	}
	if ck.active() {
		if src.SSE != "" {
			h.writeErr(w, r, errSSEChecksum)
			return
		}
		dig, derr := h.store.DigestExtents(src.Extents)
		if derr != nil {
			h.writeErr(w, r, derr)
			return
		}
		if verr := ck.verify(viewPayload(dig)); verr != nil {
			h.writeErr(w, r, verr)
			return
		}
	}
	ctype := r.Header.Get("Content-Type")
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	obj, err := h.store.CopyObject(bucket, key, srcBucket, srcKey, meta.CopySpec{
		ContentType: ctype,
		ReplaceMeta: replace,
		Checksum:    ck.persisted(),
		ACL:         acl,
		ReplaceTags: tagReplace,
		Tags:        tags,
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.Header().Set("ETag", quoteETag(obj.ETag))
	ck.apply(w.Header())
	writeSSEHeaders(w.Header(), obj)
	h.puts.Add(1)
	h.maybeNotify(bucket, key, "s3:ObjectCreated:Copy")
	writeXML(w, http.StatusOK, copyResult{
		Xmlns:        "http://s3.amazonaws.com/doc/2006-03-01/",
		LastModified: obj.ModTime.UTC().Format("2006-01-02T15:04:05.000Z"),
		ETag:         quoteETag(obj.ETag),
	})
}

func (h *Handler) uploadPartCopy(w http.ResponseWriter, r *http.Request, bucket, key, uploadID string, partNum int, up meta.Upload) {
	srcBucket, srcKey, err := parseCopySource(r.Header.Get("X-Amz-Copy-Source"))
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if !meta.ValidBucket(srcBucket) || !meta.ValidKey(srcKey) {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The copy source is not valid.")
		return
	}
	var src io.Reader
	var n int64
	if rh := r.Header.Get("X-Amz-Copy-Source-Range"); rh != "" {
		obj, herr := h.store.Head(srcBucket, srcKey)
		if herr != nil {
			h.writeErr(w, r, herr)
			return
		}
		start, end, rerr := parseRange(rh, obj.Size)
		if rerr != nil {
			w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(obj.Size, 10))
			h.fail(w, r, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "The requested range is not satisfiable.")
			return
		}
		_, src, err = h.store.GetRange(srcBucket, srcKey, start, end)
		if err != nil {
			h.writeErr(w, r, err)
			return
		}
		n = end - start + 1
	} else {
		obj, reader, gerr := h.store.Get(srcBucket, srcKey)
		if gerr != nil {
			h.writeErr(w, r, gerr)
			return
		}
		src = reader
		n = obj.Size
	}
	if c, ok := src.(io.Closer); ok {
		defer c.Close()
	}
	ck, err := parseChecksum(r, scopePart)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if err := requirePartChecksum(up, ck); err != nil {
		h.writeErr(w, r, err)
		return
	}
	src = ck.wrap(src)
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	res, err := h.store.WriteNeedle(src, func(res volume.AppendResult) error {
		if res.Size != n {
			return errIncomplete
		}
		return ck.verify(digestView{crc32: res.CRC32, sha256: res.SHA256})
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	etag := hex.EncodeToString(res.MD5)
	ckAlgo, ckSum := partChecksum(ck)
	if err := h.store.AddPart(bucket, key, uploadID, partNum, etag, res.Size, res.Extent, ckAlgo, ckSum); err != nil {
		h.store.Abandon(res.Extent)
		h.writeErr(w, r, err)
		return
	}
	w.Header().Set("ETag", quoteETag(etag))
	ck.apply(w.Header())
	h.puts.Add(1)
	writeXML(w, http.StatusOK, copyPartResult{
		Xmlns:        "http://s3.amazonaws.com/doc/2006-03-01/",
		LastModified: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		ETag:         quoteETag(etag),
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
