package s3

import (
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/kzxl/z-io/internal/meta"
	"github.com/kzxl/z-io/internal/sigv4"
	"github.com/kzxl/z-io/internal/volume"
)

type initiateResult struct {
	XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
	Xmlns    string   `xml:"xmlns,attr"`
	Bucket   string
	Key      string
	UploadId string
}

type completeResult struct {
	XMLName  xml.Name `xml:"CompleteMultipartUploadResult"`
	Xmlns    string   `xml:"xmlns,attr"`
	Location string
	Bucket   string
	Key      string
	ETag     string
}

type completeXML struct {
	Parts []completePart `xml:"Part"`
}

type completePart struct {
	PartNumber int    `xml:"PartNumber"`
	ETag       string `xml:"ETag"`
}

// minPartBytes is the S3 minimum size of every part except the last one.
const minPartBytes int64 = 5 << 20

func (h *Handler) createMultipart(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if err := h.store.HasBucket(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	ctype := r.Header.Get("Content-Type")
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	id, err := h.store.CreateUpload(bucket, key, ctype)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeXML(w, http.StatusOK, initiateResult{
		Xmlns:    "http://s3.amazonaws.com/doc/2006-03-01/",
		Bucket:   bucket,
		Key:      key,
		UploadId: id,
	})
}

func (h *Handler) uploadPart(w http.ResponseWriter, r *http.Request, auth sigv4.AuthResult, bucket, key, uploadID, partRaw string) {
	partNum, err := strconv.Atoi(partRaw)
	if err != nil || partNum < 1 || partNum > 10000 {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "partNumber must be between 1 and 10000.")
		return
	}
	if _, err := h.store.LookupUpload(bucket, key, uploadID); err != nil {
		h.writeErr(w, r, err)
		return
	}
	if r.Header.Get("X-Amz-Copy-Source") != "" {
		h.uploadPartCopy(w, r, bucket, key, uploadID, partNum)
		return
	}
	ck, err := parseChecksum(r, false)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	body, expect, _, err := h.openBody(r, auth)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	body = ck.wrap(body)
	wantSHA := r.Header.Get("X-Amz-Content-Sha256")
	res, err := h.store.WriteNeedle(body, func(res volume.AppendResult) error {
		if expect >= 0 && res.Size != expect {
			return errIncomplete
		}
		if !strings.HasPrefix(wantSHA, "STREAMING-") {
			if err := checkSHA(wantSHA, res.SHA256); err != nil {
				return err
			}
		}
		return ck.verify(res.CRC32, 0, res.SHA256)
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	etag := hex.EncodeToString(res.MD5)
	if err := h.store.AddPart(bucket, key, uploadID, partNum, etag, res.Size, res.Extent); err != nil {
		h.store.Abandon(res.Extent)
		h.writeErr(w, r, err)
		return
	}
	w.Header().Set("ETag", quoteETag(etag))
	ck.apply(w.Header())
	h.puts.Add(1)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) completeMultipart(w http.ResponseWriter, r *http.Request, bucket, key, uploadID string) {
	var body completeXML
	dec := xml.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	if err := dec.Decode(&body); err != nil || len(body.Parts) == 0 {
		h.fail(w, r, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed or did not validate.")
		return
	}
	seen := map[int]struct{}{}
	for _, p := range body.Parts {
		if p.PartNumber < 1 || p.PartNumber > 10000 {
			h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "partNumber must be between 1 and 10000.")
			return
		}
		if _, ok := seen[p.PartNumber]; ok {
			h.fail(w, r, http.StatusBadRequest, "InvalidPart", "Duplicate part number.")
			return
		}
		seen[p.PartNumber] = struct{}{}
	}
	sort.Slice(body.Parts, func(i, j int) bool { return body.Parts[i].PartNumber < body.Parts[j].PartNumber })
	ck, err := parseChecksum(r, true)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}

	var committed meta.Object
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		up, err := h.store.LookupUpload(bucket, key, uploadID)
		if err != nil {
			h.writeErr(w, r, err)
			return
		}
		hexes := make([]string, len(body.Parts))
		exts := make([]volume.Extent, len(body.Parts))
		var size int64
		for i, p := range body.Parts {
			got, ok := up.Parts[p.PartNumber]
			if !ok || normalizeETag(p.ETag) != got.ETag {
				h.fail(w, r, http.StatusBadRequest, "InvalidPart", "One or more of the specified parts could not be found.")
				return
			}
			if i < len(body.Parts)-1 && got.Size < minPartBytes {
				h.fail(w, r, http.StatusBadRequest, "EntityTooSmall", "Your proposed upload is smaller than the minimum allowed size. Each part must be at least 5 MiB in size, except the last part.")
				return
			}
			hexes[i] = got.ETag
			exts[i] = got.Extent
			size += got.Size
		}
		etag, err := MultipartETag(hexes)
		if err != nil {
			h.writeErr(w, r, err)
			return
		}
		dig, err := h.store.DigestMatch(exts, up.Gen)
		if err != nil {
			if err == meta.ErrStale {
				lastErr = err
				continue
			}
			h.writeErr(w, r, err)
			return
		}
		if dig.Size != size {
			h.fail(w, r, http.StatusInternalServerError, "InternalError", "Part sizes did not match the stored needles.")
			return
		}
		if err := ck.verify(dig.CRC32, dig.CRC32C, dig.SHA256); err != nil {
			h.writeErr(w, r, err)
			return
		}
		obj := meta.Object{
			Key:         key,
			ETag:        etag,
			Size:        size,
			ContentType: up.ContentType,
			CRC32:       dig.CRC32,
			Extents:     exts,
		}
		if err := h.store.CommitUpload(bucket, obj, uploadID, up.Gen); err != nil {
			if err == meta.ErrStale {
				lastErr = err
				continue
			}
			h.writeErr(w, r, err)
			return
		}
		committed = obj
		lastErr = nil
		break
	}
	if lastErr != nil {
		h.writeErr(w, r, lastErr)
		return
	}

	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	w.Header().Set("ETag", quoteETag(committed.ETag))
	ck.apply(w.Header())
	writeXML(w, http.StatusOK, completeResult{
		Xmlns:    "http://s3.amazonaws.com/doc/2006-03-01/",
		Location: scheme + "://" + r.Host + r.URL.EscapedPath(),
		Bucket:   bucket,
		Key:      key,
		ETag:     quoteETag(committed.ETag),
	})
}

func (h *Handler) abortMultipart(w http.ResponseWriter, r *http.Request, bucket, key, uploadID string) {
	if err := h.store.DropUpload(bucket, key, uploadID); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
