package s3

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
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
	XMLName           xml.Name `xml:"CompleteMultipartUploadResult"`
	Xmlns             string   `xml:"xmlns,attr"`
	Location          string
	Bucket            string
	Key               string
	ETag              string
	ChecksumCRC32     string `xml:"ChecksumCRC32,omitempty"`
	ChecksumCRC32C    string `xml:"ChecksumCRC32C,omitempty"`
	ChecksumSHA1      string `xml:"ChecksumSHA1,omitempty"`
	ChecksumSHA256    string `xml:"ChecksumSHA256,omitempty"`
	ChecksumCRC64NVME string `xml:"ChecksumCRC64NVME,omitempty"`
	ChecksumType      string `xml:"ChecksumType,omitempty"`
}

type completeXML struct {
	Parts []completePart `xml:"Part"`
}

type completePart struct {
	PartNumber        int    `xml:"PartNumber"`
	ETag              string `xml:"ETag"`
	ChecksumCRC32     string `xml:"ChecksumCRC32"`
	ChecksumCRC32C    string `xml:"ChecksumCRC32C"`
	ChecksumSHA1      string `xml:"ChecksumSHA1"`
	ChecksumSHA256    string `xml:"ChecksumSHA256"`
	ChecksumCRC64NVME string `xml:"ChecksumCRC64NVME"`
}

// minPartBytes is the S3 minimum size of every part except the last one.
const minPartBytes int64 = 5 << 20

func (h *Handler) createMultipart(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if err := rejectMultipartSSE(r); err != nil {
		h.writeErr(w, r, err)
		return
	}
	if err := h.store.HasBucket(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	ctype := r.Header.Get("Content-Type")
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	acl, err := meta.ParseObjectACL(r.Header.Get("X-Amz-Acl"))
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	tags, err := parseAmzTagging(r.Header.Get("X-Amz-Tagging"), meta.MaxObjectTags)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	algo, typ, err := uploadChecksumSpec(r)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	id, err := h.store.CreateUpload(bucket, key, ctype, algo, typ, acl, tags)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if algo != "" {
		w.Header().Set("X-Amz-Checksum-Algorithm", algo)
		w.Header().Set("X-Amz-Checksum-Type", typ)
	}
	writeXML(w, http.StatusOK, initiateResult{
		Xmlns:    "http://s3.amazonaws.com/doc/2006-03-01/",
		Bucket:   bucket,
		Key:      key,
		UploadId: id,
	})
}

func (h *Handler) uploadPart(w http.ResponseWriter, r *http.Request, auth sigv4.AuthResult, bucket, key, uploadID, partRaw string) {
	if err := rejectMultipartSSE(r); err != nil {
		h.writeErr(w, r, err)
		return
	}
	partNum, err := strconv.Atoi(partRaw)
	if err != nil || partNum < 1 || partNum > 10000 {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "partNumber must be between 1 and 10000.")
		return
	}
	up, err := h.store.LookupUpload(bucket, key, uploadID)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if r.Header.Get("X-Amz-Copy-Source") != "" {
		h.uploadPartCopy(w, r, bucket, key, uploadID, partNum, up)
		return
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
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) completeMultipart(w http.ResponseWriter, r *http.Request, bucket, key, uploadID string) {
	if err := rejectMultipartSSE(r); err != nil {
		h.writeErr(w, r, err)
		return
	}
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
	ck, err := parseChecksum(r, scopeComplete)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	preview, err := h.store.LookupUpload(bucket, key, uploadID)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	ck, err = alignUploadChecksum(ck, preview)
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
		dig, partDigs, err := h.store.DigestParts(exts, up.Gen)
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
		headerAlgo := ""
		if ck.active() {
			headerAlgo = ck.algo
		}
		if err := verifyPartChecksumXML(body.Parts, partDigs, headerAlgo); err != nil {
			h.writeErr(w, r, err)
			return
		}
		if ck.active() && ck.kind == kindComposite {
			sums := make([][]byte, len(partDigs))
			for i, d := range partDigs {
				sums[i] = partDigestBytes(ck.algo, d)
			}
			if err := ck.verifyComposite(sums); err != nil {
				h.writeErr(w, r, err)
				return
			}
		} else if err := ck.verify(viewPayload(dig)); err != nil {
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
			ACL:         up.ACL,
			Tags:        up.Tags,
		}
		applyObjectChecksum(&obj, ck.persisted())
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
	h.maybeNotify(bucket, key, "s3:ObjectCreated:CompleteMultipartUpload")
	result := completeResult{
		Xmlns:    "http://s3.amazonaws.com/doc/2006-03-01/",
		Location: scheme + "://" + r.Host + r.URL.EscapedPath(),
		Bucket:   bucket,
		Key:      key,
		ETag:     quoteETag(committed.ETag),
	}
	fillCompleteChecksum(&result, ck.persisted())
	writeXML(w, http.StatusOK, result)
}

func (h *Handler) abortMultipart(w http.ResponseWriter, r *http.Request, bucket, key, uploadID string) {
	if err := h.store.DropUpload(bucket, key, uploadID); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func fillCompleteChecksum(res *completeResult, ck *meta.ObjectChecksum) {
	if ck == nil {
		return
	}
	val := formatChecksumValue(ck.Sum, ck.Type, ck.Parts)
	switch ck.Algo {
	case "CRC32":
		res.ChecksumCRC32 = val
	case "CRC32C":
		res.ChecksumCRC32C = val
	case "SHA1":
		res.ChecksumSHA1 = val
	case "SHA256":
		res.ChecksumSHA256 = val
	case "CRC64NVME":
		res.ChecksumCRC64NVME = val
	}
	res.ChecksumType = ck.Type
}

func partChecksum(ck *checksumState) (string, []byte) {
	if ck == nil || ck.algo == "" || len(ck.echo) == 0 {
		return "", nil
	}
	return ck.algo, append([]byte(nil), ck.echo...)
}

func verifyPartChecksumXML(parts []completePart, digs []meta.PartDigest, headerAlgo string) error {
	if len(parts) != len(digs) {
		return errChecksumInvalid
	}
	algos := make([]string, len(parts))
	raws := make([]string, len(parts))
	n := 0
	for i, p := range parts {
		a, raw, err := listedPartAlgo(p)
		if err != nil {
			return err
		}
		algos[i], raws[i] = a, raw
		if a != "" {
			n++
		}
	}
	if n == 0 {
		return nil
	}
	if n != len(parts) {
		return errChecksumInvalid
	}
	algo := algos[0]
	for _, a := range algos[1:] {
		if a != algo {
			return errChecksumMulti
		}
	}
	if headerAlgo != "" && headerAlgo != algo {
		return errChecksumMulti
	}
	width := 0
	switch algo {
	case "CRC32", "CRC32C":
		width = 4
	case "CRC64NVME":
		width = 8
	case "SHA1":
		width = 20
	case "SHA256":
		width = 32
	default:
		return errChecksumAlgo
	}
	for i := range parts {
		sum, partN, err := decodeChecksum(raws[i], algo, width)
		if err != nil {
			return err
		}
		if partN > 0 {
			return errChecksumComposite
		}
		got := partDigestBytes(algo, digs[i])
		if len(got) != len(sum) || subtle.ConstantTimeCompare(got, sum) != 1 {
			return ckWrap(errChecksumMismatch, algo)
		}
	}
	return nil
}

func listedPartAlgo(p completePart) (string, string, error) {
	n := 0
	algo, raw := "", ""
	if p.ChecksumCRC32 != "" {
		n++
		algo, raw = "CRC32", p.ChecksumCRC32
	}
	if p.ChecksumCRC32C != "" {
		n++
		algo, raw = "CRC32C", p.ChecksumCRC32C
	}
	if p.ChecksumSHA1 != "" {
		n++
		algo, raw = "SHA1", p.ChecksumSHA1
	}
	if p.ChecksumSHA256 != "" {
		n++
		algo, raw = "SHA256", p.ChecksumSHA256
	}
	if p.ChecksumCRC64NVME != "" {
		n++
		algo, raw = "CRC64NVME", p.ChecksumCRC64NVME
	}
	if n > 1 {
		return "", "", errChecksumMulti
	}
	return algo, strings.TrimSpace(raw), nil
}

func (h *Handler) listParts(w http.ResponseWriter, r *http.Request, bucket, key string, q url.Values) {
	enc := q.Get("encoding-type")
	if enc != "" && enc != "url" {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "encoding-type must be url.")
		return
	}
	maxParts, ok := parseMaxKeys(q.Get("max-parts"))
	if !ok {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "max-parts is invalid.")
		return
	}
	marker, ok := parseNonNeg(q.Get("part-number-marker"))
	if !ok {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "part-number-marker is invalid.")
		return
	}
	up, err := h.store.LookupUpload(bucket, key, q.Get("uploadId"))
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	nums := make([]int, 0, len(up.Parts))
	for n := range up.Parts {
		if n > marker {
			nums = append(nums, n)
		}
	}
	sort.Ints(nums)
	end := maxParts
	if end > len(nums) {
		end = len(nums)
	}
	page := nums[:end]
	truncated := end < len(nums)
	next := 0
	if truncated {
		if len(page) == 0 {
			next = marker
		} else {
			next = page[len(page)-1]
		}
	}
	writeListParts(w, bucket, key, up, enc, marker, next, maxParts, truncated, page)
}

func writeListParts(w http.ResponseWriter, bucket, key string, up meta.Upload, enc string, marker, next, maxParts int, truncated bool, nums []int) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	ew := &errWriter{w: w}
	_, _ = io.WriteString(ew, xml.Header)
	_, _ = io.WriteString(ew, `<ListPartsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	writeTag(ew, "Bucket", bucket)
	writeTag(ew, "Key", encKey(key, enc))
	writeTag(ew, "UploadId", up.ID)
	writeTag(ew, "PartNumberMarker", strconv.Itoa(marker))
	if truncated {
		writeTag(ew, "NextPartNumberMarker", strconv.Itoa(next))
	}
	writeTag(ew, "MaxParts", strconv.Itoa(maxParts))
	writeTag(ew, "IsTruncated", strconv.FormatBool(truncated))
	if enc != "" {
		writeTag(ew, "EncodingType", enc)
	}
	writeTag(ew, "StorageClass", "STANDARD")
	if up.ChecksumAlgo != "" {
		writeTag(ew, "ChecksumAlgorithm", up.ChecksumAlgo)
	}
	if up.ChecksumType != "" {
		writeTag(ew, "ChecksumType", up.ChecksumType)
	}
	for _, n := range nums {
		p := up.Parts[n]
		mt := p.ModTime
		if mt.IsZero() {
			mt = up.Created
		}
		_, _ = io.WriteString(ew, "<Part>")
		writeTag(ew, "PartNumber", strconv.Itoa(n))
		writeTag(ew, "LastModified", mt.UTC().Format("2006-01-02T15:04:05.000Z"))
		writeTag(ew, "ETag", quoteETag(p.ETag))
		writeTag(ew, "Size", strconv.FormatInt(p.Size, 10))
		if name := checksumXMLName(p.ChecksumAlgo); name != "" && len(p.Checksum) > 0 {
			writeTag(ew, name, base64.StdEncoding.EncodeToString(p.Checksum))
		}
		_, _ = io.WriteString(ew, "</Part>")
	}
	_, _ = io.WriteString(ew, "</ListPartsResult>")
}

type mpEntry struct {
	key    string
	id     string
	prefix bool
	up     meta.Upload
}

func (h *Handler) listMultipartUploads(w http.ResponseWriter, r *http.Request, bucket string, q url.Values) {
	enc := q.Get("encoding-type")
	if enc != "" && enc != "url" {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "encoding-type must be url.")
		return
	}
	maxUploads, ok := parseMaxKeys(q.Get("max-uploads"))
	if !ok {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "max-uploads is invalid.")
		return
	}
	uploads, err := h.store.ListUploads(bucket)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	prefix := q.Get("prefix")
	delim := q.Get("delimiter")
	entries := multipartEntries(uploads, prefix, delim)
	keyMarker := q.Get("key-marker")
	idMarker := q.Get("upload-id-marker")
	start := 0
	for start < len(entries) && !entryAfter(entries[start], keyMarker, idMarker) {
		start++
	}
	end := start + maxUploads
	if end > len(entries) {
		end = len(entries)
	}
	page := entries[start:end]
	truncated := end < len(entries)
	nextKey, nextID := "", ""
	if truncated {
		if len(page) == 0 {
			nextKey, nextID = keyMarker, idMarker
		} else {
			last := page[len(page)-1]
			nextKey = last.key
			if !last.prefix {
				nextID = last.id
			}
		}
	}
	writeListUploads(w, bucket, prefix, delim, enc, keyMarker, idMarker, nextKey, nextID, maxUploads, truncated, page)
}

func multipartEntries(uploads []meta.Upload, prefix, delim string) []mpEntry {
	seen := map[string]struct{}{}
	entries := make([]mpEntry, 0, len(uploads))
	for _, up := range uploads {
		if !strings.HasPrefix(up.Key, prefix) {
			continue
		}
		if delim != "" {
			rest := up.Key[len(prefix):]
			if i := strings.Index(rest, delim); i >= 0 {
				cp := prefix + rest[:i+len(delim)]
				if _, ok := seen[cp]; ok {
					continue
				}
				seen[cp] = struct{}{}
				entries = append(entries, mpEntry{key: cp, prefix: true})
				continue
			}
		}
		entries = append(entries, mpEntry{key: up.Key, id: up.ID, up: up})
	}
	return entries
}

func entryAfter(e mpEntry, keyMarker, idMarker string) bool {
	if keyMarker == "" && idMarker == "" {
		return true
	}
	if e.key > keyMarker {
		return true
	}
	if e.key < keyMarker {
		return false
	}
	if e.prefix || idMarker == "" {
		return false
	}
	return e.id > idMarker
}

func writeListUploads(w http.ResponseWriter, bucket, prefix, delim, enc, keyMarker, idMarker, nextKey, nextID string, maxUploads int, truncated bool, page []mpEntry) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	ew := &errWriter{w: w}
	_, _ = io.WriteString(ew, xml.Header)
	_, _ = io.WriteString(ew, `<ListMultipartUploadsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	writeTag(ew, "Bucket", bucket)
	writeTag(ew, "KeyMarker", encKey(keyMarker, enc))
	writeTag(ew, "UploadIdMarker", idMarker)
	if truncated {
		writeTag(ew, "NextKeyMarker", encKey(nextKey, enc))
		writeTag(ew, "NextUploadIdMarker", nextID)
	}
	writeTag(ew, "Prefix", encKey(prefix, enc))
	if delim != "" {
		writeTag(ew, "Delimiter", encKey(delim, enc))
	}
	if enc != "" {
		writeTag(ew, "EncodingType", enc)
	}
	writeTag(ew, "MaxUploads", strconv.Itoa(maxUploads))
	writeTag(ew, "IsTruncated", strconv.FormatBool(truncated))
	for _, e := range page {
		if e.prefix {
			_, _ = io.WriteString(ew, "<CommonPrefixes>")
			writeTag(ew, "Prefix", encKey(e.key, enc))
			_, _ = io.WriteString(ew, "</CommonPrefixes>")
			continue
		}
		_, _ = io.WriteString(ew, "<Upload>")
		writeTag(ew, "Key", encKey(e.key, enc))
		writeTag(ew, "UploadId", e.id)
		writeTag(ew, "Initiated", e.up.Created.UTC().Format("2006-01-02T15:04:05.000Z"))
		writeTag(ew, "StorageClass", "STANDARD")
		if e.up.ChecksumAlgo != "" {
			writeTag(ew, "ChecksumAlgorithm", e.up.ChecksumAlgo)
		}
		if e.up.ChecksumType != "" {
			writeTag(ew, "ChecksumType", e.up.ChecksumType)
		}
		_, _ = io.WriteString(ew, "</Upload>")
	}
	_, _ = io.WriteString(ew, "</ListMultipartUploadsResult>")
}

func parseNonNeg(raw string) (int, bool) {
	if raw == "" {
		return 0, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}
