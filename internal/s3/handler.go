// Package s3 is a path-style HTTP gateway for an S3-compatible API.
package s3

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/kzxl/ZeroGo/resilience/ratelimit"
	"github.com/kzxl/z-io/internal/meta"
	"github.com/kzxl/z-io/internal/sigv4"
	"github.com/kzxl/z-io/internal/volume"
)

var (
	errIncomplete    = errors.New("incomplete body")
	errBadDigest     = errors.New("bad digest")
	errInvalidDigest = errors.New("invalid digest")
	errSHA           = errors.New("sha256 mismatch")
	errStreaming     = errors.New("streaming payload")
	errDecodedLen    = errors.New("decoded length")
	errBadCopy       = errors.New("bad copy source")
	errCopyVer       = errors.New("copy version")
)

// Handler serves a path-style S3 API, plus optional virtual-hosted bucket names.
type Handler struct {
	store       *meta.Store
	auth        *sigv4.Verifier
	limit       *ratelimit.Limiter
	region      string
	listenHost  string
	virtualHost string
	sseKey      []byte
	notifyURL   string
	started     time.Time
	cors        corsConfig
	puts        atomic.Int64
	gets        atomic.Int64
	errors      atomic.Int64
	putUs       atomic.Int64
	putN        atomic.Int64
	getUs       atomic.Int64
	getN        atomic.Int64
	gcRuns      atomic.Int64
	gcErrors    atomic.Int64
	gcReclaimed atomic.Int64
	expired     atomic.Int64
}

// New builds a handler. ratePerSec <= 0 disables admission control.
func New(store *meta.Store, cred sigv4.Credentials, ratePerSec int) *Handler {
	if cred.Region == "" {
		cred.Region = "us-east-1"
	}
	if cred.Service == "" {
		cred.Service = "s3"
	}
	h := &Handler{
		store:   store,
		auth:    sigv4.NewVerifier(cred),
		region:  cred.Region,
		started: time.Now(),
	}
	if ratePerSec > 0 {
		h.limit = ratelimit.New(ratePerSec, ratelimit.Per(time.Second))
	}
	h.SetCORS("permissive")
	return h
}

// ServeHTTP authenticates, then dispatches a path-style request.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	w.Header().Set("Server", "z-io")
	w.Header().Set("x-amz-request-id", newID())
	if h.applyCORS(w, r) && r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if isProbe(r) {
		if r.URL.Path == "/health" {
			h.health(w, r)
		} else {
			h.metrics(w, r)
		}
		return
	}
	if h.limit != nil && !h.limit.TryWait() {
		h.fail(w, r, http.StatusServiceUnavailable, "SlowDown", "Please reduce your request rate.")
		return
	}
	anonymous := !hasCredential(r)
	var auth sigv4.AuthResult
	if !anonymous {
		var err error
		auth, err = h.auth.Authenticate(r, time.Now())
		if err != nil {
			h.writeErr(w, r, err)
			return
		}
	}
	if r.Method == http.MethodPost && r.URL.Path == "/zio/v1/gc" {
		if anonymous {
			h.fail(w, r, http.StatusForbidden, "AccessDenied", "Authorization header is required.")
			return
		}
		h.gc(w, r)
		return
	}
	bucket, key := h.resolvePath(r)
	if bucket == "" {
		if anonymous {
			h.fail(w, r, http.StatusForbidden, "AccessDenied", "Authorization header is required.")
			return
		}
		if r.Method == http.MethodGet {
			h.listBuckets(w, r)
			return
		}
		h.fail(w, r, http.StatusNotImplemented, "NotImplemented", "The requested operation is not implemented.")
		return
	}
	if !meta.ValidBucket(bucket) {
		h.fail(w, r, http.StatusBadRequest, "InvalidBucketName", "The specified bucket is not valid.")
		return
	}
	if key != "" && !meta.ValidKey(key) {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The specified key is not valid.")
		return
	}
	q := r.URL.Query()
	if anonymous {
		if h.servePublicWebsite(w, r, bucket, key) {
			return
		}
		if !anonymousRead(r, bucket, key, q) || !h.publicACL(bucket, key) {
			h.fail(w, r, http.StatusForbidden, "AccessDenied", "Authorization header is required.")
			return
		}
	}
	if q.Has("cors") {
		if key != "" {
			h.fail(w, r, http.StatusNotImplemented, "NotImplemented", "cors is not implemented.")
			return
		}
		switch r.Method {
		case http.MethodPut:
			h.putBucketCORS(w, r, bucket)
		case http.MethodGet:
			h.getBucketCORS(w, r, bucket)
		case http.MethodDelete:
			h.deleteBucketCORS(w, r, bucket)
		default:
			h.fail(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The CORS operation does not support this method.")
		}
		return
	}
	if q.Has("acl") {
		h.aclOp(w, r, bucket, key)
		return
	}
	if q.Has("tagging") {
		h.taggingOp(w, r, bucket, key)
		return
	}
	if q.Has("website") || q.Has("lifecycle") || q.Has("notification") {
		h.bucketConfigOp(w, r, bucket, key, q)
		return
	}
	if name := unsupportedQuery(q); name != "" {
		h.fail(w, r, http.StatusNotImplemented, "NotImplemented", name+" is not implemented.")
		return
	}
	switch {
	case r.Method == http.MethodPut && key == "":
		h.createBucket(w, r, bucket)
	case r.Method == http.MethodHead && key == "":
		h.headBucket(w, r, bucket)
	case r.Method == http.MethodDelete && key == "":
		h.deleteBucket(w, r, bucket)
	case r.Method == http.MethodGet && key == "" && q.Has("uploads"):
		h.listMultipartUploads(w, r, bucket, q)
	case r.Method == http.MethodGet && key == "" && q.Has("location"):
		h.bucketLocation(w, r, bucket)
	case r.Method == http.MethodGet && key == "":
		h.listObjects(w, r, bucket, q)
	case r.Method == http.MethodPost && key == "" && q.Has("delete"):
		h.deleteObjects(w, r, bucket)
	case key == "" && q.Has("delete"):
		h.fail(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "DeleteObjects requires POST.")
	case r.Method == http.MethodPost && key != "" && q.Has("uploads"):
		h.createMultipart(w, r, bucket, key)
	case r.Method == http.MethodPost && key != "" && q.Get("uploadId") != "":
		h.completeMultipart(w, r, bucket, key, q.Get("uploadId"))
	case r.Method == http.MethodPut && key != "" && q.Get("uploadId") != "":
		if q.Get("partNumber") == "" {
			h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "partNumber is required.")
			return
		}
		h.uploadPart(w, r, auth, bucket, key, q.Get("uploadId"), q.Get("partNumber"))
	case r.Method == http.MethodDelete && key != "" && q.Get("uploadId") != "":
		h.abortMultipart(w, r, bucket, key, q.Get("uploadId"))
	case r.Method == http.MethodGet && key != "" && q.Get("uploadId") != "":
		h.listParts(w, r, bucket, key, q)
	case r.Method == http.MethodPut && key != "" && r.Header.Get("X-Amz-Copy-Source") != "":
		h.copyObject(w, r, bucket, key)
	case r.Method == http.MethodPut && key != "":
		h.putObject(w, r, auth, bucket, key)
	case r.Method == http.MethodGet && key != "":
		h.getObject(w, r, bucket, key)
	case r.Method == http.MethodHead && key != "":
		h.headObject(w, r, bucket, key)
	case r.Method == http.MethodDelete && key != "":
		h.deleteObject(w, r, bucket, key)
	default:
		h.fail(w, r, http.StatusNotImplemented, "NotImplemented", "The requested operation is not implemented.")
	}
}

func (h *Handler) createBucket(w http.ResponseWriter, r *http.Request, bucket string) {
	acl, err := meta.ParseBucketACL(r.Header.Get("X-Amz-Acl"))
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	existed := h.store.HasBucket(bucket) == nil
	if err := h.store.CreateBucket(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	if !existed && acl != meta.ACLPrivate {
		if err := h.store.PutBucketACL(bucket, acl); err != nil {
			h.writeErr(w, r, err)
			return
		}
	}
	w.Header().Set("Location", "/"+bucket)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) headBucket(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.HasBucket(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) deleteBucket(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.DeleteBucket(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) bucketLocation(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.HasBucket(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	region := ""
	if h.region != "us-east-1" {
		region = h.region
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, xmlHeader())
	_, _ = io.WriteString(w, `<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	_ = xml.EscapeText(w, []byte(region))
	_, _ = io.WriteString(w, `</LocationConstraint>`)
}

func (h *Handler) listBuckets(w http.ResponseWriter, r *http.Request) {
	buckets := h.store.ListBuckets()
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	ew := &errWriter{w: w}
	_, _ = io.WriteString(ew, xmlHeader())
	_, _ = io.WriteString(ew, `<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>zio</ID><DisplayName>zio</DisplayName></Owner><Buckets>`)
	for _, b := range buckets {
		_, _ = io.WriteString(ew, "<Bucket>")
		writeTag(ew, "Name", b.Name)
		writeTag(ew, "CreationDate", b.Created.UTC().Format("2006-01-02T15:04:05.000Z"))
		_, _ = io.WriteString(ew, "</Bucket>")
	}
	_, _ = io.WriteString(ew, "</Buckets></ListAllMyBucketsResult>")
}

func (h *Handler) listObjects(w http.ResponseWriter, r *http.Request, bucket string, q url.Values) {
	lt := q.Get("list-type")
	switch lt {
	case "", "1", "2":
	default:
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "list-type must be 1 or 2.")
		return
	}
	enc := q.Get("encoding-type")
	if enc != "" && enc != "url" {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "encoding-type must be url.")
		return
	}
	maxKeys, ok := parseMaxKeys(q.Get("max-keys"))
	if !ok {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "max-keys is invalid.")
		return
	}
	opt := meta.ListOptions{
		Prefix:    q.Get("prefix"),
		Delimiter: q.Get("delimiter"),
		MaxKeys:   maxKeys,
	}
	if lt == "2" {
		opt.Token = q.Get("continuation-token")
		opt.StartAfter = q.Get("start-after")
	} else {
		opt.StartAfter = q.Get("marker")
	}
	page, err := h.store.List(bucket, opt)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if lt == "2" {
		writeList(w, bucket, opt.Prefix, opt.Delimiter, q.Get("continuation-token"), q.Get("start-after"), enc, maxKeys, page)
		return
	}
	writeListV1(w, bucket, opt.Prefix, opt.Delimiter, q.Get("marker"), enc, maxKeys, page)
}

func parseMaxKeys(raw string) (int, bool) {
	if raw == "" {
		return 1000, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, false
	}
	if n > 1000 {
		return 1000, true
	}
	return n, true
}

func (h *Handler) putObject(w http.ResponseWriter, r *http.Request, auth sigv4.AuthResult, bucket, key string) {
	start := time.Now()
	if !h.allowPut(w, r, bucket, key) {
		return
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
	sse, err := h.parsePutSSE(r)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	ctype := r.Header.Get("Content-Type")
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	if len(ctype) > 1024 {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "Content-Type is too long.")
		return
	}
	// Durability: stream the needle, fsync the volume, append meta, fsync meta, then 200.
	// A hash mismatch or a short body truncates the tail and does not commit meta.
	ck, err := parseChecksum(r, scopeObject)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	body, expect, checkHash, err := h.openBody(r, auth)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	body = ck.wrap(body)
	if sse != nil {
		body = sse.wrap(body)
	}
	wantSHA := r.Header.Get("X-Amz-Content-Sha256")
	wantMD5 := r.Header.Get("Content-Md5")
	res, err := h.store.WriteNeedle(body, func(res volume.AppendResult) error {
		sumMD5 := res.MD5
		sumSHA := res.SHA256
		view := digestView{crc32: res.CRC32, sha256: res.SHA256}
		if sse != nil {
			sumMD5 = sse.md5sum()
			sumSHA = sse.sha256()
			view = digestView{crc32: sse.crc32sum(), sha256: sumSHA}
		}
		if expect >= 0 && res.Size != expect {
			return errIncomplete
		}
		if checkHash {
			if err := checkSHA(wantSHA, sumSHA); err != nil {
				return err
			}
		}
		if err := checkMD5(wantMD5, sumMD5); err != nil {
			return err
		}
		return ck.verify(view)
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	etag := hex.EncodeToString(res.MD5)
	if sse != nil {
		etag = hex.EncodeToString(sse.md5sum())
	}
	obj := meta.Object{
		Key:         key,
		ETag:        etag,
		Size:        res.Size,
		ContentType: ctype,
		ModTime:     time.Now().UTC(),
		CRC32:       res.CRC32,
		Extents:     []volume.Extent{res.Extent},
		ACL:         acl,
		Tags:        tags,
	}
	if sse != nil {
		obj.SSE = sse.mode
		obj.SSEIV = append([]byte(nil), sse.iv...)
		obj.SSEKeyMD5 = append([]byte(nil), sse.keyMD5...)
	}
	applyObjectChecksum(&obj, ck.persisted())
	if err := h.store.CommitObject(bucket, obj); err != nil {
		h.store.Abandon(res.Extent)
		h.writeErr(w, r, err)
		return
	}
	w.Header().Set("ETag", quoteETag(obj.ETag))
	ck.apply(w.Header())
	writeSSEHeaders(w.Header(), obj)
	h.puts.Add(1)
	h.observe(&h.putUs, &h.putN, time.Since(start))
	h.maybeNotify(bucket, key, "s3:ObjectCreated:Put")
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) getObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	t0 := time.Now()
	hit := false
	defer func() {
		if hit {
			h.observe(&h.getUs, &h.getN, time.Since(t0))
		}
	}()
	obj, err := h.store.Head(bucket, key)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	keyMat, err := h.sseKeyFor(r, obj)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	switch conditionalGET(obj.ETag, r.Header) {
	case http.StatusNotModified:
		h.maybeChecksum(w, r, obj)
		writeSSEHeaders(w.Header(), obj)
		h.writeNotModified(w, obj)
		h.gets.Add(1)
		hit = true
		return
	case http.StatusPreconditionFailed:
		h.fail(w, r, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the preconditions you specified did not hold.")
		return
	}
	if rh := r.Header.Get("Range"); rh != "" {
		start, end, rerr := parseRange(rh, obj.Size)
		if rerr != nil {
			w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(obj.Size, 10))
			h.fail(w, r, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "The requested range is not satisfiable.")
			return
		}
		_, reader, err := h.store.GetRange(bucket, key, start, end)
		if err != nil {
			h.writeErr(w, r, err)
			return
		}
		reader, err = applyDecrypt(reader, keyMat, obj.SSEIV, start)
		if err != nil {
			h.fail(w, r, http.StatusInternalServerError, "InternalError", "We encountered an internal error. Please try again.")
			return
		}
		objectHeaders(w, obj, end-start+1)
		writeSSEHeaders(w.Header(), obj)
		h.maybeChecksum(w, r, obj)
		w.Header().Set("Content-Range", "bytes "+strconv.FormatInt(start, 10)+"-"+strconv.FormatInt(end, 10)+"/"+strconv.FormatInt(obj.Size, 10))
		h.gets.Add(1)
		hit = true
		w.WriteHeader(http.StatusPartialContent)
		copyFixed(w, reader)
		return
	}
	_, reader, err := h.store.Get(bucket, key)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	reader, err = applyDecrypt(reader, keyMat, obj.SSEIV, 0)
	if err != nil {
		h.fail(w, r, http.StatusInternalServerError, "InternalError", "We encountered an internal error. Please try again.")
		return
	}
	objectHeaders(w, obj, obj.Size)
	writeSSEHeaders(w.Header(), obj)
	h.maybeChecksum(w, r, obj)
	h.gets.Add(1)
	hit = true
	w.WriteHeader(http.StatusOK)
	copyFixed(w, reader)
}

func (h *Handler) headObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	obj, err := h.store.Head(bucket, key)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if _, err := h.sseKeyFor(r, obj); err != nil {
		h.writeErr(w, r, err)
		return
	}
	switch conditionalGET(obj.ETag, r.Header) {
	case http.StatusNotModified:
		h.maybeChecksum(w, r, obj)
		writeSSEHeaders(w.Header(), obj)
		h.writeNotModified(w, obj)
		return
	case http.StatusPreconditionFailed:
		h.fail(w, r, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the preconditions you specified did not hold.")
		return
	}
	objectHeaders(w, obj, obj.Size)
	writeSSEHeaders(w.Header(), obj)
	h.maybeChecksum(w, r, obj)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) maybeChecksum(w http.ResponseWriter, r *http.Request, obj meta.Object) {
	if checksumModeEnabled(r) {
		writeStoredChecksum(w.Header(), obj)
	}
}

func (h *Handler) deleteObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if err := h.store.Delete(bucket, key); err != nil {
		h.writeErr(w, r, err)
		return
	}
	h.maybeNotify(bucket, key, "s3:ObjectRemoved:Delete")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, meta.ErrNoBucket):
		h.fail(w, r, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.")
	case errors.Is(err, meta.ErrNoKey):
		h.fail(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
	case errors.Is(err, meta.ErrNotEmpty):
		h.fail(w, r, http.StatusConflict, "BucketNotEmpty", "The bucket you tried to delete is not empty.")
	case errors.Is(err, meta.ErrBadToken):
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The continuation token is invalid.")
	case errors.Is(err, meta.ErrInvalidName):
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The bucket or key name is invalid.")
	case errors.Is(err, meta.ErrRange):
		h.fail(w, r, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "The requested range is not satisfiable.")
	case errors.Is(err, errBadDigest):
		h.fail(w, r, http.StatusBadRequest, "BadDigest", "The Content-MD5 you specified did not match what we received.")
	case errors.Is(err, errInvalidDigest):
		h.fail(w, r, http.StatusBadRequest, "InvalidDigest", "The Content-MD5 you specified is not valid.")
	case errors.Is(err, errChecksumMismatch):
		name := "checksum"
		var ce *ckErr
		if errors.As(err, &ce) && ce.algo != "" {
			name = checksumHeaderLabel(ce.algo)
		}
		h.fail(w, r, http.StatusBadRequest, "BadDigest", "The "+name+" you specified did not match what we received.")
	case errors.Is(err, errChecksumInvalid):
		h.fail(w, r, http.StatusBadRequest, "InvalidRequest", "The checksum value is not valid.")
	case errors.Is(err, errChecksumAlgo):
		h.fail(w, r, http.StatusNotImplemented, "NotImplemented", "This checksum algorithm is not implemented.")
	case errors.Is(err, errChecksumMulti):
		h.fail(w, r, http.StatusBadRequest, "InvalidRequest", "Multiple checksum algorithms were specified.")
	case errors.Is(err, errChecksumComposite):
		h.fail(w, r, http.StatusBadRequest, "InvalidRequest", "Composite checksums are only valid on CompleteMultipartUpload.")
	case errors.Is(err, errChecksumParts):
		h.fail(w, r, http.StatusBadRequest, "InvalidRequest", "The checksum part count does not match the number of parts.")
	case errors.Is(err, errChecksumType):
		h.fail(w, r, http.StatusBadRequest, "InvalidRequest", "The checksum type is not valid for this algorithm.")
	case errors.Is(err, errChecksumRequired):
		h.fail(w, r, http.StatusBadRequest, "InvalidRequest", "A part checksum is required for the algorithm declared on this upload.")
	case errors.Is(err, meta.ErrNoCORS):
		h.fail(w, r, http.StatusNotFound, "NoSuchCORSConfiguration", "The CORS configuration does not exist.")
	case errors.Is(err, meta.ErrNoWebsite):
		h.fail(w, r, http.StatusNotFound, "NoSuchWebsiteConfiguration", "The website configuration does not exist.")
	case errors.Is(err, meta.ErrNoLifecycle):
		h.fail(w, r, http.StatusNotFound, "NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist.")
	case errors.Is(err, meta.ErrBadLifecycle):
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The lifecycle configuration is not valid.")
	case errors.Is(err, errSSEConfig):
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "A server-side encryption key is not configured.")
	case errors.Is(err, errSSEKMS):
		h.fail(w, r, http.StatusNotImplemented, "NotImplemented", "SSE-KMS is not implemented.")
	case errors.Is(err, errSSEMultipart):
		h.fail(w, r, http.StatusNotImplemented, "NotImplemented", "Server-side encryption is not implemented for multipart uploads.")
	case errors.Is(err, errSSERequest):
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The server-side encryption parameters are not valid.")
	case errors.Is(err, errSSECRequired):
		h.fail(w, r, http.StatusBadRequest, "InvalidRequest", "The object was stored using SSE-C. The customer key headers are required.")
	case errors.Is(err, errSSECDenied):
		h.fail(w, r, http.StatusForbidden, "AccessDenied", "The SSE-C key does not match this object.")
	case errors.Is(err, errSSECopy):
		h.fail(w, r, http.StatusNotImplemented, "NotImplemented", "Changing encryption on CopyObject is not implemented.")
	case errors.Is(err, errSSEChecksum):
		h.fail(w, r, http.StatusNotImplemented, "NotImplemented", "Checksums on CopyObject of an encrypted object are not implemented.")
	case errors.Is(err, meta.ErrBadACL):
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The canned ACL is not valid.")
	case errors.Is(err, meta.ErrBadTag):
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The tagging configuration is not valid.")
	case errors.Is(err, errSHA):
		h.fail(w, r, http.StatusBadRequest, "XAmzContentSHA256Mismatch", "The provided x-amz-content-sha256 does not match.")
	case errors.Is(err, errIncomplete):
		h.fail(w, r, http.StatusBadRequest, "IncompleteBody", "The request body was shorter than Content-Length.")
	case errors.Is(err, meta.ErrNoUpload):
		h.fail(w, r, http.StatusNotFound, "NoSuchUpload", "The specified upload does not exist.")
	case errors.Is(err, errBadPartETag):
		h.fail(w, r, http.StatusBadRequest, "InvalidPart", "One or more of the specified parts could not be found.")
	case errors.Is(err, errStreaming):
		h.fail(w, r, http.StatusNotImplemented, "NotImplemented", "This streaming payload encoding is not supported.")
	case errors.Is(err, errDecodedLen), errors.Is(err, errBadCopy):
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The request is missing or has an invalid parameter.")
	case errors.Is(err, errCopyVer):
		h.fail(w, r, http.StatusNotImplemented, "NotImplemented", "Copy source versionId is not implemented.")
	case errors.Is(err, sigv4.ErrChunkSig):
		h.fail(w, r, http.StatusForbidden, "SignatureDoesNotMatch", "The chunk signature does not match.")
	case errors.Is(err, sigv4.ErrTrailerSig):
		h.fail(w, r, http.StatusForbidden, "SignatureDoesNotMatch", "The trailer signature does not match.")
	case errors.Is(err, errMissingMD5):
		h.fail(w, r, http.StatusBadRequest, "InvalidRequest", "Missing required header for this request: Content-MD5.")
	case errors.Is(err, sigv4.ErrChunkFormat), errors.Is(err, sigv4.ErrChunkSize):
		h.fail(w, r, http.StatusBadRequest, "IncompleteBody", "The request body was not a valid aws-chunked payload.")
	case errors.Is(err, volume.ErrCRC):
		h.fail(w, r, http.StatusInternalServerError, "InternalError", "Object checksum mismatch.")
	default:
		var ae *sigv4.AuthError
		if errors.As(err, &ae) {
			status := http.StatusForbidden
			if ae.Code == "AuthorizationHeaderMalformed" || ae.Code == "AuthorizationQueryParametersError" {
				status = http.StatusBadRequest
			}
			h.fail(w, r, status, ae.Code, ae.Msg)
			return
		}
		log.Printf("s3: %v", err)
		h.fail(w, r, http.StatusInternalServerError, "InternalError", "We encountered an internal error. Please try again.")
	}
}

func objectHeaders(w http.ResponseWriter, obj meta.Object, n int64) {
	ct := obj.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	w.Header().Set("ETag", quoteETag(obj.ETag))
	w.Header().Set("Last-Modified", obj.ModTime.UTC().Format(http.TimeFormat))
	w.Header().Set("Accept-Ranges", "bytes")
}

func copyFixed(w io.Writer, r io.Reader) {
	if c, ok := r.(io.Closer); ok {
		defer c.Close()
	}
	buf := make([]byte, 128<<10)
	if _, err := io.CopyBuffer(w, r, buf); err != nil {
		log.Printf("s3: stream: %v", err)
	}
}

func (h *Handler) openBody(r *http.Request, auth sigv4.AuthResult) (io.Reader, int64, bool, error) {
	sum := r.Header.Get("X-Amz-Content-Sha256")
	switch sum {
	case sigv4.StreamingPayload, sigv4.StreamingUnsignedTrailer, sigv4.StreamingPayloadTrailer:
		n, err := decodedContentLength(r)
		if err != nil {
			return nil, 0, false, err
		}
		mode := sigv4.ChunkSigned
		switch sum {
		case sigv4.StreamingUnsignedTrailer:
			mode = sigv4.ChunkUnsigned
		case sigv4.StreamingPayloadTrailer:
			mode = sigv4.ChunkSignedTrailer
		}
		return h.auth.OpenChunk(r.Body, mode, auth, n, trailerNames(r)), n, false, nil
	default:
		if strings.HasPrefix(sum, "STREAMING-") {
			return nil, 0, false, errStreaming
		}
		return r.Body, r.ContentLength, true, nil
	}
}

func trailerNames(r *http.Request) []string {
	raw := r.Header.Get("X-Amz-Trailer")
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func decodedContentLength(r *http.Request) (int64, error) {
	raw := r.Header.Get("X-Amz-Decoded-Content-Length")
	if raw == "" {
		return 0, errDecodedLen
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0, errDecodedLen
	}
	return n, nil
}

func checkSHA(header string, sum []byte) error {
	if header == "" || header == sigv4.UnsignedPayload {
		return nil
	}
	if strings.HasPrefix(header, "STREAMING-") {
		return errStreaming
	}
	if !strings.EqualFold(header, hex.EncodeToString(sum)) {
		return errSHA
	}
	return nil
}

func checkMD5(header string, sum []byte) error {
	norm, present := normalizeMD5(header)
	if !present {
		return nil
	}
	if norm == "" {
		return errInvalidDigest
	}
	got, err := base64.StdEncoding.DecodeString(norm)
	if err != nil || len(got) != 16 {
		return errInvalidDigest
	}
	if subtle.ConstantTimeCompare(got, sum) != 1 {
		return errBadDigest
	}
	return nil
}

// normalizeMD5 trims space and one pair of quotes.
// present is false when the header is absent.
func normalizeMD5(header string) (string, bool) {
	raw := strings.TrimSpace(header)
	if raw == "" {
		return "", false
	}
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		raw = strings.TrimSpace(raw[1 : len(raw)-1])
	}
	return raw, true
}

func parseRange(spec string, size int64) (start, end int64, err error) {
	spec = strings.TrimSpace(spec)
	if len(spec) < 6 || !strings.EqualFold(spec[:6], "bytes=") {
		return 0, 0, meta.ErrRange
	}
	spec = spec[6:]
	if strings.Contains(spec, ",") || size <= 0 {
		return 0, 0, meta.ErrRange
	}
	if strings.HasPrefix(spec, "-") {
		n, e := strconv.ParseInt(spec[1:], 10, 64)
		if e != nil || n <= 0 {
			return 0, 0, meta.ErrRange
		}
		if n > size {
			n = size
		}
		return size - n, size - 1, nil
	}
	left, right, ok := strings.Cut(spec, "-")
	if !ok || left == "" {
		return 0, 0, meta.ErrRange
	}
	start, e := strconv.ParseInt(left, 10, 64)
	if e != nil || start < 0 || start >= size {
		return 0, 0, meta.ErrRange
	}
	if right == "" {
		return start, size - 1, nil
	}
	end, e = strconv.ParseInt(right, 10, 64)
	if e != nil || end < start {
		return 0, 0, meta.ErrRange
	}
	if end >= size {
		end = size - 1
	}
	return start, end, nil
}

func splitPath(p string) (bucket, key string) {
	if p == "" || p[0] != '/' {
		p = "/" + p
	}
	p = p[1:]
	if p == "" {
		return "", ""
	}
	i := strings.IndexByte(p, '/')
	if i < 0 {
		return p, ""
	}
	bucket, key = p[:i], p[i+1:]
	return bucket, key
}

func (h *Handler) bucketConfigOp(w http.ResponseWriter, r *http.Request, bucket, key string, q url.Values) {
	name := "website"
	switch {
	case q.Has("lifecycle"):
		name = "lifecycle"
	case q.Has("notification"):
		name = "notification"
	}
	if key != "" {
		h.fail(w, r, http.StatusNotImplemented, "NotImplemented", name+" is not implemented.")
		return
	}
	var put, get, del func(http.ResponseWriter, *http.Request, string)
	switch name {
	case "lifecycle":
		put, get, del = h.putBucketLifecycle, h.getBucketLifecycle, h.deleteBucketLifecycle
	case "notification":
		put, get, del = h.putBucketNotification, h.getBucketNotification, h.deleteBucketNotification
	default:
		put, get, del = h.putBucketWebsite, h.getBucketWebsite, h.deleteBucketWebsite
	}
	switch r.Method {
	case http.MethodPut:
		put(w, r, bucket)
	case http.MethodGet:
		get(w, r, bucket)
	case http.MethodDelete:
		del(w, r, bucket)
	default:
		h.fail(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The "+name+" operation does not support this method.")
	}
}

func unsupportedQuery(q url.Values) string {
	for _, k := range []string{"versions", "versioning", "policy", "encryption", "torrent"} {
		if q.Has(k) {
			return k
		}
	}
	return ""
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func xmlHeader() string { return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" }
