package s3

import (
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/kzxl/z-io/internal/meta"
)

func hasCredential(r *http.Request) bool {
	if r.Header.Get("Authorization") != "" {
		return true
	}
	q := r.URL.Query()
	return q.Get("X-Amz-Algorithm") != "" || q.Get("X-Amz-Credential") != "" || q.Get("X-Amz-Signature") != ""
}

// anonymousRead is a GET or HEAD that canned public-read can satisfy.
// Subresources and writes stay authenticated.
func anonymousRead(r *http.Request, bucket, key string, q url.Values) bool {
	if bucket == "" {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	for _, name := range []string{
		"acl", "tagging", "cors", "uploads", "delete", "location",
		"policy", "lifecycle", "website", "notification", "encryption", "torrent",
		"versioning", "versions",
	} {
		if q.Has(name) {
			return false
		}
	}
	if q.Get("uploadId") != "" {
		return false
	}
	return true
}

func (h *Handler) publicACL(bucket, key string) bool {
	if key != "" {
		acl, err := h.store.ObjectACL(bucket, key)
		return err == nil && meta.PublicRead(acl)
	}
	acl, err := h.store.BucketACL(bucket)
	return err == nil && meta.PublicRead(acl)
}

func (h *Handler) aclOp(w http.ResponseWriter, r *http.Request, bucket, key string) {
	switch {
	case r.Method == http.MethodPut && key == "":
		h.putBucketACL(w, r, bucket)
	case r.Method == http.MethodGet && key == "":
		h.getBucketACL(w, r, bucket)
	case r.Method == http.MethodPut && key != "":
		h.putObjectACL(w, r, bucket, key)
	case r.Method == http.MethodGet && key != "":
		h.getObjectACL(w, r, bucket, key)
	default:
		h.fail(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The ACL operation does not support this method.")
	}
}

func (h *Handler) putBucketACL(w http.ResponseWriter, r *http.Request, bucket string) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	acl, err := cannedACLHeader(r, true)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if err := h.store.PutBucketACL(bucket, acl); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) getBucketACL(w http.ResponseWriter, r *http.Request, bucket string) {
	acl, err := h.store.BucketACL(bucket)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeACL(w, acl)
}

func (h *Handler) putObjectACL(w http.ResponseWriter, r *http.Request, bucket, key string) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	acl, err := cannedACLHeader(r, false)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if err := h.store.PutObjectACL(bucket, key, acl); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) getObjectACL(w http.ResponseWriter, r *http.Request, bucket, key string) {
	acl, err := h.store.ObjectACL(bucket, key)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeACL(w, acl)
}

func cannedACLHeader(r *http.Request, bucket bool) (string, error) {
	raw := strings.TrimSpace(r.Header.Get("X-Amz-Acl"))
	if raw == "" {
		return "", meta.ErrBadACL
	}
	if bucket {
		return meta.ParseBucketACL(raw)
	}
	return meta.ParseObjectACL(raw)
}

func writeACL(w http.ResponseWriter, acl string) {
	w.Header().Set("Content-Type", "application/xml")
	w.Header().Set("x-amz-acl", acl)
	w.WriteHeader(http.StatusOK)
	ew := &errWriter{w: w}
	_, _ = ioWrite(ew, xmlHeader())
	_, _ = ioWrite(ew, `<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>zio</ID><DisplayName>zio</DisplayName></Owner><AccessControlList>`)
	writeGrant(ew, "CanonicalUser", "", "FULL_CONTROL")
	switch acl {
	case meta.ACLPublicRead:
		writeGrant(ew, "Group", "http://acs.amazonaws.com/groups/global/AllUsers", "READ")
	case meta.ACLPublicReadWrite:
		writeGrant(ew, "Group", "http://acs.amazonaws.com/groups/global/AllUsers", "READ")
		writeGrant(ew, "Group", "http://acs.amazonaws.com/groups/global/AllUsers", "WRITE")
	case meta.ACLAuthenticatedRead:
		writeGrant(ew, "Group", "http://acs.amazonaws.com/groups/global/AuthenticatedUsers", "READ")
	}
	_, _ = ioWrite(ew, `</AccessControlList></AccessControlPolicy>`)
}

func writeGrant(w interface{ Write([]byte) (int, error) }, kind, uri, perm string) {
	if kind == "CanonicalUser" {
		_, _ = ioWrite(w, `<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>zio</ID><DisplayName>zio</DisplayName></Grantee>`)
	} else {
		_, _ = ioWrite(w, `<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>`+uri+`</URI></Grantee>`)
	}
	_, _ = ioWrite(w, `<Permission>`+perm+`</Permission></Grant>`)
}

func ioWrite(w interface{ Write([]byte) (int, error) }, s string) (int, error) {
	return w.Write([]byte(s))
}
