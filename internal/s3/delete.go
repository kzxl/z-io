package s3

import (
	"crypto/md5"
	"encoding/xml"
	"errors"
	"io"
	"net/http"

	"github.com/kzxl/z-io/internal/meta"
)

var errMissingMD5 = errors.New("missing content-md5")

type deleteXML struct {
	Quiet   bool `xml:"Quiet"`
	Objects []struct {
		Key string `xml:"Key"`
	} `xml:"Object"`
}

func (h *Handler) deleteObjects(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.HasBucket(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed or did not validate.")
		return
	}
	if _, present := normalizeMD5(r.Header.Get("Content-Md5")); !present {
		h.writeErr(w, r, errMissingMD5)
		return
	}
	sum := md5.Sum(raw)
	if err := checkMD5(r.Header.Get("Content-Md5"), sum[:]); err != nil {
		h.writeErr(w, r, err)
		return
	}
	var body deleteXML
	if err := xml.Unmarshal(raw, &body); err != nil {
		h.fail(w, r, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed or did not validate.")
		return
	}
	if len(body.Objects) > 1000 {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The request contains more than 1000 keys.")
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	ew := &errWriter{w: w}
	_, _ = io.WriteString(ew, xmlHeader())
	_, _ = io.WriteString(ew, `<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	for _, obj := range body.Objects {
		if !meta.ValidKey(obj.Key) {
			writeDeleteError(ew, obj.Key, "InvalidArgument", "The specified key is not valid.")
			continue
		}
		if err := h.store.Delete(bucket, obj.Key); err != nil {
			writeDeleteError(ew, obj.Key, "InternalError", "We encountered an internal error. Please try again.")
			continue
		}
		h.maybeNotify(bucket, obj.Key, "s3:ObjectRemoved:Delete")
		if !body.Quiet {
			_, _ = io.WriteString(ew, "<Deleted>")
			writeTag(ew, "Key", obj.Key)
			_, _ = io.WriteString(ew, "</Deleted>")
		}
	}
	_, _ = io.WriteString(ew, "</DeleteResult>")
}

func writeDeleteError(w io.Writer, key, code, msg string) {
	_, _ = io.WriteString(w, "<Error>")
	writeTag(w, "Key", key)
	writeTag(w, "Code", code)
	writeTag(w, "Message", msg)
	_, _ = io.WriteString(w, "</Error>")
}
