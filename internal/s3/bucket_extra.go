package s3

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/http"
	"strings"

	"github.com/kzxl/z-io/internal/meta"
)

func (h *Handler) putBucketNotification(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.HasBucket(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	raw, err := readConfigBody(w, r, 64<<10)
	if err != nil {
		h.writeConfigErr(w, r, err)
		return
	}
	doc, err := canonicalNotification(raw)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "MalformedXML", "The notification configuration is not valid.")
		return
	}
	if err := h.store.PutNotification(bucket, doc); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) getBucketNotification(w http.ResponseWriter, r *http.Request, bucket string) {
	doc, err := h.store.Notification(bucket)
	if err != nil {
		if err == meta.ErrNoNotification {
			doc = xmlHeader() + `<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></NotificationConfiguration>`
		} else {
			h.writeErr(w, r, err)
			return
		}
	}
	writeXMLBytes(w, doc)
}

func (h *Handler) deleteBucketNotification(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.DeleteNotification(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) putBucketLifecycle(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.HasBucket(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	raw, err := readConfigBody(w, r, 64<<10)
	if err != nil {
		h.writeConfigErr(w, r, err)
		return
	}
	doc, err := meta.CanonicalLifecycle(raw)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "InvalidArgument", "The lifecycle configuration is not valid.")
		return
	}
	if err := h.store.PutLifecycle(bucket, doc); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) getBucketLifecycle(w http.ResponseWriter, r *http.Request, bucket string) {
	doc, err := h.store.Lifecycle(bucket)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeXMLBytes(w, doc)
}

func (h *Handler) deleteBucketLifecycle(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.DeleteLifecycle(bucket); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func canonicalNotification(raw []byte) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		if strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "us-ascii") {
			return input, nil
		}
		return nil, io.ErrUnexpectedEOF
	}
	var root xml.Name
	var inner strings.Builder
	depth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				if t.Name.Local != "NotificationConfiguration" {
					return "", io.ErrUnexpectedEOF
				}
				root = t.Name
				depth++
				continue
			}
			depth++
			inner.WriteByte('<')
			inner.WriteString(t.Name.Local)
			for _, a := range t.Attr {
				if a.Name.Local == "xmlns" && a.Name.Space == "" {
					continue
				}
				inner.WriteByte(' ')
				if a.Name.Space != "" {
					inner.WriteString(a.Name.Space)
					inner.WriteByte(':')
				}
				inner.WriteString(a.Name.Local)
				inner.WriteString(`="`)
				_ = xml.EscapeText(&inner, []byte(a.Value))
				inner.WriteByte('"')
			}
			inner.WriteByte('>')
		case xml.EndElement:
			depth--
			if depth == 0 {
				continue
			}
			if depth < 0 {
				return "", io.ErrUnexpectedEOF
			}
			inner.WriteString("</")
			inner.WriteString(t.Name.Local)
			inner.WriteByte('>')
		case xml.CharData:
			if depth > 0 {
				_ = xml.EscapeText(&inner, t)
			}
		case xml.Comment:
			continue
		default:
			continue
		}
	}
	if root.Local != "NotificationConfiguration" || depth != 0 {
		return "", io.ErrUnexpectedEOF
	}
	var b strings.Builder
	b.WriteString(xml.Header)
	b.WriteString(`<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	b.WriteString(inner.String())
	b.WriteString(`</NotificationConfiguration>`)
	if b.Len() > 65535 {
		return "", io.ErrShortWrite
	}
	return b.String(), nil
}
