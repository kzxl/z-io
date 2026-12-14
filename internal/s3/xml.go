package s3

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/kzxl/z-io/internal/meta"
)

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	h.errors.Add(1)
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	var b bytes.Buffer
	b.WriteString(xml.Header)
	b.WriteString("<Error><Code>")
	xml.EscapeText(&b, []byte(code))
	b.WriteString("</Code><Message>")
	xml.EscapeText(&b, []byte(msg))
	b.WriteString("</Message><Resource>")
	xml.EscapeText(&b, []byte(r.URL.Path))
	b.WriteString("</Resource><RequestId>")
	xml.EscapeText(&b, []byte(w.Header().Get("x-amz-request-id")))
	b.WriteString("</RequestId></Error>")
	_, _ = w.Write(b.Bytes())
}

func writeXML(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	var b bytes.Buffer
	b.WriteString(xml.Header)
	enc := xml.NewEncoder(&b)
	if err := enc.Encode(v); err != nil {
		return
	}
	_, _ = w.Write(b.Bytes())
}

func writeList(w http.ResponseWriter, bucket, prefix, delim, token, startAfter, enc string, maxKeys int, page meta.ListPage) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	ew := &errWriter{w: w}
	_, _ = io.WriteString(ew, xml.Header)
	_, _ = io.WriteString(ew, `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	writeTag(ew, "Name", bucket)
	writeTag(ew, "Prefix", encKey(prefix, enc))
	if delim != "" {
		writeTag(ew, "Delimiter", encKey(delim, enc))
	}
	if startAfter != "" {
		writeTag(ew, "StartAfter", encKey(startAfter, enc))
	}
	writeTag(ew, "MaxKeys", strconv.Itoa(maxKeys))
	writeTag(ew, "KeyCount", strconv.Itoa(len(page.Items)))
	if enc != "" {
		writeTag(ew, "EncodingType", enc)
	}
	if token != "" {
		writeTag(ew, "ContinuationToken", token)
	}
	writeTag(ew, "IsTruncated", strconv.FormatBool(page.IsTruncated))
	if page.IsTruncated && page.NextToken != "" {
		writeTag(ew, "NextContinuationToken", page.NextToken)
	}
	for _, it := range page.Items {
		if it.CommonPrefix {
			_, _ = io.WriteString(ew, "<CommonPrefixes>")
			writeTag(ew, "Prefix", encKey(it.Name, enc))
			_, _ = io.WriteString(ew, "</CommonPrefixes>")
			continue
		}
		_, _ = io.WriteString(ew, "<Contents>")
		writeTag(ew, "Key", encKey(it.Name, enc))
		writeTag(ew, "LastModified", it.Object.ModTime.UTC().Format("2006-01-02T15:04:05.000Z"))
		writeTag(ew, "ETag", quoteETag(it.Object.ETag))
		writeTag(ew, "Size", strconv.FormatInt(it.Object.Size, 10))
		writeTag(ew, "StorageClass", "STANDARD")
		_, _ = io.WriteString(ew, "</Contents>")
	}
	_, _ = io.WriteString(ew, "</ListBucketResult>")
}

func writeListV1(w http.ResponseWriter, bucket, prefix, delim, marker, enc string, maxKeys int, page meta.ListPage) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	ew := &errWriter{w: w}
	_, _ = io.WriteString(ew, xml.Header)
	_, _ = io.WriteString(ew, `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	writeTag(ew, "Name", bucket)
	writeTag(ew, "Prefix", encKey(prefix, enc))
	writeTag(ew, "Marker", encKey(marker, enc))
	if delim != "" {
		writeTag(ew, "Delimiter", encKey(delim, enc))
	}
	writeTag(ew, "MaxKeys", strconv.Itoa(maxKeys))
	if enc != "" {
		writeTag(ew, "EncodingType", enc)
	}
	writeTag(ew, "IsTruncated", strconv.FormatBool(page.IsTruncated))
	if page.IsTruncated && len(page.Items) > 0 {
		writeTag(ew, "NextMarker", encKey(page.Items[len(page.Items)-1].Name, enc))
	}
	for _, it := range page.Items {
		if it.CommonPrefix {
			_, _ = io.WriteString(ew, "<CommonPrefixes>")
			writeTag(ew, "Prefix", encKey(it.Name, enc))
			_, _ = io.WriteString(ew, "</CommonPrefixes>")
			continue
		}
		_, _ = io.WriteString(ew, "<Contents>")
		writeTag(ew, "Key", encKey(it.Name, enc))
		writeTag(ew, "LastModified", it.Object.ModTime.UTC().Format("2006-01-02T15:04:05.000Z"))
		writeTag(ew, "ETag", quoteETag(it.Object.ETag))
		writeTag(ew, "Size", strconv.FormatInt(it.Object.Size, 10))
		writeTag(ew, "StorageClass", "STANDARD")
		_, _ = io.WriteString(ew, "</Contents>")
	}
	_, _ = io.WriteString(ew, "</ListBucketResult>")
}

func writeTag(w io.Writer, name, value string) {
	_, _ = io.WriteString(w, "<"+name+">")
	_ = xml.EscapeText(w, []byte(value))
	_, _ = io.WriteString(w, "</"+name+">")
}

func quoteETag(e string) string {
	if strings.HasPrefix(e, `"`) {
		return e
	}
	return `"` + e + `"`
}

func normalizeETag(e string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(e), `"`))
}

func encKey(s, enc string) string {
	if enc == "url" {
		return awsEscape(s, true)
	}
	return s
}

func awsEscape(s string, encodeSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreserved(c) || (c == '/' && !encodeSlash) {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~'
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	if err != nil {
		e.err = err
	}
	return n, err
}
