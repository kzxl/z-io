package s3

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/kzxl/z-io/internal/meta"
	"github.com/kzxl/z-io/internal/sigv4"
)

// Supported object checksums are CRC32 (IEEE), CRC32C (Castagnoli), and SHA-256.
// SHA-1 and CRC64NVME are rejected.
// A composite multipart checksum is the checksum of the concatenated per-part
// checksums, written as base64-N where N is the part count. It is accepted on
// CompleteMultipartUpload only.
var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

const (
	kindFull      = "FULL_OBJECT"
	kindComposite = "COMPOSITE"
)

var (
	errChecksumMismatch  = errors.New("checksum mismatch")
	errChecksumInvalid   = errors.New("checksum invalid")
	errChecksumAlgo      = errors.New("checksum algorithm")
	errChecksumMulti     = errors.New("multiple checksums")
	errChecksumComposite = errors.New("composite checksum")
	errChecksumParts     = errors.New("checksum part count")
)

type ckErr struct {
	err  error
	algo string
}

func (e *ckErr) Error() string { return e.err.Error() }
func (e *ckErr) Unwrap() error { return e.err }

func ckWrap(err error, algo string) error {
	if algo == "" {
		return err
	}
	return &ckErr{err: err, algo: algo}
}

type checksumHeader struct {
	name      string
	algo      string
	n         int
	supported bool
}

var checksumHeaders = []checksumHeader{
	{"X-Amz-Checksum-Crc32", "CRC32", 4, true},
	{"X-Amz-Checksum-Crc32c", "CRC32C", 4, true},
	{"X-Amz-Checksum-Sha256", "SHA256", 32, true},
	{"X-Amz-Checksum-Sha1", "SHA1", 20, false},
	{"X-Amz-Checksum-Crc64nvme", "CRC64NVME", 8, false},
}

// checksumState verifies a checksum the client declared, or computes one
// when only x-amz-checksum-algorithm is set. A nil state means the client
// did not ask for a checksum.
type checksumScope int

const (
	scopePart checksumScope = iota
	scopeObject
	scopeComplete
)

type checksumState struct {
	algo      string
	kind      string
	want      []byte
	partCount int
	declared  map[string]bool
	object    bool
	inner     io.Reader
	crc32c    hash.Hash32
	echo      []byte
}

func parseChecksum(r *http.Request, scope checksumScope) (*checksumState, error) {
	typ := strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Amz-Checksum-Type")))
	switch typ {
	case "", kindFull:
	case kindComposite:
		if scope != scopeComplete {
			return nil, errChecksumComposite
		}
	default:
		return nil, errChecksumInvalid
	}
	var got *checksumHeader
	var raw string
	for i := range checksumHeaders {
		v := strings.TrimSpace(r.Header.Get(checksumHeaders[i].name))
		if v == "" {
			continue
		}
		if got != nil {
			return nil, errChecksumMulti
		}
		got = &checksumHeaders[i]
		raw = v
	}
	if got != nil && !got.supported {
		return nil, errChecksumAlgo
	}
	declared := map[string]bool{}
	for _, name := range trailerNames(r) {
		algo, ok := algoFromTrailer(name)
		if !ok {
			continue
		}
		if algo == "SHA1" || algo == "CRC64NVME" {
			return nil, errChecksumAlgo
		}
		if len(declared) > 0 && !declared[algo] {
			return nil, errChecksumMulti
		}
		declared[algo] = true
	}
	algo, err := normalizeAlgo(r.Header.Get("X-Amz-Checksum-Algorithm"))
	if err != nil {
		return nil, err
	}
	if got != nil {
		if algo != "" && algo != got.algo {
			return nil, errChecksumMulti
		}
		algo = got.algo
	}
	if len(declared) == 1 {
		var decl string
		for a := range declared {
			decl = a
		}
		if algo != "" && algo != decl {
			return nil, errChecksumMulti
		}
		if algo == "" {
			algo = decl
		}
	}
	if algo == "" && got == nil && len(declared) == 0 {
		if typ == kindComposite {
			return nil, errChecksumInvalid
		}
		return nil, nil
	}
	st := &checksumState{algo: algo, kind: typ, declared: declared, object: scope != scopePart}
	if raw != "" {
		sum, parts, decErr := decodeChecksum(raw, got.algo, got.n)
		if decErr != nil {
			return nil, ckWrap(decErr, got.algo)
		}
		switch {
		case parts > 0 && scope != scopeComplete:
			return nil, errChecksumComposite
		case parts > 0 && typ == kindFull:
			return nil, errChecksumInvalid
		case parts > 0:
			st.kind = kindComposite
			st.partCount = parts
		case typ == kindComposite:
			return nil, errChecksumInvalid
		}
		st.want = sum
	}
	if st.object && st.kind == "" {
		st.kind = kindFull
	}
	return st, nil
}

func (st *checksumState) active() bool { return st != nil }

func (st *checksumState) wrap(body io.Reader) io.Reader {
	if st == nil {
		return body
	}
	st.inner = body
	if body != nil && (st.algo == "CRC32C" || st.declared["CRC32C"]) {
		st.crc32c = crc32.New(crc32cTable)
		return &hashingReader{r: body, h: st.crc32c}
	}
	return body
}

func (st *checksumState) verify(crc32v, crc32c uint32, sha []byte) error {
	if st == nil {
		return nil
	}
	want, err := st.resolveWant()
	if err != nil {
		return err
	}
	algo := st.algo
	if algo == "" {
		return nil
	}
	var got []byte
	switch algo {
	case "CRC32":
		got = u32be(crc32v)
	case "CRC32C":
		if st.crc32c != nil {
			got = st.crc32c.Sum(nil)
		} else {
			got = u32be(crc32c)
		}
	case "SHA256":
		got = append([]byte(nil), sha...)
	default:
		return errChecksumAlgo
	}
	if want != nil && (len(got) != len(want) || subtle.ConstantTimeCompare(got, want) != 1) {
		return ckWrap(errChecksumMismatch, algo)
	}
	st.echo = append([]byte(nil), got...)
	return nil
}

// verifyComposite checks a multipart composite checksum.
// parts are per-part checksums in complete order. N in value-N must match len(parts).
func (st *checksumState) verifyComposite(parts [][]byte) error {
	if st == nil {
		return nil
	}
	if st.kind != kindComposite {
		return errChecksumInvalid
	}
	want, err := st.resolveWant()
	if err != nil {
		return err
	}
	if st.partCount != 0 && st.partCount != len(parts) {
		return errChecksumParts
	}
	got, err := compositeChecksum(st.algo, parts)
	if err != nil {
		return err
	}
	if want != nil && (len(got) != len(want) || subtle.ConstantTimeCompare(got, want) != 1) {
		return ckWrap(errChecksumMismatch, st.algo)
	}
	st.echo = append([]byte(nil), got...)
	st.partCount = len(parts)
	return nil
}

func (st *checksumState) resolveWant() ([]byte, error) {
	algo := st.algo
	want := st.want
	if len(st.declared) == 0 {
		return want, nil
	}
	trAlgo, trWant, err := st.takeTrailer()
	if trWant != nil {
		if want != nil && (len(want) != len(trWant) || subtle.ConstantTimeCompare(want, trWant) != 1) {
			return nil, ckWrap(errChecksumMismatch, algo)
		}
		if algo != "" && trAlgo != "" && algo != trAlgo {
			return nil, errChecksumMulti
		}
		if algo == "" {
			st.algo = trAlgo
		}
		if want == nil {
			want = trWant
		}
		return want, nil
	}
	if want == nil {
		if err != nil {
			return nil, err
		}
		return nil, errChecksumInvalid
	}
	return want, nil
}

func (st *checksumState) apply(h http.Header) {
	if st == nil || len(st.echo) == 0 {
		return
	}
	typ := ""
	parts := 0
	if st.object {
		typ = kindFull
		if st.kind == kindComposite {
			typ = kindComposite
			parts = st.partCount
		}
	}
	h.Set(checksumHeaderName(st.algo), formatChecksumValue(st.echo, typ, parts))
	if typ != "" {
		h.Set("X-Amz-Checksum-Type", typ)
	}
}

func (st *checksumState) persisted() *meta.ObjectChecksum {
	if st == nil || st.algo == "" || len(st.echo) == 0 || !st.object {
		return nil
	}
	ck := &meta.ObjectChecksum{
		Algo: st.algo,
		Type: kindFull,
		Sum:  append([]byte(nil), st.echo...),
	}
	if st.kind == kindComposite {
		ck.Type = kindComposite
		ck.Parts = st.partCount
	}
	return ck
}

func applyObjectChecksum(obj *meta.Object, ck *meta.ObjectChecksum) {
	if ck == nil {
		return
	}
	obj.ChecksumAlgo = ck.Algo
	obj.ChecksumType = ck.Type
	obj.Checksum = append([]byte(nil), ck.Sum...)
	obj.ChecksumParts = ck.Parts
}

func (st *checksumState) takeTrailer() (string, []byte, error) {
	tr := sigv4.Trailers(st.inner)
	var algo string
	var raw []byte
	for name, val := range tr {
		a, ok := algoFromTrailer(name)
		if !ok || !st.declared[a] {
			continue
		}
		n := 0
		for _, spec := range checksumHeaders {
			if spec.algo == a {
				n = spec.n
				break
			}
		}
		decoded, parts, err := decodeChecksum(val, a, n)
		if err != nil {
			return "", nil, ckWrap(err, a)
		}
		if parts > 0 {
			return "", nil, errChecksumComposite
		}
		if algo != "" && algo != a {
			return "", nil, errChecksumMulti
		}
		algo, raw = a, decoded
	}
	if algo == "" {
		return "", nil, errChecksumInvalid
	}
	return algo, raw, nil
}

func normalizeAlgo(raw string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case "CRC32", "CRC32C", "SHA256":
		return strings.ToUpper(strings.TrimSpace(raw)), nil
	case "SHA1", "CRC64NVME":
		return "", errChecksumAlgo
	default:
		return "", errChecksumInvalid
	}
}

func algoFromTrailer(name string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "x-amz-checksum-crc32":
		return "CRC32", true
	case "x-amz-checksum-crc32c":
		return "CRC32C", true
	case "x-amz-checksum-sha256":
		return "SHA256", true
	case "x-amz-checksum-sha1":
		return "SHA1", true
	case "x-amz-checksum-crc64nvme":
		return "CRC64NVME", true
	default:
		return "", false
	}
}

func decodeChecksum(raw, algo string, n int) ([]byte, int, error) {
	raw = strings.TrimSpace(raw)
	parts := 0
	if i := strings.LastIndex(raw, "-"); i > 0 && allDigits(raw[i+1:]) {
		pn, err := strconv.Atoi(raw[i+1:])
		if err != nil || pn < 1 || pn > 10000 {
			return nil, 0, ckWrap(errChecksumInvalid, algo)
		}
		raw = raw[:i]
		parts = pn
	}
	buf, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || n <= 0 || len(buf) != n {
		return nil, parts, ckWrap(errChecksumInvalid, algo)
	}
	return buf, parts, nil
}

// compositeChecksum is the checksum of the concatenated per-part checksums.
func compositeChecksum(algo string, partSums [][]byte) ([]byte, error) {
	var buf []byte
	for _, p := range partSums {
		if len(p) == 0 {
			return nil, errChecksumInvalid
		}
		buf = append(buf, p...)
	}
	switch algo {
	case "CRC32":
		return u32be(crc32.ChecksumIEEE(buf)), nil
	case "CRC32C":
		return u32be(crc32.Checksum(buf, crc32cTable)), nil
	case "SHA256":
		sum := sha256.Sum256(buf)
		return sum[:], nil
	default:
		return nil, errChecksumAlgo
	}
}

func formatChecksumValue(sum []byte, typ string, parts int) string {
	val := base64.StdEncoding.EncodeToString(sum)
	if typ == kindComposite && parts > 0 {
		val += "-" + strconv.Itoa(parts)
	}
	return val
}

func checksumModeEnabled(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Amz-Checksum-Mode")), "ENABLED")
}

func writeStoredChecksum(h http.Header, obj meta.Object) {
	if obj.ChecksumAlgo == "" || len(obj.Checksum) == 0 {
		return
	}
	h.Set(checksumHeaderName(obj.ChecksumAlgo), formatChecksumValue(obj.Checksum, obj.ChecksumType, obj.ChecksumParts))
	if obj.ChecksumType != "" {
		h.Set("X-Amz-Checksum-Type", obj.ChecksumType)
	}
}

func partDigestBytes(algo string, crc32v, crc32c uint32, sha []byte) []byte {
	switch algo {
	case "CRC32":
		return u32be(crc32v)
	case "CRC32C":
		return u32be(crc32c)
	case "SHA256":
		return append([]byte(nil), sha...)
	default:
		return nil
	}
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func checksumHeaderName(algo string) string {
	switch algo {
	case "CRC32":
		return "X-Amz-Checksum-Crc32"
	case "CRC32C":
		return "X-Amz-Checksum-Crc32c"
	case "SHA256":
		return "X-Amz-Checksum-Sha256"
	default:
		return "X-Amz-Checksum"
	}
}

func checksumHeaderLabel(algo string) string {
	switch algo {
	case "CRC32", "CRC32C", "SHA256":
		return strings.ToLower(checksumHeaderName(algo))
	default:
		return "checksum"
	}
}

func u32be(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

type hashingReader struct {
	r io.Reader
	h hash.Hash
}

func (h *hashingReader) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if n > 0 {
		_, _ = h.h.Write(p[:n])
	}
	return n, err
}
