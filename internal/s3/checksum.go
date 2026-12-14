package s3

import (
	"crypto/sha1"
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

// Supported object checksums are CRC32 (IEEE), CRC32C (Castagnoli), SHA-1,
// SHA-256, and CRC64NVME. A composite multipart checksum is the checksum of
// the concatenated per-part checksums, written as base64-N where N is the
// part count. It is accepted on CompleteMultipartUpload for every algorithm
// except CRC64NVME, which is FULL_OBJECT only.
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
	errChecksumType      = errors.New("checksum type")
	errChecksumRequired  = errors.New("checksum required")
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
	{"X-Amz-Checksum-Sha1", "SHA1", 20, true},
	{"X-Amz-Checksum-Sha256", "SHA256", 32, true},
	{"X-Amz-Checksum-Crc64nvme", "CRC64NVME", 8, true},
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
	extra     hash.Hash
	echo      []byte
	typeSet   bool
}

// digestView is the checksum material available after a write or a reread.
// Streaming SHA-1, CRC32C, and CRC64NVME are taken from the reader hash
// when that hash ran. CRC32 and SHA-256 come from the needle.
type digestView struct {
	crc32  uint32
	crc32c uint32
	sha256 []byte
	sha1   []byte
	crc64  uint64
}

func viewPayload(d meta.PayloadDigest) digestView {
	return digestView{crc32: d.CRC32, crc32c: d.CRC32C, sha256: d.SHA256, sha1: d.SHA1, crc64: d.CRC64}
}

func parseChecksum(r *http.Request, scope checksumScope) (*checksumState, error) {
	typ := strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Amz-Checksum-Type")))
	typeSet := typ != ""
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
		typeSet = true
	}
	if st.object && st.kind == "" {
		st.kind = kindFull
	}
	st.typeSet = typeSet
	if st.algo == "CRC64NVME" && st.kind == kindComposite {
		return nil, errChecksumType
	}
	return st, nil
}

func (st *checksumState) active() bool { return st != nil }

func (st *checksumState) wrap(body io.Reader) io.Reader {
	if st == nil {
		return body
	}
	st.inner = body
	if h := st.prepareHash(); body != nil && h != nil {
		return &hashingReader{r: body, h: h}
	}
	return body
}

func (st *checksumState) prepareHash() hash.Hash {
	algo := st.algo
	if algo == "" {
		for a := range st.declared {
			algo = a
			break
		}
	}
	switch algo {
	case "CRC32C":
		st.crc32c = crc32.New(crc32cTable)
		return st.crc32c
	case "SHA1":
		st.extra = sha1.New()
		return st.extra
	case "CRC64NVME":
		st.extra = meta.NewCRC64NVME()
		return st.extra
	default:
		return nil
	}
}

func (st *checksumState) verify(v digestView) error {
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
	got, err := st.sumOf(v)
	if err != nil {
		return err
	}
	if want != nil && (len(got) != len(want) || subtle.ConstantTimeCompare(got, want) != 1) {
		return ckWrap(errChecksumMismatch, algo)
	}
	st.echo = append([]byte(nil), got...)
	return nil
}

func (st *checksumState) sumOf(v digestView) ([]byte, error) {
	switch st.algo {
	case "CRC32":
		return u32be(v.crc32), nil
	case "CRC32C":
		if st.crc32c != nil {
			return st.crc32c.Sum(nil), nil
		}
		return u32be(v.crc32c), nil
	case "SHA256":
		return append([]byte(nil), v.sha256...), nil
	case "SHA1":
		if st.extra != nil {
			return st.extra.Sum(nil), nil
		}
		if len(v.sha1) != 20 {
			return nil, errChecksumInvalid
		}
		return append([]byte(nil), v.sha1...), nil
	case "CRC64NVME":
		if st.extra != nil {
			return st.extra.Sum(nil), nil
		}
		return u64be(v.crc64), nil
	default:
		return nil, errChecksumAlgo
	}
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
	case "CRC32", "CRC32C", "SHA1", "SHA256", "CRC64NVME":
		return strings.ToUpper(strings.TrimSpace(raw)), nil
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
	case "SHA1":
		sum := sha1.Sum(buf)
		return sum[:], nil
	case "SHA256":
		sum := sha256.Sum256(buf)
		return sum[:], nil
	case "CRC64NVME":
		return nil, errChecksumType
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

func partDigestBytes(algo string, d meta.PartDigest) []byte {
	switch algo {
	case "CRC32":
		return u32be(d.CRC32)
	case "CRC32C":
		return u32be(d.CRC32C)
	case "SHA1":
		return append([]byte(nil), d.SHA1...)
	case "SHA256":
		return append([]byte(nil), d.SHA256...)
	case "CRC64NVME":
		return u64be(d.CRC64)
	default:
		return nil
	}
}

func checksumXMLName(algo string) string {
	switch algo {
	case "CRC32":
		return "ChecksumCRC32"
	case "CRC32C":
		return "ChecksumCRC32C"
	case "SHA1":
		return "ChecksumSHA1"
	case "SHA256":
		return "ChecksumSHA256"
	case "CRC64NVME":
		return "ChecksumCRC64NVME"
	default:
		return ""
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
	case "SHA1":
		return "X-Amz-Checksum-Sha1"
	case "SHA256":
		return "X-Amz-Checksum-Sha256"
	case "CRC64NVME":
		return "X-Amz-Checksum-Crc64nvme"
	default:
		return "X-Amz-Checksum"
	}
}

func checksumHeaderLabel(algo string) string {
	switch algo {
	case "CRC32", "CRC32C", "SHA1", "SHA256", "CRC64NVME":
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

func u64be(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

// uploadChecksumSpec reads the algorithm declared on CreateMultipartUpload.
// CRC64NVME defaults to FULL_OBJECT. Every other algorithm defaults to COMPOSITE.
func uploadChecksumSpec(r *http.Request) (string, string, error) {
	for i := range checksumHeaders {
		if strings.TrimSpace(r.Header.Get(checksumHeaders[i].name)) != "" {
			return "", "", errChecksumInvalid
		}
	}
	algo, err := normalizeAlgo(r.Header.Get("X-Amz-Checksum-Algorithm"))
	if err != nil {
		return "", "", err
	}
	typ := strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Amz-Checksum-Type")))
	if algo == "" {
		if typ != "" {
			return "", "", errChecksumInvalid
		}
		return "", "", nil
	}
	switch typ {
	case "":
		if algo == "CRC64NVME" {
			typ = kindFull
		} else {
			typ = kindComposite
		}
	case kindFull:
	case kindComposite:
		if algo == "CRC64NVME" {
			return "", "", errChecksumType
		}
	default:
		return "", "", errChecksumInvalid
	}
	return algo, typ, nil
}

// alignUploadChecksum applies the algorithm remembered at CreateMultipartUpload.
// A complete request that names a different algorithm or type is rejected.
// A complete request that omits both keeps the upload's algorithm and type.
func alignUploadChecksum(st *checksumState, up meta.Upload) (*checksumState, error) {
	if up.ChecksumAlgo == "" {
		return st, nil
	}
	if st == nil {
		return &checksumState{algo: up.ChecksumAlgo, kind: up.ChecksumType, object: true}, nil
	}
	if st.algo != "" && st.algo != up.ChecksumAlgo {
		return nil, errChecksumMulti
	}
	st.algo = up.ChecksumAlgo
	if up.ChecksumType != "" {
		if st.typeSet && st.kind != up.ChecksumType {
			return nil, errChecksumType
		}
		if !st.typeSet {
			st.kind = up.ChecksumType
		}
	}
	if st.algo == "CRC64NVME" && st.kind == kindComposite {
		return nil, errChecksumType
	}
	if st.object && st.kind == "" {
		st.kind = kindFull
	}
	return st, nil
}

// requirePartChecksum demands a part checksum when the upload declared one.
func requirePartChecksum(up meta.Upload, ck *checksumState) error {
	if up.ChecksumAlgo == "" {
		return nil
	}
	if ck == nil || ck.algo == "" {
		return errChecksumRequired
	}
	if ck.algo != up.ChecksumAlgo {
		return errChecksumMulti
	}
	if len(ck.want) == 0 && len(ck.declared) == 0 {
		return errChecksumRequired
	}
	return nil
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
