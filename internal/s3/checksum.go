package s3

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"net/http"
	"strings"

	"github.com/kzxl/z-io/internal/sigv4"
)

// Supported object checksums are CRC32 (IEEE), CRC32C (Castagnoli), and SHA-256.
// SHA-1 and CRC64NVME are rejected. Composite multipart checksums (value-N) are rejected.
var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

var (
	errChecksumMismatch  = errors.New("checksum mismatch")
	errChecksumInvalid   = errors.New("checksum invalid")
	errChecksumAlgo      = errors.New("checksum algorithm")
	errChecksumMulti     = errors.New("multiple checksums")
	errChecksumComposite = errors.New("composite checksum")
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
type checksumState struct {
	algo     string
	want     []byte
	declared map[string]bool
	object   bool
	inner    io.Reader
	crc32c   hash.Hash32
	echo     []byte
}

func parseChecksum(r *http.Request, object bool) (*checksumState, error) {
	switch strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Amz-Checksum-Type"))) {
	case "", "FULL_OBJECT":
	case "COMPOSITE":
		return nil, errChecksumComposite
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
		return nil, nil
	}
	st := &checksumState{algo: algo, declared: declared, object: object}
	if raw != "" {
		sum, composite, decErr := decodeChecksum(raw, got.algo, got.n)
		if decErr != nil {
			return nil, ckWrap(decErr, got.algo)
		}
		if composite {
			return nil, errChecksumComposite
		}
		st.want = sum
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
	algo := st.algo
	want := st.want
	if len(st.declared) > 0 {
		trAlgo, trWant, err := st.takeTrailer()
		if trWant != nil {
			if want != nil && (len(want) != len(trWant) || subtle.ConstantTimeCompare(want, trWant) != 1) {
				return ckWrap(errChecksumMismatch, algo)
			}
			if algo != "" && trAlgo != "" && algo != trAlgo {
				return errChecksumMulti
			}
			if algo == "" {
				algo = trAlgo
			}
			if want == nil {
				want = trWant
			}
		} else if want == nil {
			if err != nil {
				return err
			}
			return errChecksumInvalid
		}
	}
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
	st.algo = algo
	return nil
}

func (st *checksumState) apply(h http.Header) {
	if st == nil || len(st.echo) == 0 {
		return
	}
	h.Set(checksumHeaderName(st.algo), base64.StdEncoding.EncodeToString(st.echo))
	if st.object {
		h.Set("X-Amz-Checksum-Type", "FULL_OBJECT")
	}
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
		decoded, composite, err := decodeChecksum(val, a, n)
		if err != nil {
			return "", nil, ckWrap(err, a)
		}
		if composite {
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

func decodeChecksum(raw, algo string, n int) ([]byte, bool, error) {
	raw = strings.TrimSpace(raw)
	composite := false
	if i := strings.LastIndex(raw, "-"); i > 0 && allDigits(raw[i+1:]) {
		raw = raw[:i]
		composite = true
	}
	buf, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || n <= 0 || len(buf) != n {
		return nil, composite, ckWrap(errChecksumInvalid, algo)
	}
	return buf, composite, nil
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
