package s3

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"net/http"
	"strings"

	"github.com/kzxl/z-io/internal/meta"
)

var (
	errSSEConfig    = errors.New("sse key")
	errSSEKMS       = errors.New("sse kms")
	errSSEMultipart = errors.New("sse multipart")
	errSSERequest   = errors.New("sse request")
	errSSECRequired = errors.New("sse-c required")
	errSSECDenied   = errors.New("sse-c denied")
	errSSECopy      = errors.New("sse copy")
	errSSEChecksum  = errors.New("sse checksum")
)

// SetSSEKey installs the AES-256 key used for SSE-S3.
// An empty key disables SSE-S3. The key is not written to the data directory.
func (h *Handler) SetSSEKey(key []byte) error {
	if len(key) == 0 {
		h.sseKey = nil
		return nil
	}
	if len(key) != 32 {
		return errors.New("sse key must be 32 bytes")
	}
	h.sseKey = append([]byte(nil), key...)
	return nil
}

type ssePlain struct {
	r      io.Reader
	stream cipher.Stream
	md     hash.Hash
	sh     hash.Hash
	crc    hash.Hash32
	iv     []byte
	mode   string
	keyMD5 []byte
}

func (h *Handler) parsePutSSE(r *http.Request) (*ssePlain, error) {
	if kmsRequested(r.Header) {
		return nil, errSSEKMS
	}
	sse := strings.TrimSpace(r.Header.Get("X-Amz-Server-Side-Encryption"))
	cAlg := strings.TrimSpace(r.Header.Get("X-Amz-Server-Side-Encryption-Customer-Algorithm"))
	cKey := r.Header.Get("X-Amz-Server-Side-Encryption-Customer-Key")
	cMD5 := r.Header.Get("X-Amz-Server-Side-Encryption-Customer-Key-Md5")
	hasC := cAlg != "" || cKey != "" || cMD5 != ""
	if sse != "" && hasC {
		return nil, errSSERequest
	}
	if sse == "" && !hasC {
		return nil, nil
	}
	var key []byte
	var mode string
	var sum []byte
	if sse != "" {
		if !strings.EqualFold(sse, "AES256") {
			return nil, errSSERequest
		}
		if len(h.sseKey) != 32 {
			return nil, errSSEConfig
		}
		key = h.sseKey
		mode = meta.SSEAES256
	} else {
		k, md, err := customerKey(r.Header, false)
		if err != nil {
			return nil, err
		}
		key = k
		sum = md
		mode = meta.SSEC
	}
	st, err := newSSEPlain(key)
	if err != nil {
		return nil, err
	}
	st.mode = mode
	st.keyMD5 = sum
	return st, nil
}

func newSSEPlain(key []byte) (*ssePlain, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	return &ssePlain{
		stream: cipher.NewCTR(block, iv),
		md:     md5.New(),
		sh:     sha256.New(),
		crc:    crc32.NewIEEE(),
		iv:     iv,
	}, nil
}

func (s *ssePlain) wrap(r io.Reader) io.Reader {
	if r == nil {
		r = bytesEmpty
	}
	s.r = r
	return s
}

var bytesEmpty = eofReader{}

type eofReader struct{}

func (eofReader) Read([]byte) (int, error) { return 0, io.EOF }

func (s *ssePlain) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		_, _ = s.md.Write(p[:n])
		_, _ = s.sh.Write(p[:n])
		_, _ = s.crc.Write(p[:n])
		s.stream.XORKeyStream(p[:n], p[:n])
	}
	return n, err
}

func (s *ssePlain) md5sum() []byte   { return s.md.Sum(nil) }
func (s *ssePlain) sha256() []byte   { return s.sh.Sum(nil) }
func (s *ssePlain) crc32sum() uint32 { return s.crc.Sum32() }

func (h *Handler) sseKeyFor(r *http.Request, obj meta.Object) ([]byte, error) {
	switch obj.SSE {
	case "":
		return nil, nil
	case meta.SSEAES256:
		if len(h.sseKey) != 32 || len(obj.SSEIV) != aes.BlockSize {
			return nil, errSSEConfig
		}
		return h.sseKey, nil
	case meta.SSEC:
		if len(obj.SSEIV) != aes.BlockSize || len(obj.SSEKeyMD5) != md5.Size {
			return nil, errSSERequest
		}
		key, sum, err := customerKey(r.Header, false)
		if err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare(sum, obj.SSEKeyMD5) != 1 {
			return nil, errSSECDenied
		}
		return key, nil
	default:
		return nil, errSSERequest
	}
}

func applyDecrypt(r io.Reader, key, iv []byte, offset int64) (io.Reader, error) {
	if len(key) == 0 {
		return r, nil
	}
	plain, err := decryptReader(r, key, iv, offset)
	if err != nil {
		if c, ok := r.(io.Closer); ok {
			_ = c.Close()
		}
		return nil, err
	}
	return plain, nil
}

func decryptReader(r io.Reader, key, iv []byte, offset int64) (io.Reader, error) {
	if len(key) != 32 || len(iv) != aes.BlockSize || offset < 0 {
		return nil, errors.New("sse: bad parameters")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	counter := addCounter(iv, uint64(offset/aes.BlockSize))
	stream := cipher.NewCTR(block, counter)
	if skip := int(offset % aes.BlockSize); skip > 0 {
		buf := make([]byte, skip)
		stream.XORKeyStream(buf, buf)
	}
	return &xorReader{r: r, stream: stream}, nil
}

func addCounter(b []byte, n uint64) []byte {
	out := append([]byte(nil), b...)
	for i := len(out) - 1; i >= 0 && n > 0; i-- {
		sum := uint64(out[i]) + (n & 0xff)
		out[i] = byte(sum)
		n = (n >> 8) + (sum >> 8)
	}
	return out
}

type xorReader struct {
	r      io.Reader
	stream cipher.Stream
}

func (x *xorReader) Read(p []byte) (int, error) {
	n, err := x.r.Read(p)
	if n > 0 {
		x.stream.XORKeyStream(p[:n], p[:n])
	}
	return n, err
}

func (x *xorReader) Close() error {
	if c, ok := x.r.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func writeSSEHeaders(h http.Header, obj meta.Object) {
	switch obj.SSE {
	case meta.SSEAES256:
		h.Set("X-Amz-Server-Side-Encryption", "AES256")
	case meta.SSEC:
		h.Set("X-Amz-Server-Side-Encryption-Customer-Algorithm", "AES256")
		h.Set("X-Amz-Server-Side-Encryption-Customer-Key-Md5", base64.StdEncoding.EncodeToString(obj.SSEKeyMD5))
	}
}

func kmsRequested(h http.Header) bool {
	sse := h.Get("X-Amz-Server-Side-Encryption")
	if strings.EqualFold(sse, "aws:kms") || strings.EqualFold(sse, "aws:kms:dsse") {
		return true
	}
	if h.Get("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id") != "" || h.Get("X-Amz-Server-Side-Encryption-Context") != "" {
		return true
	}
	return false
}

func sseHeadersPresent(h http.Header) bool {
	if kmsRequested(h) {
		return true
	}
	if h.Get("X-Amz-Server-Side-Encryption") != "" {
		return true
	}
	if h.Get("X-Amz-Server-Side-Encryption-Customer-Algorithm") != "" || h.Get("X-Amz-Server-Side-Encryption-Customer-Key") != "" || h.Get("X-Amz-Server-Side-Encryption-Customer-Key-Md5") != "" {
		return true
	}
	return false
}

func rejectMultipartSSE(r *http.Request) error {
	if kmsRequested(r.Header) {
		return errSSEKMS
	}
	if sseHeadersPresent(r.Header) {
		return errSSEMultipart
	}
	return nil
}

func customerKey(h http.Header, copySource bool) (key, sum []byte, err error) {
	prefix := "X-Amz-Server-Side-Encryption-Customer-"
	if copySource {
		prefix = "X-Amz-Copy-Source-Server-Side-Encryption-Customer-"
	}
	alg := strings.TrimSpace(h.Get(prefix + "Algorithm"))
	rawKey := strings.TrimSpace(h.Get(prefix + "Key"))
	rawMD5 := strings.TrimSpace(h.Get(prefix + "Key-Md5"))
	if alg == "" && rawKey == "" && rawMD5 == "" {
		return nil, nil, errSSECRequired
	}
	if !strings.EqualFold(alg, "AES256") || rawKey == "" || rawMD5 == "" {
		return nil, nil, errSSERequest
	}
	key, err = base64.StdEncoding.DecodeString(rawKey)
	if err != nil || len(key) != 32 {
		return nil, nil, errSSERequest
	}
	want, err := base64.StdEncoding.DecodeString(rawMD5)
	if err != nil || len(want) != md5.Size {
		return nil, nil, errSSERequest
	}
	got := md5.Sum(key)
	if subtle.ConstantTimeCompare(got[:], want) != 1 {
		return nil, nil, errSSERequest
	}
	return key, got[:], nil
}

func (h *Handler) checkCopySSE(r *http.Request, src meta.Object) error {
	if kmsRequested(r.Header) {
		return errSSEKMS
	}
	if src.SSE == meta.SSEC {
		_, sum, err := customerKey(r.Header, true)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(sum, src.SSEKeyMD5) != 1 {
			return errSSECDenied
		}
	}
	if destSSEDiffers(r.Header, src) {
		return errSSECopy
	}
	return nil
}

func destSSEDiffers(h http.Header, src meta.Object) bool {
	sse := strings.TrimSpace(h.Get("X-Amz-Server-Side-Encryption"))
	cAlg := strings.TrimSpace(h.Get("X-Amz-Server-Side-Encryption-Customer-Algorithm"))
	cKey := h.Get("X-Amz-Server-Side-Encryption-Customer-Key")
	cMD5 := h.Get("X-Amz-Server-Side-Encryption-Customer-Key-Md5")
	hasC := cAlg != "" || cKey != "" || cMD5 != ""
	if sse == "" && !hasC {
		return false
	}
	if hasC && sse != "" {
		return true
	}
	if sse != "" {
		return !strings.EqualFold(sse, "AES256") || src.SSE != meta.SSEAES256 || hasC
	}
	key, sum, err := customerKey(h, false)
	if err != nil || src.SSE != meta.SSEC {
		return true
	}
	defer clear(key)
	return subtle.ConstantTimeCompare(sum, src.SSEKeyMD5) != 1
}
