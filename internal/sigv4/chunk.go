package sigv4

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"strconv"
	"strings"
)

const (
	// StreamingPayload is the SigV4 content hash for signed aws-chunked bodies.
	StreamingPayload = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	// StreamingUnsignedTrailer is aws-chunked without chunk signatures.
	// Trailer lines after the final chunk are discarded and not authenticated.
	StreamingUnsignedTrailer = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"

	// ChunkSigned verifies STREAMING-AWS4-HMAC-SHA256-PAYLOAD chunk signatures.
	ChunkSigned = 1
	// ChunkUnsigned decodes STREAMING-UNSIGNED-PAYLOAD-TRAILER bodies.
	ChunkUnsigned = 2

	chunkSigPrefix = "chunk-signature="
	streamAlgo     = "AWS4-HMAC-SHA256-PAYLOAD"
)

var (
	// ErrChunkFormat means the aws-chunked framing is truncated or invalid.
	ErrChunkFormat = errors.New("sigv4: malformed aws-chunked body")
	// ErrChunkSig means a chunk signature does not match.
	ErrChunkSig = errors.New("sigv4: chunk signature mismatch")
	// ErrChunkSize means the decoded byte count is not x-amz-decoded-content-length.
	ErrChunkSize = errors.New("sigv4: decoded content length mismatch")
)

// SignChunk returns the lowercase hex signature of one streaming chunk.
// prevSig is the previous chunk signature, or the request signature for the first chunk.
// chunk may be empty (the terminating chunk).
func SignChunk(secret, amzDate, scopeDate, region, service, prevSig string, chunk []byte) string {
	scope := scopeDate + "/" + region + "/" + service + "/" + terminator
	sum := hmacSHA256(signingKey(secret, scopeDate, region, service), chunkStringToSign(amzDate, scope, prevSig, chunk))
	return hexEncode(sum)
}

func chunkStringToSign(amz, scope, prev string, chunk []byte) string {
	sum := sha256.Sum256(chunk)
	return streamAlgo + "\n" + amz + "\n" + scope + "\n" + prev + "\n" + EmptyPayloadHash + "\n" + hex.EncodeToString(sum[:])
}

// OpenChunk wraps an aws-chunked body. decoded is x-amz-decoded-content-length.
// The returned reader yields raw object bytes and does not buffer a chunk.
func (v *Verifier) OpenChunk(body io.Reader, mode int, auth AuthResult, decoded int64) io.Reader {
	if body == nil {
		body = strings.NewReader("")
	}
	return newChunkReader(body, mode, v.cred.SecretKey, auth, decoded)
}

type chunkReader struct {
	br      *bufio.Reader
	mode    int
	secret  string
	auth    AuthResult
	scope   string
	prev    string
	expect  int64
	decoded int64
	left    int64
	sig     string
	hash    hash.Hash
	state   int
	err     error
}

const (
	chunkHeader = iota
	chunkData
	chunkEOF
)

func newChunkReader(body io.Reader, mode int, secret string, auth AuthResult, decoded int64) *chunkReader {
	scope := auth.ScopeDate + "/" + auth.Region + "/" + auth.Service + "/" + terminator
	return &chunkReader{
		br:     bufio.NewReaderSize(body, 32<<10),
		mode:   mode,
		secret: secret,
		auth:   auth,
		scope:  scope,
		prev:   auth.Signature,
		expect: decoded,
		state:  chunkHeader,
	}
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	if c.state == chunkEOF {
		return 0, io.EOF
	}
	if c.state == chunkHeader {
		if err := c.nextChunk(); err != nil {
			c.err = err
			return 0, err
		}
		if c.state == chunkEOF {
			return 0, io.EOF
		}
	}
	if len(p) == 0 {
		return 0, nil
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.br.Read(p)
	if n > 0 {
		_, _ = c.hash.Write(p[:n])
		c.left -= int64(n)
		c.decoded += int64(n)
		if c.expect >= 0 && c.decoded > c.expect {
			c.err = ErrChunkSize
			return n, ErrChunkSize
		}
	}
	if err != nil && c.left > 0 {
		if err == io.EOF {
			err = ErrChunkFormat
		}
		c.err = err
		return n, err
	}
	if c.left == 0 && n >= 0 {
		if ferr := c.finishData(); ferr != nil {
			c.err = ferr
			return n, ferr
		}
	}
	return n, nil
}

func (c *chunkReader) nextChunk() error {
	line, err := readChunkLine(c.br)
	if err != nil {
		if err == io.EOF {
			return ErrChunkFormat
		}
		return err
	}
	size, sig, err := parseChunkLine(line, c.mode == ChunkSigned)
	if err != nil {
		return err
	}
	if size == 0 {
		if err := c.checkSig(sig, nil); err != nil {
			return err
		}
		if c.mode == ChunkSigned {
			if err := readCRLF(c.br); err != nil {
				return err
			}
		} else if err := skipTrailers(c.br); err != nil {
			return err
		}
		if c.expect >= 0 && c.decoded != c.expect {
			return ErrChunkSize
		}
		c.state = chunkEOF
		return nil
	}
	c.left = size
	c.sig = sig
	c.hash = sha256.New()
	c.state = chunkData
	return nil
}

func (c *chunkReader) finishData() error {
	if err := readCRLF(c.br); err != nil {
		return err
	}
	sum := c.hash.Sum(nil)
	if err := c.checkSig(c.sig, sum); err != nil {
		return err
	}
	c.hash = nil
	c.state = chunkHeader
	return nil
}

func (c *chunkReader) checkSig(sig string, sum []byte) error {
	if c.mode != ChunkSigned {
		return nil
	}
	var chunkHash []byte
	if sum == nil {
		empty := sha256.Sum256(nil)
		chunkHash = empty[:]
	} else {
		chunkHash = sum
	}
	sts := streamAlgo + "\n" + c.auth.AmzDate + "\n" + c.scope + "\n" + c.prev + "\n" + EmptyPayloadHash + "\n" + hex.EncodeToString(chunkHash)
	want := hmacSHA256(signingKey(c.secret, c.auth.ScopeDate, c.auth.Region, c.auth.Service), sts)
	got, decErr := hex.DecodeString(sig)
	ok := decErr == nil && len(got) == len(want) && subtle.ConstantTimeCompare(got, want) == 1
	if !ok {
		subtle.ConstantTimeCompare(want, want)
		return ErrChunkSig
	}
	c.prev = hexEncode(want)
	return nil
}

func parseChunkLine(line string, signed bool) (int64, string, error) {
	if line == "" {
		return 0, "", ErrChunkFormat
	}
	parts := strings.Split(line, ";")
	n, err := strconv.ParseUint(parts[0], 16, 63)
	if err != nil {
		return 0, "", ErrChunkFormat
	}
	sig := ""
	for _, p := range parts[1:] {
		if strings.HasPrefix(p, chunkSigPrefix) {
			sig = p[len(chunkSigPrefix):]
		}
	}
	if signed && len(sig) != 64 {
		return 0, "", ErrChunkFormat
	}
	return int64(n), sig, nil
}

func readChunkLine(r *bufio.Reader) (string, error) {
	var buf []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			if err == io.EOF && len(buf) == 0 {
				return "", io.EOF
			}
			if err == io.EOF {
				return "", ErrChunkFormat
			}
			return "", err
		}
		if b == '\n' {
			if len(buf) == 0 || buf[len(buf)-1] != '\r' {
				return "", ErrChunkFormat
			}
			return string(buf[:len(buf)-1]), nil
		}
		buf = append(buf, b)
		if len(buf) > 8192 {
			return "", ErrChunkFormat
		}
	}
}

func readCRLF(r *bufio.Reader) error {
	b := make([]byte, 2)
	if _, err := io.ReadFull(r, b); err != nil {
		return ErrChunkFormat
	}
	if b[0] != '\r' || b[1] != '\n' {
		return ErrChunkFormat
	}
	return nil
}

func skipTrailers(r *bufio.Reader) error {
	for {
		line, err := readChunkLine(r)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if line == "" {
			return nil
		}
	}
}
