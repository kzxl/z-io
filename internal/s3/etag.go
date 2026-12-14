package s3

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

var errBadPartETag = errors.New("bad part etag")

// MultipartETag is the S3 multipart ETag: MD5 of the concatenated binary part
// MD5s, hex-encoded, then "-" and the part count. It is not the MD5 of the body.
func MultipartETag(partMD5Hex []string) (string, error) {
	if len(partMD5Hex) == 0 {
		return "", errBadPartETag
	}
	var raw []byte
	for _, h := range partMD5Hex {
		h = strings.ToLower(strings.Trim(strings.TrimSpace(h), `"`))
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != md5.Size {
			return "", errBadPartETag
		}
		raw = append(raw, b...)
	}
	sum := md5.Sum(raw)
	return hex.EncodeToString(sum[:]) + "-" + strconv.Itoa(len(partMD5Hex)), nil
}
