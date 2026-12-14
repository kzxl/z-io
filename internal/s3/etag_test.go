package s3

import (
	"crypto/md5"
	"encoding/hex"
	"strconv"
	"testing"
)

func TestMultipartETag(t *testing.T) {
	parts := []string{"a", "bb", "ccc"}
	hexes := make([]string, len(parts))
	var raw []byte
	for i, p := range parts {
		sum := md5.Sum([]byte(p))
		hexes[i] = hex.EncodeToString(sum[:])
		raw = append(raw, sum[:]...)
	}
	got, err := MultipartETag([]string{`"` + hexes[0] + `"`, hexes[1], hexes[2]})
	if err != nil {
		t.Fatal(err)
	}
	wantSum := md5.Sum(raw)
	want := hex.EncodeToString(wantSum[:]) + "-" + strconv.Itoa(len(parts))
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
	bodySum := md5.Sum([]byte("abbccc"))
	if got == hex.EncodeToString(bodySum[:]) {
		t.Fatal("multipart etag must not be the body md5")
	}
	one, err := MultipartETag([]string{hexes[0]})
	if err != nil {
		t.Fatal(err)
	}
	if one == hexes[0] || one[len(one)-2:] != "-1" {
		t.Fatalf("single part multipart etag %s", one)
	}
}
