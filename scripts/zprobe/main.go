// Command zprobe writes ZProbe loadtest JSON for a path-style z-io endpoint.
// ZProbe does not sign SigV4, so the GET, PUT, and Range files use presigned URLs.
//
//	go run ./scripts/zprobe -endpoint http://127.0.0.1:9000 -out scripts/zprobe/out
//	go run ./scripts/zprobe -seed
//
// Pass criteria, after the server is up and the object exists:
//
//	403-unsigned.json   expectedStatus 403, no 5xx
//	get-soak.json       expectedStatus 200, bytes track rps * object size
//	slowdown.json       start z-io with -rate 1; expectedStatus 503 and the process stays up
//	put-overwrite.json  expectedStatus 200; a later GET matches the body length
//	range.json          expectedStatus 206
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/kzxl/z-io/internal/sigv4"
)

const probeBody = "z-io-probe-body-0123456789"

func main() {
	endpoint := flag.String("endpoint", "http://127.0.0.1:9000", "z-io base URL")
	bucket := flag.String("bucket", "zprobe", "bucket name")
	key := flag.String("key", "obj", "object key")
	access := flag.String("access-key", "zioadmin", "SigV4 access key")
	secret := flag.String("secret-key", "zioadmin-secret", "SigV4 secret key")
	region := flag.String("region", "us-east-1", "SigV4 region")
	out := flag.String("out", filepath.Join("scripts", "zprobe", "out"), "directory for JSON files")
	seed := flag.Bool("seed", false, "create the bucket and object before writing JSON")
	flag.Parse()

	cred := sigv4.Credentials{AccessKey: *access, SecretKey: *secret, Region: *region, Service: "s3"}
	base := trimRight(*endpoint, "/")
	objectURL := base + "/" + *bucket + "/" + *key
	getURL, err := presign(http.MethodGet, objectURL, cred, time.Hour)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	putURL, err := presign(http.MethodPut, objectURL, cred, time.Hour)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	files := []struct {
		name string
		doc  any
	}{
		{"403-unsigned.json", scenario(
			"Unsigned GET. Pass: status 403 and no 5xx.",
			http.MethodGet, objectURL, "", nil, 403, 16, 15, 0,
		)},
		{"get-soak.json", scenario(
			"Presigned GET soak. Pass: status 200 and bytes about rps * object size. Raise durationSec for a longer soak.",
			http.MethodGet, getURL, "", nil, 200, 8, 120, 5,
		)},
		{"slowdown.json", scenario(
			"Presigned GET against z-io started with -rate 1. Pass: status 503 and the process stays up.",
			http.MethodGet, getURL, "", nil, 503, 32, 15, 0,
		)},
		{"put-overwrite.json", scenario(
			"Presigned PUT of the same key. Pass: status 200. GET the key afterwards and check the body.",
			http.MethodPut, putURL, probeBody, nil, 200, 8, 15, 1,
		)},
		{"range.json", scenario(
			"Presigned GET with Range. Pass: status 206. Seed the object first; bytes=0-4 needs a longer body.",
			http.MethodGet, getURL, "", map[string]string{"Range": "bytes=0-4"}, 206, 4, 10, 0,
		)},
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, f := range files {
		raw, err := json.MarshalIndent(f.doc, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(filepath.Join(*out, f.name), raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(filepath.Join(*out, f.name))
	}
	if !*seed {
		fmt.Fprintln(os.Stderr, "presigns expire in 1h; rerun -seed when z-io is listening to create "+*bucket+"/"+*key)
		return
	}
	if err := seedObject(base, *bucket, *key, cred); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "seeded "+*bucket+"/"+*key)
}

func scenario(note, method, url, body string, headers map[string]string, status, conc, dur, ramp int) map[string]any {
	if headers == nil {
		headers = map[string]string{}
	}
	return map[string]any{
		"note": note,
		"request": map[string]any{
			"url":            url,
			"method":         method,
			"headers":        headers,
			"body":           body,
			"expectedStatus": status,
		},
		"load": map[string]any{
			"concurrency": conc,
			"durationSec": dur,
			"rampUpSec":   ramp,
		},
		"timeoutMs": 5000,
	}
}

func presign(method, raw string, cred sigv4.Credentials, expires time.Duration) (string, error) {
	req, err := http.NewRequest(method, raw, nil)
	if err != nil {
		return "", err
	}
	if err := sigv4.Presign(req, cred, expires, time.Now()); err != nil {
		return "", err
	}
	return req.URL.String(), nil
}

func seedObject(base, bucket, key string, cred sigv4.Credentials) error {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest(http.MethodPut, base+"/"+bucket, nil)
	if err != nil {
		return err
	}
	if err := sigv4.Sign(req, cred, sigv4.EmptyPayloadHash, time.Now()); err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	msg, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("create bucket: %d %s", res.StatusCode, bytes.TrimSpace(msg))
	}
	req, err = http.NewRequest(http.MethodPut, base+"/"+bucket+"/"+key, stringsReader(probeBody))
	if err != nil {
		return err
	}
	if err := sigv4.Sign(req, cred, sigv4.UnsignedPayload, time.Now()); err != nil {
		return err
	}
	res, err = client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	msg, _ = io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("put object: %d %s", res.StatusCode, bytes.TrimSpace(msg))
	}
	return nil
}

func stringsReader(s string) *bytes.Reader { return bytes.NewReader([]byte(s)) }

func trimRight(s, cut string) string {
	for len(s) > 0 && len(cut) > 0 && s[len(s)-1] == cut[0] {
		s = s[:len(s)-1]
	}
	return s
}
