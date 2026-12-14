package s3

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// SetNotifyWebhook sets an optional URL that receives a small JSON POST when a
// bucket has a stored notification document. An empty URL disables delivery.
// The document's topic, queue, and event filters are not interpreted.
func (h *Handler) SetNotifyWebhook(raw string) {
	h.notifyURL = strings.TrimSpace(raw)
}

func (h *Handler) maybeNotify(bucket, key, event string) {
	if h.notifyURL == "" || bucket == "" {
		return
	}
	doc, err := h.store.Notification(bucket)
	if err != nil || !notifyConfigured(doc) {
		return
	}
	payload, err := json.Marshal(struct {
		Bucket string `json:"bucket"`
		Key    string `json:"key"`
		Event  string `json:"event"`
	}{Bucket: bucket, Key: key, Event: event})
	if err != nil {
		return
	}
	url := h.notifyURL
	go postNotify(url, payload)
}

func notifyConfigured(doc string) bool {
	for _, tag := range []string{
		"TopicConfiguration",
		"QueueConfiguration",
		"CloudFunctionConfiguration",
		"EventBridgeConfiguration",
	} {
		if strings.Contains(doc, tag) {
			return true
		}
	}
	return false
}

func postNotify(url string, payload []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		log.Printf("notify: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Printf("notify: %v", err)
		return
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<10))
}

func readConfigBody(w http.ResponseWriter, r *http.Request, max int64) ([]byte, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil {
		return nil, err
	}
	if _, present := normalizeMD5(r.Header.Get("Content-Md5")); !present {
		return nil, errMissingMD5
	}
	sum := md5.Sum(raw)
	if err := checkMD5(r.Header.Get("Content-Md5"), sum[:]); err != nil {
		return nil, err
	}
	return raw, nil
}
