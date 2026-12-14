// Package config loads the small set of z-io server settings.
package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the process configuration.
type Config struct {
	Addr           string
	DataDir        string
	AccessKey      string
	SecretKey      string
	Region         string
	Rate           int
	GCInterval     time.Duration
	UploadTTL      time.Duration
	VirtualHost    string
	CORS           string
	VolumeMax      int64
	LifecycleEvery time.Duration
	SSEKey         []byte
	NotifyWebhook  string
}

// Parse reads flags. Defaults come from the environment.
func Parse(args []string) (Config, error) {
	fs := flag.NewFlagSet("zio", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	addr := fs.String("addr", env("ZIO_ADDR", "127.0.0.1:9000"), "listen address")
	data := fs.String("data", env("ZIO_DATA_DIR", ""), "data directory")
	access := fs.String("access-key", env("ZIO_ACCESS_KEY", ""), "SigV4 access key")
	secret := fs.String("secret-key", env("ZIO_SECRET_KEY", ""), "SigV4 secret key")
	region := fs.String("region", env("ZIO_REGION", "us-east-1"), "SigV4 region")
	rate := fs.Int("rate", envInt("ZIO_RATE", 0), "admission limit in requests per second (0 = unlimited)")
	gc := fs.String("gc-interval", env("ZIO_GC_INTERVAL", "0"), "orphan needle GC interval, for example 1h (0 disables)")
	ttl := fs.String("upload-ttl", env("ZIO_UPLOAD_TTL", "0"), "abort incomplete multipart uploads older than this, for example 24h (0 disables)")
	vh := fs.String("virtual-host", env("ZIO_VIRTUAL_HOST", ""), "virtual-host base domain, empty for auto, or off")
	cors := fs.String("cors", env("ZIO_CORS", "permissive"), "CORS mode: permissive, off, or a comma-separated origin list")
	volMax := fs.String("volume-max-size", env("ZIO_VOLUME_MAX_SIZE", "0"), "rotate to a new volume file at this size in bytes (for example 1GiB); 0 disables")
	life := fs.String("lifecycle-interval", env("ZIO_LIFECYCLE_INTERVAL", "0"), "apply bucket lifecycle rules on this interval, for example 1h (0 disables)")
	sseKey := fs.String("sse-key", env("ZIO_SSE_KEY", ""), "32-byte SSE-S3 key, standard base64 or hex; empty disables SSE-S3")
	hook := fs.String("notify-webhook", env("ZIO_NOTIFY_WEBHOOK", ""), "optional http(s) URL for a thin notification POST; empty disables delivery")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	interval, err := parseDurationFlag("gc-interval", *gc)
	if err != nil {
		return Config{}, err
	}
	uploadTTL, err := parseDurationFlag("upload-ttl", *ttl)
	if err != nil {
		return Config{}, err
	}
	maxSize, err := parseSizeFlag("volume-max-size", *volMax)
	if err != nil {
		return Config{}, err
	}
	lifeEvery, err := parseDurationFlag("lifecycle-interval", *life)
	if err != nil {
		return Config{}, err
	}
	key, err := parseSSEKey(*sseKey)
	if err != nil {
		return Config{}, err
	}
	webhook, err := parseWebhook(*hook)
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		Addr:           strings.TrimSpace(*addr),
		DataDir:        strings.TrimSpace(*data),
		AccessKey:      strings.TrimSpace(*access),
		SecretKey:      *secret,
		Region:         strings.TrimSpace(*region),
		Rate:           *rate,
		GCInterval:     interval,
		UploadTTL:      uploadTTL,
		VirtualHost:    strings.TrimSpace(*vh),
		CORS:           strings.TrimSpace(*cors),
		VolumeMax:      maxSize,
		LifecycleEvery: lifeEvery,
		SSEKey:         key,
		NotifyWebhook:  webhook,
	}
	if cfg.DataDir == "" {
		return Config{}, errors.New("data directory is required (-data or ZIO_DATA_DIR)")
	}
	if cfg.AccessKey == "" || cfg.SecretKey == "" {
		return Config{}, errors.New("access key and secret key are required (-access-key/-secret-key or ZIO_ACCESS_KEY/ZIO_SECRET_KEY)")
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	if cfg.CORS == "" {
		cfg.CORS = "permissive"
	}
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:9000"
	}
	if cfg.Rate < 0 {
		return Config{}, fmt.Errorf("rate must be >= 0")
	}
	return cfg, nil
}

func parseSizeFlag(name, raw string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "0" {
		return 0, nil
	}
	mult := int64(1)
	upper := strings.ToUpper(raw)
	for _, suf := range []struct {
		s string
		m int64
	}{
		{"GIB", 1 << 30}, {"GI", 1 << 30}, {"GB", 1 << 30}, {"G", 1 << 30},
		{"MIB", 1 << 20}, {"MI", 1 << 20}, {"MB", 1 << 20}, {"M", 1 << 20},
		{"KIB", 1 << 10}, {"KI", 1 << 10}, {"KB", 1 << 10}, {"K", 1 << 10},
	} {
		if strings.HasSuffix(upper, suf.s) && len(upper) > len(suf.s) {
			raw = strings.TrimSpace(raw[:len(raw)-len(suf.s)])
			mult = suf.m
			break
		}
	}
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a non-negative size in bytes (for example 1GiB)", name)
	}
	if mult > 1 && n > (1<<62)/mult {
		return 0, fmt.Errorf("%s is too large", name)
	}
	return n * mult, nil
}

func parseSSEKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if len(raw) == 64 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(b) != 32 {
		return nil, errors.New("sse-key must be 32 bytes encoded as standard base64 or hex")
	}
	return b, nil
}

func parseWebhook(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("notify-webhook must be an http or https URL")
	}
	return raw, nil
}

func parseDurationFlag(name, raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%s must be a non-negative duration (for example 1h)", name)
	}
	return d, nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}
