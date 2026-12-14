// Package config loads the small set of z-io server settings.
package config

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the process configuration.
type Config struct {
	Addr        string
	DataDir     string
	AccessKey   string
	SecretKey   string
	Region      string
	Rate        int
	GCInterval  time.Duration
	UploadTTL   time.Duration
	VirtualHost string
	CORS        string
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
	cfg := Config{
		Addr:        strings.TrimSpace(*addr),
		DataDir:     strings.TrimSpace(*data),
		AccessKey:   strings.TrimSpace(*access),
		SecretKey:   *secret,
		Region:      strings.TrimSpace(*region),
		Rate:        *rate,
		GCInterval:  interval,
		UploadTTL:   uploadTTL,
		VirtualHost: strings.TrimSpace(*vh),
		CORS:        strings.TrimSpace(*cors),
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
