package config

import (
	"errors"
	"flag"
	"testing"
	"time"
)

func TestParseRequiresDataAndKeys(t *testing.T) {
	if _, err := Parse([]string{}); err == nil {
		t.Fatal("expected missing data dir")
	}
	if _, err := Parse([]string{"-data", t.TempDir()}); err == nil {
		t.Fatal("expected missing keys")
	}
	cfg, err := Parse([]string{"-data", `E:\data`, "-access-key", "ak", "-secret-key", "sk", "-addr", ":9000", "-rate", "10"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AccessKey != "ak" || cfg.SecretKey != "sk" || cfg.Region != "us-east-1" || cfg.Rate != 10 || cfg.Addr != ":9000" || cfg.GCInterval != 0 || cfg.UploadTTL != 0 || cfg.VirtualHost != "" || cfg.CORS != "permissive" {
		t.Fatalf("%+v", cfg)
	}
	cfg, err = Parse([]string{"-data", t.TempDir(), "-access-key", "ak", "-secret-key", "sk", "-gc-interval", "30s", "-upload-ttl", "24h", "-virtual-host", "localhost", "-cors", "off"})
	if err != nil || cfg.GCInterval != 30*time.Second || cfg.UploadTTL != 24*time.Hour || cfg.VirtualHost != "localhost" || cfg.CORS != "off" {
		t.Fatalf("gc %v %+v", err, cfg)
	}
	if _, err := Parse([]string{"-data", t.TempDir(), "-access-key", "ak", "-secret-key", "sk", "-gc-interval", "-1s"}); err == nil {
		t.Fatal("expected negative gc interval to fail")
	}
	if _, err := Parse([]string{"-data", t.TempDir(), "-access-key", "ak", "-secret-key", "sk", "-upload-ttl", "-1s"}); err == nil {
		t.Fatal("expected negative upload ttl to fail")
	}
	_, err = Parse([]string{"-h"})
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("help %v", err)
	}
}
