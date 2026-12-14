package config

import (
	"errors"
	"flag"
	"testing"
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
	if cfg.AccessKey != "ak" || cfg.SecretKey != "sk" || cfg.Region != "us-east-1" || cfg.Rate != 10 || cfg.Addr != ":9000" {
		t.Fatalf("%+v", cfg)
	}
	_, err = Parse([]string{"-h"})
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("help %v", err)
	}
}
