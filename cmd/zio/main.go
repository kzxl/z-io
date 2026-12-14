package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kzxl/z-io/internal/config"
	"github.com/kzxl/z-io/internal/meta"
	"github.com/kzxl/z-io/internal/s3"
	"github.com/kzxl/z-io/internal/sigv4"
)

func main() {
	cfg, err := config.Parse(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	st, err := meta.Open(cfg.DataDir)
	if err != nil {
		log.Fatalf("open data: %v", err)
	}
	h := s3.New(st, sigv4.Credentials{
		AccessKey: cfg.AccessKey,
		SecretKey: cfg.SecretKey,
		Region:    cfg.Region,
		Service:   "s3",
	}, cfg.Rate)
	h.SetRouting(cfg.Addr, cfg.VirtualHost)
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           h,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()
	log.Printf("z-io listening on %s data=%s region=%s", cfg.Addr, cfg.DataDir, cfg.Region)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.GCInterval > 0 {
		go runGC(ctx, st, cfg.GCInterval)
	}
	select {
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		_ = st.Close()
	case err := <-errCh:
		_ = st.Close()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}
}

func runGC(ctx context.Context, st *meta.Store, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			stats, err := st.GC()
			if err != nil {
				log.Printf("gc: %v", err)
				continue
			}
			if stats.Orphans > 0 || stats.Reclaimed > 0 {
				log.Printf("gc: needles=%d live=%d orphans=%d reclaimed=%d", stats.Needles, stats.Live, stats.Orphans, stats.Reclaimed)
			}
			if ctx.Err() != nil {
				return
			}
		}
	}
}
