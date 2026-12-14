package s3

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "ok\n")
	}
}

func (h *Handler) metrics(w http.ResponseWriter, r *http.Request) {
	u, err := h.store.Usage()
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "uptime_seconds %d\nputs %d\ngets %d\nerrors %d\nvolume_bytes %d\nobjects %d\nuploads %d\ngc_runs %d\ngc_errors %d\ngc_reclaimed_bytes %d\nuploads_expired %d\nput_latency_us %d\nget_latency_us %d\n",
		int64(time.Since(h.started).Seconds()),
		h.puts.Load(),
		h.gets.Load(),
		h.errors.Load(),
		u.VolumeBytes,
		u.Objects,
		h.store.UploadCount(),
		h.gcRuns.Load(),
		h.gcErrors.Load(),
		h.gcReclaimed.Load(),
		h.expired.Load(),
		atomicAvg(&h.putUs, &h.putN),
		atomicAvg(&h.getUs, &h.getN),
	)
}

// NoteGC records one compaction. err is the GC error, if any.
func (h *Handler) NoteGC(err error, reclaimed int64) {
	h.gcRuns.Add(1)
	if err != nil {
		h.gcErrors.Add(1)
		return
	}
	if reclaimed > 0 {
		h.gcReclaimed.Add(reclaimed)
	}
}

// NoteExpired records incomplete multipart uploads aborted by the TTL.
func (h *Handler) NoteExpired(n int) {
	if n > 0 {
		h.expired.Add(int64(n))
	}
}

func (h *Handler) observe(sum, n *atomic.Int64, d time.Duration) {
	us := d.Microseconds()
	if us < 0 {
		us = 0
	}
	sum.Add(us)
	n.Add(1)
}

func atomicAvg(sum, n *atomic.Int64) int64 {
	c := n.Load()
	if c <= 0 {
		return 0
	}
	return sum.Load() / c
}

func (h *Handler) gc(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	stats, err := h.store.GC()
	h.NoteGC(err, stats.Reclaimed)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(stats)
}
