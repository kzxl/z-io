package s3

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
	_, _ = fmt.Fprintf(w, "uptime_seconds %d\nputs %d\ngets %d\nerrors %d\nvolume_bytes %d\nobjects %d\n",
		int64(time.Since(h.started).Seconds()),
		h.puts.Load(),
		h.gets.Load(),
		h.errors.Load(),
		u.VolumeBytes,
		u.Objects,
	)
}

func (h *Handler) gc(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	stats, err := h.store.GC()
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
