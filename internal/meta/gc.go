package meta

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/kzxl/z-io/internal/volume"
)

const (
	phaseVol  = "vol"
	phaseMeta = "meta"
	gcPhase   = "gc.phase"
)

// GCStats describes one compaction.
type GCStats struct {
	Needles   int   `json:"needles"`
	Live      int   `json:"live"`
	Orphans   int   `json:"orphans"`
	Before    int64 `json:"before"`
	After     int64 `json:"after"`
	Reclaimed int64 `json:"reclaimed"`
}

// GC copies needles still referenced by objects, multipart parts, or a
// WriteNeedle that has not been committed, then swaps the volume. Live bytes
// stay readable. Unreferenced needles are not copied.
func (s *Store) GC() (GCStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.writing > 0 {
		s.cond.Wait()
	}
	if s.vol == nil || s.meta == nil {
		return GCStats{}, ErrClosed
	}
	return s.gcLocked()
}

func (s *Store) gcLocked() (GCStats, error) {
	before := s.vol.End()
	needles, covered, end, err := s.vol.Scan()
	if err != nil {
		return GCStats{}, err
	}
	live, err := s.liveExtents()
	if err != nil {
		return GCStats{}, err
	}
	orphans := 0
	seen := map[int64]struct{}{}
	for _, n := range needles {
		if _, ok := live[n.Offset]; !ok {
			orphans++
			continue
		}
		if live[n.Offset].Size != n.Size {
			return GCStats{}, fmt.Errorf("meta: live extent %d size mismatch", n.Offset)
		}
		seen[n.Offset] = struct{}{}
	}
	for off := range live {
		if _, ok := seen[off]; !ok {
			return GCStats{}, fmt.Errorf("meta: live extent %d is not in the volume", off)
		}
	}
	stats := GCStats{
		Needles: len(needles),
		Live:    len(live),
		Orphans: orphans,
		Before:  before,
		After:   before,
	}
	if orphans == 0 && covered == end {
		return stats, nil
	}

	order := make([]volume.Extent, 0, len(live))
	for _, ext := range live {
		order = append(order, ext)
	}
	sort.Slice(order, func(i, j int) bool { return order[i].Offset < order[j].Offset })

	mapping, err := s.compactVolume(order)
	if err != nil {
		s.removeNew()
		return GCStats{}, err
	}
	if err := s.writeSnapshot(mapping); err != nil {
		s.removeNew()
		return GCStats{}, err
	}
	advanced, swapErr := s.swapFiles()
	if swapErr != nil && !advanced {
		if recErr := s.reopenLocked(); recErr != nil {
			return GCStats{}, fmt.Errorf("meta: gc swap: %w (reopen: %v)", swapErr, recErr)
		}
		return GCStats{}, swapErr
	}
	if advanced {
		next := make(map[int64]volume.Extent, len(s.pending))
		for orig, cur := range s.pending {
			neu, ok := mapping[cur.Offset]
			if !ok {
				_ = s.reopenLocked()
				return GCStats{}, fmt.Errorf("meta: pending extent %d missing after gc", cur.Offset)
			}
			next[orig] = neu
		}
		s.pending = next
	}
	if err := s.reopenLocked(); err != nil {
		if swapErr != nil {
			return GCStats{}, fmt.Errorf("meta: gc swap: %w (reopen: %v)", swapErr, err)
		}
		return GCStats{}, err
	}
	if advanced {
		s.gen++
	}
	if s.vol != nil {
		stats.After = s.vol.End()
	}
	stats.Reclaimed = stats.Before - stats.After
	if stats.Reclaimed < 0 {
		stats.Reclaimed = 0
	}
	return stats, nil
}

func (s *Store) liveExtents() (map[int64]volume.Extent, error) {
	live := map[int64]volume.Extent{}
	add := func(e volume.Extent) error {
		if cur, ok := live[e.Offset]; ok && cur != e {
			return fmt.Errorf("meta: conflicting extent at %d", e.Offset)
		}
		live[e.Offset] = e
		return nil
	}
	for _, b := range s.buckets {
		for _, o := range b.objects {
			for _, e := range o.Extents {
				if err := add(e); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, up := range s.uploads {
		for _, p := range up.parts {
			if err := add(p.Extent); err != nil {
				return nil, err
			}
		}
	}
	for _, e := range s.pending {
		if err := add(e); err != nil {
			return nil, err
		}
	}
	return live, nil
}

func (s *Store) compactVolume(order []volume.Extent) (map[int64]volume.Extent, error) {
	path := filepath.Join(s.dir, volumeName+".new")
	_ = os.Remove(path)
	nv, err := volume.Open(path)
	if err != nil {
		return nil, err
	}
	defer nv.Close()
	mapping := make(map[int64]volume.Extent, len(order))
	for _, ext := range order {
		r, err := s.vol.NewReader(ext)
		if err != nil {
			return nil, err
		}
		res, err := nv.AppendAndSync(r, nil)
		_ = r.Close()
		if err != nil {
			return nil, err
		}
		if res.Size != ext.Size {
			return nil, fmt.Errorf("meta: compacted size mismatch")
		}
		mapping[ext.Offset] = res.Extent
	}
	return mapping, nil
}

func (s *Store) writeSnapshot(mapping map[int64]volume.Extent) error {
	path := filepath.Join(s.dir, metaName+".new")
	_ = os.Remove(path)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	write := func(rec record) error {
		frame, err := encodeFrame(rec)
		if err != nil {
			return err
		}
		_, err = f.Write(frame)
		return err
	}
	names := make([]string, 0, len(s.buckets))
	for name := range s.buckets {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		b := s.buckets[name]
		if err := write(record{op: opCreate, bucket: name, mtime: b.created.UnixNano()}); err != nil {
			return err
		}
		keys := make([]string, 0, len(b.objects))
		for k := range b.objects {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			o := b.objects[k]
			exts, err := mapExtents(o.Extents, mapping)
			if err != nil {
				return err
			}
			cp := *o
			cp.Extents = exts
			if err := write(putRecord(name, cp)); err != nil {
				return err
			}
		}
		if b.cors != "" {
			if err := write(record{
				op:          opPutCORS,
				bucket:      name,
				contentType: b.cors,
				mtime:       b.created.UnixNano(),
			}); err != nil {
				return err
			}
		}
	}
	ids := make([]string, 0, len(s.uploads))
	for id := range s.uploads {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		up := s.uploads[id]
		created := up.created
		if created.IsZero() {
			created = time.Now().UTC()
		}
		if err := write(record{
			op:          opUploadCreate,
			bucket:      up.bucket,
			key:         up.key,
			contentType: up.ctype,
			etag:        id,
			mtime:       created.UnixNano(),
			ckAlgo:      up.ckAlgo,
			ckType:      up.ckType,
		}); err != nil {
			return err
		}
		parts := make([]int, 0, len(up.parts))
		for n := range up.parts {
			parts = append(parts, n)
		}
		sort.Ints(parts)
		for _, n := range parts {
			p := up.parts[n]
			exts, err := mapExtents([]volume.Extent{p.Extent}, mapping)
			if err != nil {
				return err
			}
			var mt int64
			if !p.ModTime.IsZero() {
				mt = p.ModTime.UnixNano()
			}
			if err := write(record{
				op:      opUploadPart,
				bucket:  up.bucket,
				key:     id,
				etag:    p.ETag,
				size:    p.Size,
				mtime:   mt,
				part:    uint32(n),
				extents: exts,
				ckAlgo:  p.ChecksumAlgo,
				ckSum:   append([]byte(nil), p.Checksum...),
			}); err != nil {
				return err
			}
		}
	}
	return f.Sync()
}

func mapExtents(exts []volume.Extent, mapping map[int64]volume.Extent) ([]volume.Extent, error) {
	out := make([]volume.Extent, len(exts))
	for i, e := range exts {
		neu, ok := mapping[e.Offset]
		if !ok || neu.Size != e.Size {
			return nil, fmt.Errorf("meta: gc missing extent %d", e.Offset)
		}
		out[i] = neu
	}
	return out, nil
}

func (s *Store) removeNew() {
	_ = os.Remove(filepath.Join(s.dir, volumeName+".new"))
	_ = os.Remove(filepath.Join(s.dir, metaName+".new"))
}

func (s *Store) swapFiles() (bool, error) {
	if err := writePhase(s.dir, phaseVol); err != nil {
		return false, err
	}
	if err := s.meta.Close(); err != nil {
		return false, err
	}
	s.meta = nil
	if err := s.vol.Close(); err != nil {
		return false, err
	}
	s.vol = nil

	volPath := filepath.Join(s.dir, volumeName)
	metaPath := filepath.Join(s.dir, metaName)
	if err := moveAside(volPath); err != nil {
		_, _ = recoverGC(s.dir)
		return false, err
	}
	if err := writePhase(s.dir, phaseMeta); err != nil {
		_, _ = recoverGC(s.dir)
		return false, err
	}
	if err := moveAside(metaPath); err != nil {
		advanced, _ := recoverGC(s.dir)
		return advanced, err
	}
	_ = os.Remove(volPath + ".bak")
	_ = os.Remove(metaPath + ".bak")
	_ = os.Remove(filepath.Join(s.dir, gcPhase))
	return true, nil
}

func (s *Store) reopenLocked() error {
	vol, err := volume.Open(filepath.Join(s.dir, volumeName))
	if err != nil {
		return err
	}
	mf, err := os.OpenFile(filepath.Join(s.dir, metaName), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		_ = vol.Close()
		return err
	}
	s.vol = vol
	s.meta = mf
	s.buckets = map[string]*bucket{}
	s.uploads = map[string]*liveUpload{}
	return s.replay()
}

func moveAside(path string) error {
	bak := path + ".bak"
	src := path + ".new"
	_ = os.Remove(bak)
	if err := renameRetry(path, bak); err != nil {
		return err
	}
	if err := renameRetry(src, path); err != nil {
		_ = renameRetry(bak, path)
		return err
	}
	return nil
}

func renameRetry(old, newName string) error {
	var err error
	for i := 0; i < 8; i++ {
		err = os.Rename(old, newName)
		if err == nil {
			return nil
		}
		time.Sleep(time.Duration(10*(i+1)) * time.Millisecond)
	}
	return err
}

func writePhase(dir, phase string) error {
	path := filepath.Join(dir, gcPhase)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(phase)
	if err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err != nil {
		return err
	}
	return cerr
}

func readPhase(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, gcPhase))
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return string(trimSpace(b)), nil
}

func trimSpace(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\n' || b[j-1] == '\r' || b[j-1] == '\t') {
		j--
	}
	return b[i:j]
}

// recoverGC finishes or rolls back an interrupted compaction.
// advanced is true when the new volume and meta log are the files left in place.
func recoverGC(dir string) (bool, error) {
	phase, err := readPhase(dir)
	if err != nil {
		return false, err
	}
	vol := filepath.Join(dir, volumeName)
	meta := filepath.Join(dir, metaName)
	switch phase {
	case "":
		if err := restoreIfMissing(vol); err != nil {
			return false, err
		}
		if err := restoreIfMissing(meta); err != nil {
			return false, err
		}
		removeQuiet(vol + ".new")
		removeQuiet(meta + ".new")
		removeQuiet(vol + ".bak")
		removeQuiet(meta + ".bak")
		return false, nil
	case phaseVol:
		if err := rollbackPair(vol); err != nil {
			return false, err
		}
		if err := rollbackPair(meta); err != nil {
			return false, err
		}
		removeQuiet(filepath.Join(dir, gcPhase))
		return false, nil
	case phaseMeta:
		if err := finishPair(vol); err != nil {
			return false, err
		}
		if err := finishPair(meta); err != nil {
			return false, err
		}
		removeQuiet(vol + ".bak")
		removeQuiet(meta + ".bak")
		removeQuiet(vol + ".new")
		removeQuiet(meta + ".new")
		removeQuiet(filepath.Join(dir, gcPhase))
		return true, nil
	default:
		return false, fmt.Errorf("meta: unknown gc phase %q", phase)
	}
}

func rollbackPair(path string) error {
	bak := path + ".bak"
	src := path + ".new"
	bakExists := exists(bak)
	dstExists := exists(path)
	switch {
	case bakExists && !dstExists:
		if err := os.Rename(bak, path); err != nil {
			return err
		}
		removeQuiet(src)
	case bakExists && dstExists:
		removeQuiet(path)
		if err := os.Rename(bak, path); err != nil {
			return err
		}
		removeQuiet(src)
	default:
		removeQuiet(src)
	}
	return nil
}

func finishPair(path string) error {
	bak := path + ".bak"
	src := path + ".new"
	bakExists := exists(bak)
	srcExists := exists(src)
	dstExists := exists(path)
	switch {
	case srcExists && dstExists && !bakExists:
		if err := renameRetry(path, bak); err != nil {
			return err
		}
		return renameRetry(src, path)
	case srcExists && !dstExists:
		return renameRetry(src, path)
	case srcExists && dstExists && bakExists:
		removeQuiet(path)
		return renameRetry(src, path)
	default:
		return nil
	}
}

func restoreIfMissing(path string) error {
	if exists(path) {
		return nil
	}
	bak := path + ".bak"
	if exists(bak) {
		return os.Rename(bak, path)
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func removeQuiet(path string) {
	_ = os.Remove(path)
}
