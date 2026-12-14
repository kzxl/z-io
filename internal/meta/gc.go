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
	if s.vols == nil {
		return GCStats{}, ErrClosed
	}
	before := s.vols.totalEnd()
	live, err := s.liveExtents()
	if err != nil {
		return GCStats{}, err
	}
	type volScan struct {
		id      uint32
		needles []volume.Extent
		covered int64
		end     int64
		orphans int
		dirty   bool
	}
	scans := make([]volScan, 0, len(s.vols.files))
	seen := map[extKey]struct{}{}
	totalNeedles := 0
	totalOrphans := 0
	for id := uint32(0); id < uint32(len(s.vols.files)); id++ {
		needles, covered, end, err := s.vols.files[id].Scan()
		if err != nil {
			return GCStats{}, err
		}
		orphans := 0
		for i := range needles {
			needles[i].Vol = id
			k := keyOf(needles[i])
			got, ok := live[k]
			if !ok {
				orphans++
				continue
			}
			if got.Size != needles[i].Size || got.Vol != id {
				return GCStats{}, fmt.Errorf("meta: live extent %d:%d size mismatch", id, needles[i].Offset)
			}
			seen[k] = struct{}{}
		}
		scans = append(scans, volScan{
			id: id, needles: needles, covered: covered, end: end,
			orphans: orphans, dirty: orphans > 0 || covered != end,
		})
		totalNeedles += len(needles)
		totalOrphans += orphans
	}
	for k := range live {
		if _, ok := seen[k]; !ok {
			return GCStats{}, fmt.Errorf("meta: live extent %d:%d is not in a volume", k.vol, k.off)
		}
	}
	stats := GCStats{
		Needles: totalNeedles,
		Live:    len(live),
		Orphans: totalOrphans,
		Before:  before,
		After:   before,
	}
	dirty := false
	for _, sc := range scans {
		if sc.dirty {
			dirty = true
			break
		}
	}
	if !dirty {
		return stats, nil
	}

	mapping := make(map[extKey]volume.Extent, len(live))
	var changed []uint32
	for _, sc := range scans {
		order := make([]volume.Extent, 0)
		for _, n := range sc.needles {
			if _, ok := live[keyOf(n)]; ok {
				order = append(order, n)
			}
		}
		sort.Slice(order, func(i, j int) bool { return order[i].Offset < order[j].Offset })
		if !sc.dirty {
			for _, e := range order {
				mapping[keyOf(e)] = e
			}
			continue
		}
		m, err := s.compactVolume(sc.id, order)
		if err != nil {
			s.removeNew()
			return GCStats{}, err
		}
		for k, v := range m {
			mapping[k] = v
		}
		changed = append(changed, sc.id)
	}
	if err := s.writeSnapshot(mapping); err != nil {
		s.removeNew()
		return GCStats{}, err
	}
	advanced, swapErr := s.swapFiles(changed)
	if swapErr != nil && !advanced {
		if recErr := s.reopenLocked(); recErr != nil {
			return GCStats{}, fmt.Errorf("meta: gc swap: %w (reopen: %v)", swapErr, recErr)
		}
		return GCStats{}, swapErr
	}
	if advanced {
		next := make(map[extKey]volume.Extent, len(s.pending))
		for orig, cur := range s.pending {
			neu, ok := mapping[keyOf(cur)]
			if !ok {
				_ = s.reopenLocked()
				return GCStats{}, fmt.Errorf("meta: pending extent %d:%d missing after gc", cur.Vol, cur.Offset)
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
	if s.vols != nil {
		stats.After = s.vols.totalEnd()
	}
	stats.Reclaimed = stats.Before - stats.After
	if stats.Reclaimed < 0 {
		stats.Reclaimed = 0
	}
	return stats, nil
}

func (s *Store) liveExtents() (map[extKey]volume.Extent, error) {
	live := map[extKey]volume.Extent{}
	add := func(e volume.Extent) error {
		k := keyOf(e)
		if cur, ok := live[k]; ok && cur != e {
			return fmt.Errorf("meta: conflicting extent at %d:%d", e.Vol, e.Offset)
		}
		live[k] = e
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

func (s *Store) compactVolume(id uint32, order []volume.Extent) (map[extKey]volume.Extent, error) {
	src, err := s.vols.file(id)
	if err != nil {
		return nil, err
	}
	path := volumePath(s.dir, id) + ".new"
	_ = os.Remove(path)
	nv, err := volume.Open(path)
	if err != nil {
		return nil, err
	}
	defer nv.Close()
	mapping := make(map[extKey]volume.Extent, len(order))
	for _, ext := range order {
		r, err := src.NewReader(ext)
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
		res.Extent.Vol = id
		mapping[keyOf(ext)] = res.Extent
	}
	return mapping, nil
}

func (s *Store) writeSnapshot(mapping map[extKey]volume.Extent) error {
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
		if storedACL(b.acl) != "" {
			if err := write(record{
				op:          opSetBucketACL,
				bucket:      name,
				contentType: storedACL(b.acl),
				mtime:       b.created.UnixNano(),
			}); err != nil {
				return err
			}
		}
		if len(b.tags) > 0 {
			enc, err := encodeTags(b.tags)
			if err != nil {
				return err
			}
			if err := write(record{
				op:          opSetBucketTag,
				bucket:      name,
				contentType: enc,
				mtime:       b.created.UnixNano(),
			}); err != nil {
				return err
			}
		}
		if b.website != "" {
			if err := write(record{op: opPutWebsite, bucket: name, contentType: b.website, mtime: b.created.UnixNano()}); err != nil {
				return err
			}
		}
		if b.notify != "" {
			if err := write(record{op: opPutNotify, bucket: name, contentType: b.notify, mtime: b.created.UnixNano()}); err != nil {
				return err
			}
		}
		if b.life != "" {
			if err := write(record{op: opPutLifecycle, bucket: name, contentType: b.life, mtime: b.created.UnixNano()}); err != nil {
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
		tagEnc, err := encodeTags(up.tags)
		if err != nil {
			return err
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
			acl:         storedACL(up.acl),
			tags:        tagEnc,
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

func mapExtents(exts []volume.Extent, mapping map[extKey]volume.Extent) ([]volume.Extent, error) {
	out := make([]volume.Extent, len(exts))
	for i, e := range exts {
		neu, ok := mapping[keyOf(e)]
		if !ok || neu.Size != e.Size || neu.Vol != e.Vol {
			return nil, fmt.Errorf("meta: gc missing extent %d:%d", e.Vol, e.Offset)
		}
		out[i] = neu
	}
	return out, nil
}

func (s *Store) removeNew() {
	for _, p := range volumePaths(s.dir) {
		removeQuiet(p + ".new")
	}
	removeQuiet(filepath.Join(s.dir, metaName+".new"))
}

func (s *Store) swapFiles(changed []uint32) (bool, error) {
	if err := writePhase(s.dir, phaseVol); err != nil {
		return false, err
	}
	if s.meta != nil {
		if err := s.meta.Close(); err != nil {
			return false, err
		}
		s.meta = nil
	}
	if s.vols != nil {
		if err := s.vols.Close(); err != nil {
			return false, err
		}
		s.vols = nil
		s.vol = nil
	}

	for _, id := range changed {
		if err := moveAside(volumePath(s.dir, id)); err != nil {
			_, _ = recoverGC(s.dir)
			return false, err
		}
	}
	if err := writePhase(s.dir, phaseMeta); err != nil {
		_, _ = recoverGC(s.dir)
		return false, err
	}
	metaPath := filepath.Join(s.dir, metaName)
	if err := moveAside(metaPath); err != nil {
		advanced, _ := recoverGC(s.dir)
		return advanced, err
	}
	for _, id := range changed {
		_ = os.Remove(volumePath(s.dir, id) + ".bak")
	}
	_ = os.Remove(metaPath + ".bak")
	_ = os.Remove(filepath.Join(s.dir, gcPhase))
	return true, nil
}

func (s *Store) reopenLocked() error {
	if s.vols != nil {
		_ = s.vols.Close()
		s.vols = nil
		s.vol = nil
	}
	vols, err := openVolumeSet(s.dir)
	if err != nil {
		return err
	}
	vols.max = s.maxVol
	mf, err := os.OpenFile(filepath.Join(s.dir, metaName), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		_ = vols.Close()
		return err
	}
	if s.meta != nil {
		_ = s.meta.Close()
	}
	s.vols = vols
	s.vol = vols.files[0]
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
	vols := volumePaths(dir)
	meta := filepath.Join(dir, metaName)
	switch phase {
	case "":
		for _, vol := range vols {
			if err := restoreIfMissing(vol); err != nil {
				return false, err
			}
			removeQuiet(vol + ".new")
			removeQuiet(vol + ".bak")
		}
		if err := restoreIfMissing(meta); err != nil {
			return false, err
		}
		removeQuiet(meta + ".new")
		removeQuiet(meta + ".bak")
		return false, nil
	case phaseVol:
		for _, vol := range vols {
			if err := rollbackPair(vol); err != nil {
				return false, err
			}
		}
		if err := rollbackPair(meta); err != nil {
			return false, err
		}
		removeQuiet(filepath.Join(dir, gcPhase))
		return false, nil
	case phaseMeta:
		for _, vol := range vols {
			if err := finishPair(vol); err != nil {
				return false, err
			}
			removeQuiet(vol + ".bak")
			removeQuiet(vol + ".new")
		}
		if err := finishPair(meta); err != nil {
			return false, err
		}
		removeQuiet(meta + ".bak")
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
