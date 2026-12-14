package meta

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/kzxl/z-io/internal/volume"
)

// extKey identifies a needle. Offsets repeat across volume files, so the
// volume id is part of the key.
type extKey struct {
	vol uint32
	off int64
}

func keyOf(e volume.Extent) extKey {
	return extKey{vol: e.Vol, off: e.Offset}
}

// volumeSet is the append-only data files for one store.
// Volume 0 is volume.dat. Later files are volume-000001.dat and so on.
type volumeSet struct {
	dir    string
	max    int64
	files  []*volume.Volume
	active uint32
}

func volumePath(dir string, id uint32) string {
	if id == 0 {
		return filepath.Join(dir, volumeName)
	}
	return filepath.Join(dir, fmt.Sprintf("volume-%06d.dat", id))
}

// volumePaths lists volume files that exist, including ones left mid-GC
// as .new or .bak. Numbering has no gaps.
func volumePaths(dir string) []string {
	out := []string{volumePath(dir, 0)}
	for id := uint32(1); id < 1000000; id++ {
		p := volumePath(dir, id)
		if exists(p) || exists(p+".new") || exists(p+".bak") {
			out = append(out, p)
			continue
		}
		break
	}
	return out
}

func openVolumeSet(dir string) (*volumeSet, error) {
	var files []*volume.Volume
	for id := uint32(0); id < 1000000; id++ {
		p := volumePath(dir, id)
		if id > 0 {
			if _, err := os.Stat(p); err != nil {
				if os.IsNotExist(err) {
					break
				}
				closeVolumes(files)
				return nil, err
			}
		}
		v, err := volume.Open(p)
		if err != nil {
			closeVolumes(files)
			return nil, err
		}
		files = append(files, v)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("meta: no volume")
	}
	return &volumeSet{
		dir:    dir,
		files:  files,
		active: uint32(len(files) - 1),
	}, nil
}

func closeVolumes(files []*volume.Volume) {
	for _, f := range files {
		if f != nil {
			_ = f.Close()
		}
	}
}

func (vs *volumeSet) Close() error {
	if vs == nil {
		return nil
	}
	var err error
	for _, f := range vs.files {
		if f == nil {
			continue
		}
		if e := f.Close(); e != nil && err == nil {
			err = e
		}
	}
	vs.files = nil
	return err
}

func (vs *volumeSet) totalEnd() int64 {
	var n int64
	for _, f := range vs.files {
		if f != nil {
			n += f.End()
		}
	}
	return n
}

// pick chooses the volume for the next needle. When the active file has
// reached max and already holds a needle, a new file is opened first.
// A single needle may still grow the file past max; needles are not split.
func (vs *volumeSet) pick() (*volume.Volume, uint32, error) {
	if vs == nil || len(vs.files) == 0 {
		return nil, 0, fmt.Errorf("meta: no volume")
	}
	cur := vs.files[vs.active]
	if vs.max > 0 && cur.End() >= vs.max && cur.HasPayload() {
		id := uint32(len(vs.files))
		nv, err := volume.Open(volumePath(vs.dir, id))
		if err != nil {
			return nil, 0, err
		}
		vs.files = append(vs.files, nv)
		vs.active = id
		cur = nv
	}
	return cur, vs.active, nil
}

func (vs *volumeSet) file(id uint32) (*volume.Volume, error) {
	if vs == nil || int(id) >= len(vs.files) || vs.files[id] == nil {
		return nil, fmt.Errorf("meta: volume %d is not open", id)
	}
	return vs.files[id], nil
}

func (vs *volumeSet) OpenExtents(exts []volume.Extent) (io.ReadCloser, error) {
	if len(exts) == 0 {
		return io.NopCloser(bytesReader(nil)), nil
	}
	if oneVol(exts) {
		f, err := vs.file(exts[0].Vol)
		if err != nil {
			return nil, err
		}
		return f.OpenExtents(exts)
	}
	rs, c, err := vs.OpenEach(exts)
	if err != nil {
		return nil, err
	}
	return &readCloser{r: io.MultiReader(rs...), c: c}, nil
}

func (vs *volumeSet) OpenRange(exts []volume.Extent, start, length int64) (io.ReadCloser, error) {
	if length == 0 {
		return io.NopCloser(bytesReader(nil)), nil
	}
	if oneVol(exts) {
		f, err := vs.file(exts[0].Vol)
		if err != nil {
			return nil, err
		}
		return f.OpenRange(exts, start, length)
	}
	var pos int64
	remain := length
	var rcs []io.ReadCloser
	for _, ext := range exts {
		if remain == 0 {
			break
		}
		next := pos + ext.Size
		if next <= start {
			pos = next
			continue
		}
		skip := int64(0)
		if start > pos {
			skip = start - pos
		}
		take := ext.Size - skip
		if take > remain {
			take = remain
		}
		f, err := vs.file(ext.Vol)
		if err != nil {
			closeAll(rcs)
			return nil, err
		}
		r, err := f.OpenRange([]volume.Extent{ext}, skip, take)
		if err != nil {
			closeAll(rcs)
			return nil, err
		}
		rcs = append(rcs, r)
		remain -= take
		pos = next
	}
	if remain != 0 {
		closeAll(rcs)
		return nil, io.ErrUnexpectedEOF
	}
	rs := make([]io.Reader, len(rcs))
	cs := make([]io.Closer, len(rcs))
	for i, r := range rcs {
		rs[i] = r
		cs[i] = r
	}
	return &readCloser{r: io.MultiReader(rs...), c: closerList(cs)}, nil
}

func (vs *volumeSet) OpenEach(exts []volume.Extent) ([]io.Reader, io.Closer, error) {
	if len(exts) == 0 {
		return nil, io.NopCloser(nil), nil
	}
	type group struct {
		idx  []int
		exts []volume.Extent
	}
	var order []uint32
	groups := map[uint32]*group{}
	for i, e := range exts {
		g, ok := groups[e.Vol]
		if !ok {
			if _, err := vs.file(e.Vol); err != nil {
				return nil, nil, err
			}
			g = &group{}
			groups[e.Vol] = g
			order = append(order, e.Vol)
		}
		g.idx = append(g.idx, i)
		g.exts = append(g.exts, e)
	}
	readers := make([]io.Reader, len(exts))
	var closers []io.Closer
	for _, id := range order {
		g := groups[id]
		f, err := vs.file(id)
		if err != nil {
			_ = closerList(closers).Close()
			return nil, nil, err
		}
		rs, c, err := f.OpenEach(g.exts)
		if err != nil {
			_ = closerList(closers).Close()
			return nil, nil, err
		}
		closers = append(closers, c)
		for i, r := range rs {
			readers[g.idx[i]] = r
		}
	}
	return readers, closerList(closers), nil
}

func oneVol(exts []volume.Extent) bool {
	if len(exts) == 0 {
		return true
	}
	id := exts[0].Vol
	for _, e := range exts[1:] {
		if e.Vol != id {
			return false
		}
	}
	return true
}

func bytesReader(p []byte) io.Reader {
	return &byteReader{p: p}
}

type byteReader struct {
	p []byte
}

func (b *byteReader) Read(p []byte) (int, error) {
	if len(b.p) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.p)
	b.p = b.p[n:]
	return n, nil
}

type closerList []io.Closer

func (c closerList) Close() error {
	var err error
	for _, cl := range c {
		if cl == nil {
			continue
		}
		if e := cl.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

type readCloser struct {
	r      io.Reader
	c      io.Closer
	closed bool
}

func (r *readCloser) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.EOF
	}
	n, err := r.r.Read(p)
	if err == io.EOF || errors.Is(err, volume.ErrCRC) {
		_ = r.Close()
	}
	return n, err
}

func (r *readCloser) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	if r.c == nil {
		return nil
	}
	return r.c.Close()
}

func closeAll(rs []io.ReadCloser) {
	for _, r := range rs {
		if r != nil {
			_ = r.Close()
		}
	}
}

// SetVolumeMaxSize sets the rotation threshold in bytes.
// Zero disables rotation and keeps appending to the active volume.
// A needle that starts under the limit may finish past it.
func (s *Store) SetVolumeMaxSize(n int64) error {
	if n < 0 {
		return fmt.Errorf("volume max size must be >= 0")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vols == nil {
		return ErrClosed
	}
	s.maxVol = n
	s.vols.max = n
	return nil
}

// VolumeCount is the number of volume files currently open.
func (s *Store) VolumeCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.vols == nil {
		return 0
	}
	return len(s.vols.files)
}
