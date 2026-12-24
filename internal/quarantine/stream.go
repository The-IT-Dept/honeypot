package quarantine

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"os"
	"path/filepath"
)

// partial is how the names of files begin that are still arriving.
const partial = "incoming-"

// Stream takes a sample piece by piece, so that a large one is never in memory. What is more than may be kept is still
// counted and hashed, and then nothing of it is kept. Close it in any case.
type Stream struct {
	s    *Store
	h    hash.Hash
	f    *os.File // nil once it is known that nothing will be kept
	size int64
	held int64 // of the quota
}

// Stream begins a sample.
func (s *Store) Stream() *Stream {
	w := &Stream{s: s, h: sha256.New()}
	if s == nil || s.Dir == "" {
		return w
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ready() == nil {
		w.f, _ = os.CreateTemp(s.Dir, partial)
	}
	return w
}

// Write implements io.Writer. It never fails, since the rest is wanted for its hash.
func (w *Stream) Write(p []byte) (int, error) {
	w.h.Write(p)
	w.size += int64(len(p))
	if w.f == nil {
		return len(p), nil
	}
	if w.size > or(w.s.MaxFile, 16<<20) || !w.take(int64(len(p))) {
		w.drop()
	} else if _, err := w.f.Write(p); err != nil {
		w.drop()
	}
	return len(p), nil
}

func (w *Stream) take(n int64) bool {
	w.s.mu.Lock()
	defer w.s.mu.Unlock()
	if !w.s.fit(n) {
		return false
	}
	w.s.used += n
	w.held += n
	return true
}

func (w *Stream) drop() {
	_ = w.f.Close()
	_ = os.Remove(w.f.Name())
	w.f = nil
	w.s.mu.Lock()
	defer w.s.mu.Unlock()
	w.s.used -= w.held
	w.held = 0
}

// Close ends the sample. saved is false when it was only hashed.
func (w *Stream) Close() (sum string, size int64, saved bool) {
	sum = hex.EncodeToString(w.h.Sum(nil))
	if w.f == nil {
		if w.s == nil || w.s.Dir == "" || w.size == 0 {
			return sum, w.size, false
		}
		_, err := os.Lstat(filepath.Join(w.s.Dir, sum))
		w.s.mu.Lock()
		if err != nil {
			w.s.refused++
		} else {
			w.s.again(sum)
		}
		w.s.mu.Unlock()
		return sum, w.size, err == nil // it may be here already
	}
	p := filepath.Join(w.s.Dir, sum)
	_, err := os.Lstat(p)
	if saved = err == nil; !saved && w.size > 0 && w.f.Chmod(0o400) == nil && w.f.Sync() == nil && os.Rename(w.f.Name(), p) == nil {
		_ = w.f.Close()
		w.f = nil
		w.s.mu.Lock()
		w.s.add(sum, w.held)
		w.s.mu.Unlock()
		return sum, w.size, true
	}
	w.drop()
	if saved {
		w.s.mu.Lock()
		w.s.again(sum)
		w.s.mu.Unlock()
	}
	return sum, w.size, saved
}
