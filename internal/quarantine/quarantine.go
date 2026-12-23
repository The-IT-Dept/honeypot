// Package quarantine keeps the files attackers leave, named by their SHA-256. They are written without execute bits,
// under a total quota, and nothing here ever opens, unpacks or runs one.
package quarantine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// Store is a directory of samples. The zero Dir keeps nothing and only hashes.
type Store struct {
	Dir     string
	MaxFile int64 // 0 means 16 MiB
	Quota   int64 // 0 means 2 GiB

	mu   sync.Mutex
	used int64
	init bool
}

// Put stores b if there is room and returns its hash. saved is false when it was only hashed.
func (s *Store) Put(b []byte) (sum string, saved bool) {
	h := sha256.Sum256(b)
	sum = hex.EncodeToString(h[:])
	if s == nil || s.Dir == "" || len(b) == 0 || int64(len(b)) > or(s.MaxFile, 16<<20) {
		return sum, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.init {
		if err := os.MkdirAll(s.Dir, 0o700); err != nil {
			return sum, false
		}
		_ = filepath.WalkDir(s.Dir, func(_ string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				if i, err := d.Info(); err == nil {
					s.used += i.Size()
				}
			}
			return nil
		})
		s.init = true
	}
	if s.used+int64(len(b)) > or(s.Quota, 2<<30) {
		return sum, false
	}
	p := filepath.Join(s.Dir, sum)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400) //nolint:gosec // the name is a hash
	if errors.Is(err, fs.ErrExist) {
		return sum, true
	}
	if err != nil {
		return sum, false
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(p)
		return sum, false
	}
	s.used += int64(len(b))
	return sum, true
}

func or(v, d int64) int64 {
	if v == 0 {
		return d
	}
	return v
}
