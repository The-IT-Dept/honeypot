// Package longsum reckons the sums of files of gigabytes. Such a sum has to be that of what a visitor carries off, who
// will compare. So it is really reckoned, but at a small part of one processor for everybody together, and as slowly as
// storage that others use too. What is done of it is kept, so whoever breaks off and asks again need not start over.
package longsum

import (
	"context"
	"encoding/hex"
	"fmt"
	"hash"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

const (
	piece   = 4 << 20
	rest    = 2                // times what a piece took is rest after it,
	tired   = 7                // or this after long
	long    = 40 * time.Second // of reckoning for one sum
	maxKept = 64
)

// turn is held by whoever reckons.
var turn = make(chan struct{}, 1)

// Turn does a piece of such work when nobody else is at it, and then rests with the turn still in hand, so that it is
// one processor's part for all. It says how long do took, and whether ctx still goes on.
func Turn(ctx context.Context, do func(), much bool) (time.Duration, bool) {
	select {
	case turn <- struct{}{}:
	case <-ctx.Done():
		return 0, false
	}
	defer func() { <-turn }()
	start := time.Now()
	do()
	took := time.Since(start)
	n := rest
	if much {
		n = tired
	}
	t := time.NewTimer(took * time.Duration(n))
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
	return took, ctx.Err() == nil
}

// key is a file as somebody sees it: see vfs.File.Mark.
type key struct {
	node *vfs.Node
	mark uint64
	size int64
	at   int64
	kind string
}

type sum struct {
	mu   chan struct{} // held while a piece is reckoned
	h    hash.Hash
	n    int64
	took time.Duration
	hex  string
	used time.Time // guarded by kept
}

var kept = struct {
	sync.Mutex
	m map[key]*sum
}{m: map[key]*sum{}}

func find(k key, h hash.Hash) *sum {
	kept.Lock()
	defer kept.Unlock()
	s := kept.m[k]
	if s == nil {
		if len(kept.m) >= maxKept {
			var oldest key
			for k, x := range kept.m {
				if o := kept.m[oldest]; o == nil || x.used.Before(o.used) {
					oldest = k
				}
			}
			delete(kept.m, oldest)
		}
		s = &sum{mu: make(chan struct{}, 1), h: h}
		kept.m[k] = s
	}
	s.used = time.Now()
	return s
}

// Of is the sum of all of f in hexadecimal, or nothing if ctx ends before. h is a new hash. idle, if there is one, is
// called when the wait begins, and what it returns when it is over.
func Of(ctx context.Context, f *vfs.File, h hash.Hash, idle func() func()) string {
	if idle != nil {
		defer idle()()
	}
	s := find(key{f.Node, f.Mark(), f.Size(), f.MTime.UnixNano(), fmt.Sprintf("%T%d", h, h.Size())}, h)
	buf := make([]byte, 256<<10)
	for n := int64(0); ctx.Err() == nil; n += piece {
		if x := s.more(ctx, f, n, buf); x != "" {
			return x
		}
	}
	return ""
}

// more reckons a piece of the sum, for whoever has read n bytes of the file.
func (s *sum) more(ctx context.Context, f *vfs.File, n int64, buf []byte) string {
	select {
	case s.mu <- struct{}{}:
	case <-ctx.Done():
		return ""
	}
	defer func() { <-s.mu }()
	if s.hex != "" || n < s.n { // done before, or by somebody else meanwhile
		return s.hex
	}
	took, _ := Turn(ctx, func() {
		for end := min(s.n+piece, f.Size()); s.n < end; {
			k, _ := f.ReadAt(buf[:min(int64(len(buf)), end-s.n)], s.n)
			if k <= 0 {
				break
			}
			_, _ = s.h.Write(buf[:k])
			s.n += int64(k)
		}
	}, s.took > long)
	if s.took += took; s.n >= f.Size() {
		s.hex, s.h = hex.EncodeToString(s.h.Sum(nil)), nil
	}
	return s.hex
}
