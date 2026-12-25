package core

import (
	"context"
	"hash"
	"io"
	"time"

	"github.com/the-it-dept/honeypot/internal/longsum"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const sumRate = 1.1e9 // bytes that sha256sum and its like take in a second, at the most

// longSum is the sum of all that is left of r, if that is a big file from its beginning.
func longSum(ctx context.Context, p *shell.Proc, r io.Reader, h hash.Hash) (string, bool) {
	d, ok := bigFile(r)
	if !ok {
		if d, ok = redirected(ctx, p, r); !ok {
			return "", false
		}
	}
	if d.at != 0 || d.end != d.f.Size() {
		return "", false
	}
	d.at = d.end
	return sumFile(ctx, p, d.f, h, sumRate), true
}

// sumFile is the sum of all of f, which takes at least as long as reading it at rate.
func sumFile(ctx context.Context, p *shell.Proc, f *vfs.File, h hash.Hash, rate float64) string {
	begun := time.Now()
	s := longsum.Of(ctx, f, h, func() func() { return shell.Idle(ctx) })
	if left := time.Duration(float64(f.Size())/rate*float64(time.Second)) - time.Since(begun); s != "" && left > 0 {
		rested(ctx, p, left)
	}
	return s
}

// redirected is the big file that a program has from < at its beginning.
func redirected(ctx context.Context, p *shell.Proc, r io.Reader) (*diskFile, bool) {
	s, ok := r.(io.Seeker)
	i, isFile := stdinFile(p)
	if !ok || !isFile || r != p.Stdin || !i.Mode.IsRegular() || i.Len() <= tooBig {
		return nil, false
	}
	if at, err := s.Seek(0, io.SeekCurrent); err != nil || at != 0 {
		return nil, false
	}
	f, err := p.FS.Open(i.Path)
	if err != nil {
		return nil, false
	}
	_, _ = s.Seek(0, io.SeekEnd)
	return onDisk(ctx, p, f), true
}
