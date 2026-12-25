package shell

import (
	"context"
	"path"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/taken"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// What the programs of a line read of files may go to the client: by cat or dd, or through gzip, tar and base64. taking
// puts the two together, for the record of what was carried off, and so that a line which does no more than send a file
// has as long and as much as that takes. The pace of what goes out is what makes that cheap.
type taking struct {
	carried atomic.Int64 // bytes of files that have gone to the client
	mu      sync.Mutex
	read    []taken.Part // what has been read and is not known to have gone, oldest first
	credit  int64        // bytes that have gone out and stand for something in read
}

const (
	maxTaking  = 32      // pieces that are remembered
	maxPending = 4 << 20 // bytes of a big file on their way through a line
	bigFactor  = 1.4     // how much smaller weights may become, or
	textFactor = 12.0    // a dump: what goes out stands for at most so much of what was read
	secret     = 4       // and a small file, whose sum must not be taken for it

	stepEach = 1 << 10              // of what is carried: a step more for the line
	workEach = 50 * time.Nanosecond // the time more for it to run
	goneWait = 256 << 10            // bytes that programs may write to a client that has gone
)

// Reads notes that the program of ctx has read a piece of a file.
func Reads(ctx context.Context, f *vfs.File, off, n int64) {
	fr, ok := frameOf(ctx)
	if !ok || n <= 0 || fr.b == nil {
		return
	}
	fr.b.reads(fr.proc, f, off, n)
}

// Carried is how much of the files that its line has read has gone to the client.
func Carried(ctx context.Context) int64 {
	if f, ok := frameOf(ctx); ok && f.b != nil {
		return f.b.taking.carried.Load()
	}
	return 0
}

// Carries is for a program that sends files by a protocol of its own, and tells Session.Sends of them itself: its line
// may run for as long as that takes.
func Carries(ctx context.Context, n int64) {
	if f, ok := frameOf(ctx); ok && f.b != nil {
		f.b.taking.carried.Add(n)
		f.b.lim.paid.Add(n)
	}
}

func (b *quota) reads(p *process, f *vfs.File, off, n int64) {
	if f.Node == nil || !f.Mode.IsRegular() || f.Size() < 1<<20 && !taken.Precious(f.Path) || vfs.Mount(f.Path) == "/proc" {
		return
	}
	t := &b.taking
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.read) == 0 {
		t.credit = 0
	}
	if k := len(t.read) - 1; k >= 0 {
		if l := &t.read[k]; l.Path == f.Path && l.Off+l.N == off {
			l.N += n
			if over := l.N - maxPending; over > 0 { // most of it went somewhere else
				l.Off, l.N = l.Off+over, maxPending
			}
			return
		}
	}
	how := ""
	if p != nil {
		p.mu.Lock()
		how = path.Base(p.about.name)
		p.mu.Unlock()
	}
	if len(t.read) >= maxTaking {
		t.read = append(t.read[:0], t.read[1:]...)
	}
	t.read = append(t.read, taken.Part{Path: f.Path, Size: f.Size(), Off: off, N: n, How: how, Mark: f.Mark()})
}

// went notes n bytes on their way to the client, and returns the pieces of files that they are taken to be.
func (t *taking) went(n int64) (out []taken.Part) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.read) == 0 {
		return nil
	}
	t.credit += n
	for len(t.read) > 0 {
		l := &t.read[0]
		factor := bigFactor
		switch {
		case l.Size < 1<<20:
			factor = secret
		case l.Mark == 0:
			factor = textFactor
		}
		worth := min(int64(float64(t.credit)*factor), l.N)
		if l.N == n { // it went as it was
			worth = n
		}
		if worth < min(l.N, 4<<10) {
			break
		}
		t.credit = max(0, t.credit-int64(float64(worth)/factor))
		if worth == l.N && worth >= n && len(t.read) == 1 {
			t.credit = 0
		}
		x := *l
		x.N = worth
		out = append(out, x)
		if l.Off, l.N = l.Off+worth, l.N-worth; l.N > 0 {
			break
		}
		t.read = append(t.read[:0], t.read[1:]...)
	}
	for _, x := range out {
		t.carried.Add(x.N)
	}
	return out
}

// earned is how much longer than others the line may run, for what it has carried.
func (t *taking) earned() time.Duration { return time.Duration(t.carried.Load()) * workEach }
