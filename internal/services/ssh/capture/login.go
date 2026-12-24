package capture

import (
	"io"
	"net/netip"
	"sync"

	"github.com/the-it-dept/honeypot/internal/svc"
)

// Refusals turns away the first few credentials from each source, for bots that distrust a machine that takes anything.
type Refusals struct {
	First int
	mu    sync.Mutex
	m     map[netip.Prefix]int
}

// Refuse counts a credential, and reports whether it is one to refuse.
func (r *Refusals) Refuse(a netip.Addr) bool {
	if r.First <= 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil || len(r.m) >= 50_000 {
		r.m = map[netip.Prefix]int{}
	}
	k := svc.Source(a)
	if r.m[k] >= r.First {
		return false
	}
	r.m[k]++
	return true
}

// Record passes a terminal through the recorder, if there is one. Close the recording when the terminal ends.
func Record(d svc.Deps, sess *svc.Session, cols, rows int, in io.Reader, out io.Writer) (io.Reader, io.Writer, svc.Recording) {
	if d.Recorder == nil {
		return in, out, silent{}
	}
	rec := d.Recorder.Start(sess.ID, cols, rows)
	return recordIn{in, rec}, recordOut{out, rec}, rec
}

type silent struct{}

func (silent) Output([]byte)   {}
func (silent) Input([]byte)    {}
func (silent) Resize(_, _ int) {}
func (silent) Close()          {}

type recordIn struct {
	r   io.Reader
	rec svc.Recording
}

func (r recordIn) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.rec.Input(p[:n])
	}
	return n, err
}

type recordOut struct {
	w   io.Writer
	rec svc.Recording
}

func (r recordOut) Write(p []byte) (int, error) {
	r.rec.Output(p)
	return r.w.Write(p)
}
