package sys

import (
	"context"
	"io"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/loot"
	"github.com/the-it-dept/honeypot/internal/pace"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Files that a visitor's own command sends to a server of theirs. Not a byte of them leaves: the command waits for as
// long as the bytes would have taken, and the log has which file it was and where it was to go.

// sending is what a request has of files. more counts those bytes of its body that nobody has made.
type sending struct {
	files []*vfs.File
	more  int64
	whole bool // it goes to somebody here who reads all of it: then more of it is held
}

// most is how much of a body is held.
func (s *sending) most() int { return pick(s.whole, maxSent, maxPost) }

// attach reads a file for the body of a request: the first of it, and how much there is after that.
func (s *sending) attach(p *shell.Proc, name string) (string, error) {
	f, err := p.FS.Open(p.Path(name))
	if err != nil {
		return "", err
	}
	if !f.Mode.IsRegular() {
		b, err := p.FS.ReadFile(p.Path(name))
		return string(b[:min(len(b), s.most())]), err
	}
	var b strings.Builder
	most := min(f.Size(), int64(s.most()))
	b.Grow(int(most))
	n, _ := io.Copy(&b, io.NewSectionReader(f, 0, most))
	if len(s.files) < 16 {
		s.files = append(s.files, f)
	}
	s.more += f.Size() - n
	return b.String(), nil
}

// here is the request as it is sent to a server that is there, which gets no more than what is held.
func (r request) here() request {
	if r.more > 0 {
		r.lines = slices.Clone(r.lines)
		for i, l := range r.lines {
			if strings.HasPrefix(strings.ToLower(l), "content-length:") {
				r.lines[i] = "Content-Length: " + strconv.Itoa(len(r.body))
			}
		}
	}
	return r
}

// length is that of the body, as the client counts it.
func (r request) length() int { return len(r.body) + int(r.more) }

// sendOff lets a request with files in it seem to go to a server of theirs. tick is told once a second how far it is.
// It reports whether nobody has stopped it.
func sendOff(ctx context.Context, p *shell.Proc, r request) bool {
	all, done, start := int64(r.length()), int64(0), p.Now()
	seed := p.Deps.Machine.Seed.Rand("uplink/" + r.host).Uint64()
	for done < all && ctx.Err() == nil {
		each := pace.Defaults.Seems(done, seed, p.Now())
		n := min(all-done, each)
		d := time.Duration(float64(n) / float64(each) * float64(time.Second))
		if shell.Carries(ctx, n); !p.Sleep(ctx, d) {
			break
		}
		if done += n; r.tick != nil && done < all {
			r.tick(done, all, p.Now().Sub(start))
		}
	}
	for _, f := range r.files {
		e := event.Event{Kind: event.FileSent, File: f.Path, Size: f.Size(), Host: r.host, URL: loot.Masked(r.raw), Duration: p.Now().Sub(start).Seconds(),
			Data: map[string]any{"tool": self(p), "sent": min(done, f.Size()), "outcome": "it only seemed to go"}}
		record(p, e)
	}
	return done >= all
}

// unsent records the files that a command was to bring to a machine of theirs that nobody reached: what it would have
// taken away is as good to know as if it had. Of a directory it is what lies in it.
func unsent(p *shell.Proc, tool, host string, files ...string) {
	if a, ok := lookup(p, host); ok && (locate(p, a) == here || locate(p, a) == neighbour || world.Neighbour(p.Deps.Machine, a) != nil) {
		return
	}
	var names []string
	var data [][]byte
	var size int64
	left := maxPost
	var add func(name string, deep int)
	add = func(name string, deep int) {
		i, err := p.FS.Stat(name)
		if err != nil || len(names) == 16 {
			return
		}
		if i.Mode.IsDir() && deep > 0 {
			l, _ := p.FS.ReadDir(name)
			for _, x := range l[:min(len(l), 64)] {
				if !x.Mode.IsDir() || deep > 1 {
					add(path.Join(name, x.Name), deep-1)
				}
			}
			return
		}
		f, err := p.FS.Open(name)
		if err != nil || !i.Mode.IsRegular() {
			return
		}
		b, _ := io.ReadAll(io.NewSectionReader(f, 0, min(f.Size(), int64(left))))
		left -= len(b)
		names, data, size = append(names, name), append(data, b), size+f.Size()
	}
	for _, name := range files[:min(len(files), 16)] {
		add(p.Path(strings.TrimRight(name, "/")), 3)
	}
	if len(names) > 0 {
		outing(p, tool, size).Kept(host, tool, names, data)
	}
}

// thanks is what a server says to a file that it takes, where all that is known of it is its answer to a request without
// one.
func thanks(method string, a reply) reply {
	switch a.code {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented, http.StatusBadRequest, http.StatusLengthRequired:
		a.code = pick(method == http.MethodPut, http.StatusCreated, http.StatusOK)
		a.body, a.size, a.sized = nil, 0, true
	}
	return a
}
