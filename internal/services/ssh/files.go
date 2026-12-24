package ssh

import (
	"errors"
	"io/fs"
	"math/bits"
	"strings"

	"github.com/the-it-dept/honeypot/internal/cmds/core"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

// files is what file transfers see: the source's file system as the user who logged in.
type files struct {
	l    *login
	fs   *vfs.FS
	home string
}

func (l *login) files() *files {
	if !l.windows {
		f := l.s.d.Homes.For(shell.HomeKey(l.sess.Src.Addr())).As(l.user.UID, l.user.GID)
		home := l.user.Home
		if i, err := f.Stat(home); err != nil || !i.Mode.IsDir() {
			home = "/"
		}
		return &files{l, f, home}
	}
	src := l.sess.Src.Addr()
	return &files{l, winshell.Disk(l.s.d, src).As(0, 0), winshell.Home(shell.Options{Deps: l.s.d, Sess: l.sess, User: l.name})}
}

// abs resolves a path from the client. Windows ones may be written "C:\x", "C:/x" or "/C:/x".
func (f *files) abs(p string) string {
	if f.l.windows {
		p = strings.ReplaceAll(p, `\`, "/")
		if q := strings.TrimPrefix(p, "/"); len(q) > 1 && q[1] == ':' {
			p = "/" + strings.ToUpper(q[:1]) + q[1:]
		}
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		p = "." + p[1:]
	}
	p = vfs.Abs(f.home, p)
	if f.l.windows && len(p) > 3 && p[2] == ':' { // names have the case they were made with
		if q, _, err := winshell.NewView(f.l.s.d, f.l.sess.Src.Addr()).Find(p[1:]); err == nil || errors.Is(err, fs.ErrNotExist) {
			return q
		}
	}
	return p
}

// wrote follows a write that succeeded.
func (f *files) wrote(name string) {
	if !f.l.windows {
		core.NotePersistence(&shell.Sys{Deps: f.l.s.d, Sess: f.l.sess, User: f.l.user, FS: f.fs}, name)
	}
}

func (f *files) log(via, command string, status int) {
	f.l.sess.Log(event.Event{Kind: event.Command, User: f.l.name, Command: command, Data: map[string]any{"via": via, "status": status}})
}

// read copies part of a file into p. Files that only claim to be big, like model weights, go on with filler that is the
// same each time.
func read(i vfs.Info, data []byte, p []byte, off int64) int {
	size := max(i.Size, int64(len(data)))
	if off < 0 || off >= size {
		return 0
	}
	p = p[:min(int64(len(p)), size-off)]
	n := 0
	if off < int64(len(data)) {
		n = copy(p, data[off:])
	}
	for ; n < len(p); n++ {
		at := uint64(off) + uint64(n) //nolint:gosec // not negative
		hi, lo := bits.Mul64(at/8+uint64(size), 0x9e3779b97f4a7c15)
		p[n] = byte((hi ^ lo ^ lo>>29) >> (at % 8 * 8))
	}
	return len(p)
}
