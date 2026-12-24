package ssh

import (
	"math/bits"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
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
	name := l.user.Name[strings.LastIndex(l.user.Name, `\`)+1:]
	name = strings.Trim(strings.Map(func(r rune) rune {
		if r < ' ' || strings.ContainsRune(`/\:*?"<>|`, r) {
			return -1
		}
		return r
	}, name), ". ")
	if name == "" || len(name) > 64 || strings.EqualFold(name, "administrator") {
		name = "Administrator"
	}
	f := l.s.windowsHomes().For(shell.HomeKey(l.sess.Src.Addr())).As(0, 0)
	home := "/C:/Users/" + name
	for _, d := range []string{"", "/Desktop", "/Documents", "/Downloads"} {
		_ = f.MkdirAll(home+d, 0o755)
	}
	return &files{l, f, home}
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
	return vfs.Abs(f.home, p)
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

// windows holds the Windows persona's disk, for each file system set it is needed with. The shell of that persona keeps
// its own.
type windows struct {
	once  sync.Once
	homes *vfs.Homes
}

func (s *service) windowsHomes() *vfs.Homes {
	s.win.once.Do(func() { s.win.homes = vfs.NewHomes(windowsTree(s.d.Machine), 64) })
	return s.win.homes
}

func windowsTree(m *identity.Machine) *vfs.Tree {
	at := m.Installed
	t := vfs.NewTree(at)
	for i, d := range []string{"PerfLogs", "Program Files", "Program Files/OpenSSH", "Program Files/Common Files", "Program Files/Windows Defender",
		"Program Files (x86)", "Program Files (x86)/Microsoft", "ProgramData", "ProgramData/ssh", "Users", "Users/Administrator", "Users/Public",
		"Users/Public/Documents", "Users/Public/Downloads", "Windows", "Windows/System32", "Windows/SysWOW64", "Windows/Temp", "Windows/Tasks", "inetpub", "inetpub/wwwroot"} {
		t.Dir("/C:/"+d, 0o755, at.Add(time.Duration(i)*time.Second))
	}
	t.File("/C:/Windows/win.ini", 0o644, at, "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n")
	t.File("/C:/Windows/System32/drivers/etc/hosts", 0o644, at, "# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\r\n#\r\n#\t127.0.0.1       localhost\r\n#\t::1             localhost\r\n")
	return t.Freeze()
}
