// Package embedded makes the pretend shell look like the one in a small device: other files, another prompt and
// BusyBox's or Android's wording, over the same engine.
package embedded

import (
	"bytes"
	"context"
	"io"
	"maps"
	"regexp"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Device is a kind of machine.
type Device struct {
	Machine *identity.Machine
	Tree    *vfs.Tree
	User    string            // who everybody is
	Banner  string            // before the first prompt
	Env     map[string]string // PS1 is the prompt
	Prelude string            // functions that answer where the engine's own commands would show the server
	Wording func(line []byte) []byte
	Mangled []string // how a line begins that Wording may change

	once  sync.Once
	homes *vfs.Homes
}

// Deps is d with the device in place of the server. Use it for everything about the session.
func (v *Device) Deps(d svc.Deps) svc.Deps {
	v.once.Do(func() { v.homes = vfs.NewHomes(v.Tree, 256) })
	d.Machine, d.Homes = v.Machine, v.homes
	return d
}

// Shell is one login on a device.
type Shell struct {
	*shell.Shell
	v     *Device
	out   io.Writer
	ready bool
}

// New opens a shell. o.Deps must come from Device.Deps; o.User and o.Env are the device's.
func (v *Device) New(o shell.Options) *Shell {
	s := &Shell{v: v, out: o.Stdout}
	o.User = v.User
	env := maps.Clone(o.Env)
	if env == nil {
		env = map[string]string{}
	}
	maps.Copy(env, v.Env)
	o.Env = env
	o.Stdout = &filter{w: o.Stdout, v: v}
	if o.TTY {
		o.Stderr = o.Stdout
	} else {
		o.Stderr = &filter{w: o.Stderr, v: v}
	}
	log := o.OnCommand
	o.OnCommand = func(e *event.Event) bool { return s.ready && (log == nil || log(e)) }
	s.Shell = shell.New(o)
	return s
}

// nested keeps the prelude's functions in the shells that people start inside this one.
const nested = `sh() {
  case "$1" in
  "") ;;
  -c) shift; ( eval "$1" ) ;;
  -*) command sh "$@" ;;
  *) ( . "$@" ) ;;
  esac
}
`

func (s *Shell) prepare(ctx context.Context) {
	if !s.ready {
		s.Shell.Run(ctx, nested+s.v.Prelude)
		s.ready = true
	}
}

// Run evaluates a command line.
func (s *Shell) Run(ctx context.Context, src string) int {
	s.prepare(ctx)
	return s.Shell.Run(ctx, src)
}

// Interactive shows the banner and a prompt.
func (s *Shell) Interactive(ctx context.Context) int {
	s.prepare(ctx)
	_, _ = io.WriteString(s.out, s.v.Banner)
	return s.Shell.Interactive(ctx)
}

// filter rewrites whole lines that begin in a certain way. Everything else goes straight through.
type filter struct {
	w    io.Writer
	v    *Device
	mu   sync.Mutex
	mid  bool // in a line already let through
	held []byte
}

const maxHeld = 1 << 10

// unbracket takes out bracketed paste, which bash turns on around its prompt and small shells do not know.
var unbracket = strings.NewReplacer("\x1b[?2004h", "", "\x1b[?2004l\r\n", "\r\n", "\x1b[?2004l\r", "")

func (f *filter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []byte
	rest := p
	if bytes.Contains(p, []byte("\x1b[?2004")) {
		rest = []byte(unbracket.Replace(string(p)))
	}
	for len(rest) > 0 {
		n := bytes.IndexByte(rest, '\n') + 1
		if f.mid {
			if n == 0 {
				n = len(rest)
			} else {
				f.mid = false
			}
			out = append(out, rest[:n]...)
			rest = rest[n:]
			continue
		}
		whole := n > 0
		if !whole {
			n = len(rest)
		}
		f.held = append(f.held, rest[:n]...)
		rest = rest[n:]
		switch {
		case !f.candidate() || len(f.held) > maxHeld:
			out = append(out, f.held...)
			f.mid = !whole
		case whole:
			end := len(bytes.TrimRight(f.held, "\r\n"))
			out = append(append(out, f.v.Wording(f.held[:end])...), f.held[end:]...)
		default:
			continue
		}
		f.held = f.held[:0]
	}
	if len(out) > 0 {
		if _, err := f.w.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// candidate reports whether the line may still be one to rewrite.
func (f *filter) candidate() bool {
	for _, m := range f.v.Mangled {
		if n := min(len(m), len(f.held)); string(f.held[:n]) == m[:n] {
			return true
		}
	}
	return false
}

var busyBox = regexp.MustCompile(`^BusyBox v[^)]*\)`)

// Disguise puts another BusyBox and processor in a line that names the server's. A program that starts a shell of its
// own has none of the prelude's functions, so uname there gives the real answer.
func Disguise(l []byte, version, arch string) ([]byte, bool) {
	switch {
	case bytes.HasPrefix(l, []byte("BusyBox v")):
		return busyBox.ReplaceAllLiteral(l, []byte(version)), true
	case string(l) == "x86_64":
		return []byte(arch), true
	case bytes.HasPrefix(l, []byte("Linux ")) && bytes.HasSuffix(l, []byte(" x86_64 GNU/Linux")):
		l = bytes.TrimSuffix(l, []byte(" GNU/Linux"))
		for bytes.HasSuffix(l, []byte(" x86_64")) {
			l = bytes.TrimSuffix(l, []byte(" x86_64"))
		}
		return append(bytes.Clone(l), " "+arch+" GNU/Linux"...), true
	}
	return l, false
}

// ELF is a harmless file with the header of a 32-bit little-endian ARM program, which is what loaders look at to choose
// what to send.
func ELF(m *identity.Machine, name string, size int) []byte {
	b := make([]byte, max(size, 256))
	r := m.Seed.Rand("elf32/" + name)
	for i := 256; i < len(b); i++ {
		b[i] = byte(r.Uint32())
	}
	le := func(at int, v uint32) {
		b[at], b[at+1], b[at+2], b[at+3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
	}
	copy(b, "\x7fELF\x01\x01\x01")
	le(16, 2|40<<16)     // an executable, for ARM
	le(20, 1)            // version
	le(24, 0x8190)       // entry
	le(28, 52)           // program headers
	le(36, 0x05000200)   // EABI 5, soft float
	le(40, 52|32<<16)    // header sizes
	le(44, 1|40<<16)     // one program header
	le(52, 1)            // loaded
	le(60, 0x8000)       // virtual and physical address
	le(64, 0x8000)       //
	le(68, uint32(size)) //nolint:gosec // a constant
	le(72, uint32(size)) //nolint:gosec // a constant
	le(76, 5)            // read and execute
	le(80, 0x8000)
	return b
}
