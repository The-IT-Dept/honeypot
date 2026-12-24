package capture

import (
	"bytes"
	"io"
	"sync"

	"github.com/the-it-dept/honeypot/internal/svc"
)

// maxExec is how much is kept of what one command without a terminal printed.
const maxExec = 64 << 10

// Exec passes on what a command without a terminal prints, and records it as if it had been typed at one, so that what
// an attacker was shown can be read later. A command that prints nothing leaves no recording: the event says it all.
// Call end when the command has ended. The command is empty for a shell that reads its input.
func Exec(d svc.Deps, sess *svc.Session, command string, out, errs io.Writer) (_, _ io.Writer, end func()) {
	if d.Recorder == nil {
		return out, errs, func() {}
	}
	f := &film{left: maxExec, start: func() svc.Recording {
		rec := d.Recorder.Start(sess.ID, 160, 50) // there is no size, and a wide one breaks few lines
		if command != "" {
			rec.Output(lines([]byte("$ "+command[:min(len(command), maxExec)]+"\n"), 0))
		}
		return rec
	}}
	return shown{out, f}, shown{errs, f}, f.end
}

// film is a recording that begins with the first output, and ends early when there is too much.
type film struct {
	start func() svc.Recording

	mu   sync.Mutex
	rec  svc.Recording // nil until something is printed
	over bool
	left int
	last byte
}

func (f *film) print(p []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(p) == 0 || f.over || f.left == 0 {
		return
	}
	if f.rec == nil {
		f.rec = f.start()
	}
	n := min(len(p), f.left)
	f.rec.Output(lines(p[:n], f.last))
	f.last = p[n-1]
	if f.left -= n; f.left == 0 {
		f.rec.Output([]byte("\r\n[the rest was not recorded]\r\n"))
	}
}

func (f *film) end() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.over = true
	if f.rec != nil {
		f.rec.Close()
	}
}

// lines ends every line with CR LF, as a terminal needs. The byte before p was last.
func lines(p []byte, last byte) []byte {
	var out bytes.Buffer
	for _, b := range p {
		if b == '\n' && last != '\r' {
			out.WriteByte('\r')
		}
		out.WriteByte(b)
		last = b
	}
	return out.Bytes()
}

type shown struct {
	io.Writer
	film *film
}

func (s shown) Write(p []byte) (int, error) {
	s.film.print(p)
	return s.Writer.Write(p)
}
