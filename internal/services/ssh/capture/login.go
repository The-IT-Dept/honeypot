package capture

import (
	"io"

	"github.com/the-it-dept/honeypot/internal/svc"
)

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
