package svc

import (
	"bytes"
	"io"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Memory keeps what visitors leave behind in the services from one run of the honeypot to the next, so that a restart
// does not undo it. A kind is a service's name for its own state and a source is shell.HomeKey. What Load returns was
// written by an attacker, in effect, and is to be read as such.
type Memory interface {
	Load(kind, source string) []byte // nil if there is nothing
	Save(kind, source string, b []byte)
	// OnSave has save called every few minutes and at the end, to Save what has changed.
	OnSave(save func())
}

// Files is a Memory that takes what is large piece by piece: see vfs.Drawer, which Shelf makes of any Memory.
type Files interface {
	Memory
	Write(kind, source string, put func(io.Writer) error) (kept bool)
	Read(kind, source string) io.ReadCloser
}

// Shelf is the part of a Memory with one kind of state: what vfs.Homes keeps its overlays in.
type Shelf struct {
	Memory Memory
	Kind   string
}

// Load implements vfs.Keeper.
func (s Shelf) Load(key string) []byte { return s.Memory.Load(s.Kind, key) }

// Save implements vfs.Keeper.
func (s Shelf) Save(key string, b []byte) { s.Memory.Save(s.Kind, key, b) }

// Write implements vfs.Drawer.
func (s Shelf) Write(key string, put func(io.Writer) error) bool {
	if f, ok := s.Memory.(Files); ok {
		return f.Write(s.Kind, key, put)
	}
	var b bytes.Buffer
	if put(&b) != nil {
		return false
	}
	s.Memory.Save(s.Kind, key, b.Bytes())
	return true
}

// Read implements vfs.Drawer.
func (s Shelf) Read(key string) io.ReadCloser {
	if f, ok := s.Memory.(Files); ok {
		return f.Read(s.Kind, key)
	}
	if b := s.Memory.Load(s.Kind, key); len(b) > 0 {
		return io.NopCloser(bytes.NewReader(b))
	}
	return nil
}

// Has reports whether there is anything under a key, without reading all of it.
func (s Shelf) Has(key string) bool {
	r := s.Read(key)
	if r == nil {
		return false
	}
	defer func() { _ = r.Close() }()
	n, _ := io.ReadFull(r, make([]byte, 1))
	return n > 0
}

// Remember has the files that visitors see on a machine of that kind kept in m, which may be nil.
func Remember(m Memory, kind string, homes *vfs.Homes) {
	if m != nil {
		homes.Keep(Shelf{m, kind})
		m.OnSave(homes.Save)
	}
}
