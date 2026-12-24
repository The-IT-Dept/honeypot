package svc

import "github.com/the-it-dept/honeypot/internal/vfs"

// Memory keeps what visitors leave behind in the services from one run of the honeypot to the next, so that a restart
// does not undo it. A kind is a service's name for its own state and a source is shell.HomeKey. What Load returns was
// written by an attacker, in effect, and is to be read as such.
type Memory interface {
	Load(kind, source string) []byte // nil if there is nothing
	Save(kind, source string, b []byte)
	// OnSave has save called every few minutes and at the end, to Save what has changed.
	OnSave(save func())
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

// Remember has the files that visitors see on a machine of that kind kept in m, which may be nil.
func Remember(m Memory, kind string, homes *vfs.Homes) {
	if m != nil {
		homes.Keep(Shelf{m, kind})
		m.OnSave(homes.Save)
	}
}
