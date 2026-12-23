// Package world furnishes the pretend Linux machine: its files, its processes and its hardware.
package world

import (
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Build returns the frozen base file system for m. (Placeholder: the world lane replaces this file.)
func Build(m *identity.Machine, now time.Time) *vfs.Tree {
	t := vfs.NewTree(m.Installed)
	t.Dir("/root", 0o700, m.Installed)
	t.Dir("/tmp", 0o777, m.Installed)
	t.File("/etc/passwd", 0o644, m.Installed, "root:x:0:0:root:/root:/bin/bash\n")
	return t.Freeze()
}
