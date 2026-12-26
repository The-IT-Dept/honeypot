// Package world furnishes the pretend Linux machine: its files, its processes and its hardware. Everything comes from
// the Machine and telemetry, and everything that describes the machine (commands, services) should ask this package, so
// that no two answers disagree.
package world

import (
	"net/netip"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

type builder struct {
	t    *vfs.Tree
	m    *identity.Machine
	unit map[int]string // PID to systemd unit
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// Build returns the frozen base file system for m. Every command must be registered before it is called, because each
// gets a program file.
func Build(m *identity.Machine, now time.Time) *vfs.Tree {
	b := &builder{t: vfs.NewTree(m.Installed), m: m, unit: map[int]string{}}
	for _, u := range Services(m, nil) {
		b.unit[u.PID] = u.Name
	}
	b.layout()
	b.etc()
	b.packages()
	b.binaries()
	b.proc(now)
	b.sys()
	b.dev()
	b.logs()
	if Clustered(m) {
		b.podFiles()
	}
	b.homes()
	if m.Role == "" { // the only one that has coins
		b.wallets()
		b.nodeWallets()
	}
	b.jenkins(now) // the table's own files give way to these
	if m.Serves() {
		b.server()
	} else {
		b.t.Drop("/usr/bin/gitlab-ctl")
		if m.Role == "gpu" {
			b.idleHomes()
		}
	}
	b.daemonFiles()
	if m.Role == "git" {
		b.omnibus()
	}
	if m.Role == "storage" {
		b.exports(now)
	} else if !m.Serves() {
		b.raid()
	}
	b.restarts()
	b.papers()
	b.asks()
	b.dates()
	t := b.t.Freeze()
	b.t = nil // what is made when read has b, and may outlive the tree: see vfs.Homes.Lie
	return t
}
