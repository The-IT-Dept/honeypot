package svc

import (
	"cmp"
	"slices"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/taken"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// shown watches what a visitor is sent for the pretend credentials.
type shown struct {
	ledger *bait.Ledger // nil: nobody does

	mu    sync.Mutex
	tap   bait.Tap
	doing string   // what the visitor asked for last
	on    string   // the machine that he asked for it on, for a login that he made from here
	had   []string // names of those it has been shown
}

// Doing says what the visitor has asked for, in a word or two: a path, a command. What it is sent from now on is the
// answer to that.
func (s *Session) Doing(what string) {
	what = event.Cut(what, 300)
	for x, on := s, ""; x != nil; x, on = x.opener, cmp.Or(on, x.place.Machine) { // what a login on another machine says goes out by this one
		x.shown.mu.Lock()
		x.shown.doing, x.shown.on = what, on
		if x.shown.ledger != nil {
			x.shown.tap.Next()
		}
		x.shown.mu.Unlock()
		if !x.shell.Load() {
			break
		}
	}
}

// running is what Doing was told last.
func (s *Session) running() string {
	s.shown.mu.Lock()
	defer s.shown.mu.Unlock()
	return s.shown.doing
}

// Types is told what the visitor types, before it does anything: a line for the shell, a password for a program.
func (s *Session) Types(text string) {
	for ; s != nil; s = cmp.Or(s.up, s.opener) {
		s.shown.ledger.Said(text, s.Src.Addr())
	}
}

// Sent is told what the visitor is sent, in the clear. A Conn does that by itself; a service that encrypts or packs what
// it sends calls it with the text.
func (s *Session) Sent(p []byte) {
	if s.shown.ledger == nil || len(p) == 0 {
		return
	}
	s.shown.mu.Lock()
	found := slices.DeleteFunc(s.shown.tap.See(s.shown.ledger, p), func(n string) bool { return slices.Contains(s.shown.had, n) })
	s.shown.had = append(s.shown.had, found...)
	where, on := s.shown.doing, s.shown.on
	s.shown.mu.Unlock()
	if len(found) == 0 {
		return
	}
	now := time.Now().UTC()
	s.shown.ledger.Took(found, bait.Taking{From: s.Src.Addr(), Session: s.ID, Service: s.Service, Where: where, At: now})
	s.Log(event.Event{Time: now, Kind: event.BaitTaken, Machine: on, Data: map[string]any{"baits": found, "where": where}})
}

// SentPacked is Sent for a packed file, whose text the visitor has once it is unpacked.
func (s *Session) SentPacked(b []byte) {
	if s.shown.ledger != nil {
		s.Sent(bait.Unpack(b))
	}
}

// Sends is Took for n bytes of a file on a disk.
func (s *Session) Sends(f *vfs.File, off, n int64, how string) {
	s.Took(taken.Part{Path: f.Path, Size: f.Size(), Off: off, N: n, How: how, Mark: f.Mark(), Own: f.Own()})
}

// Took is told of each piece of a file that the visitor is sent, by whatever way: see package taken.
func (s *Session) Took(p taken.Part) {
	if s == nil || p.N <= 0 {
		return
	}
	if p.Moves() {
		s.Moving()
	}
	s.mu.Lock()
	persona := s.persona
	s.mu.Unlock()
	at := event.Event{Session: s.ID, Service: s.Service, Machine: s.place.Machine, Persona: persona, SrcIP: s.Src.Addr(), SrcPort: s.Src.Port(), DstPort: s.DstPort}
	if e, ok := s.taken.Took(at, p); ok {
		s.Log(e)
	}
}
