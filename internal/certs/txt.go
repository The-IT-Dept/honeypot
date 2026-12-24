package certs

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

// TXT holds the DNS-01 challenge records that the DNS service answers with. It is the whole of the "DNS provider":
// the zones are the honeypot's own, so nobody else has to be told.
type TXT struct {
	mu sync.Mutex
	m  map[string][]record // by lower-case name without the last dot
}

type record struct {
	value string
	until time.Time
}

const maxNames = 64

func txtName(n string) string { return strings.ToLower(strings.TrimSuffix(n, ".")) }

// Add puts a record at name for an hour. Several may share a name: a wildcard and its zone are checked under the same.
func (t *TXT) Add(name, value string) {
	name = txtName(name)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	for n, l := range t.m {
		if now.After(l[len(l)-1].until) {
			delete(t.m, n)
		}
	}
	if t.m == nil {
		t.m = map[string][]record{}
	}
	if l := t.m[name]; len(l) < 8 && (len(l) > 0 || len(t.m) < maxNames) {
		t.m[name] = append(l, record{value, now.Add(time.Hour)})
	}
}

// Remove takes one record away.
func (t *TXT) Remove(name, value string) {
	name = txtName(name)
	t.mu.Lock()
	defer t.mu.Unlock()
	var left []record
	for _, r := range t.m[name] {
		if r.value != value {
			left = append(left, r)
		}
	}
	if t.m[name] = left; left == nil {
		delete(t.m, name)
	}
}

// Lookup returns the records at name.
func (t *TXT) Lookup(name string) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	for _, r := range t.m[txtName(name)] {
		out = append(out, r.value)
	}
	return out
}

// Present implements acmez.Solver.
func (t *TXT) Present(_ context.Context, c acme.Challenge) error {
	t.Add(c.DNS01TXTRecordName(), c.DNS01KeyAuthorization())
	return nil
}

// CleanUp implements acmez.Solver.
func (t *TXT) CleanUp(_ context.Context, c acme.Challenge) error {
	t.Remove(c.DNS01TXTRecordName(), c.DNS01KeyAuthorization())
	return nil
}
