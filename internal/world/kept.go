package world

import (
	"slices"
	"sync"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// kept remembers what was made of the last few machines. There is one in a running honeypot, and the few beside it.
type kept[K comparable, V any] struct {
	mu sync.Mutex
	l  []*made[K, V]
}

type made[K comparable, V any] struct {
	k    K
	once sync.Once
	v    V
}

const machinesKept = 8

// of is what make gives for k. Whoever asks for the same meanwhile waits for it, and gets the same one: it is to be read
// only.
func (c *kept[K, V]) of(k K, make func() V) V {
	c.mu.Lock()
	i := slices.IndexFunc(c.l, func(m *made[K, V]) bool { return m.k == k })
	var m *made[K, V]
	if i < 0 {
		if m = (&made[K, V]{k: k}); len(c.l) >= machinesKept {
			c.l = slices.Delete(c.l, 0, 1)
		}
		c.l = append(c.l, m)
	} else {
		m = c.l[i]
	}
	c.mu.Unlock()
	m.once.Do(func() { m.v = make() })
	return m.v
}

// which says which machine it is, for what does not change when a visitor has it start again.
type which struct {
	seed, body, part, model, hostname, domain string
	first, installed                          int64
}

func whichOf(m *identity.Machine) which {
	return which{string(m.Seed), string(m.Body), m.Part, m.Model, m.Hostname, m.Domain, m.First.UnixNano(), m.Installed.UnixNano()}
}

// unrestarted is m as it was before any visitor had it start again.
func unrestarted(m *identity.Machine) *identity.Machine {
	if !m.Again() {
		return m
	}
	c := *m
	c.Boot = m.First
	return &c
}
