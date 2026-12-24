package certs

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Let's Encrypt issues at most 50 certificates a week for a registered domain, and stops an account after five failed
// checks of a name in an hour. Staying at 35 leaves 15 for the zones' own certificates and for what the operator does
// elsewhere, and a name is tried once a day at most.
const (
	maxDaily  = 5
	maxWeekly = 35
	day       = 24 * time.Hour
	week      = 7 * day
	remember  = 100 * day // longer than any certificate lasts
)

// budget says when a certificate for a single name may be asked for. It is on disk, so a restart does not reset it.
type budget struct {
	path  string
	daily int
	now   func() time.Time

	mu sync.Mutex
	s  struct {
		Tries []try     `json:"tries"` // oldest first
		Fails int       `json:"fails"` // in a row
		Hold  time.Time `json:"hold"`  // nothing is asked for before this
	}
}

type try struct {
	Name string    `json:"name"`
	At   time.Time `json:"at"`
	OK   bool      `json:"ok"`
}

func openBudget(path string, daily int, now func() time.Time) (*budget, error) {
	b := &budget{path: path, daily: min(daily, maxDaily), now: now}
	data, err := os.ReadFile(path) //nolint:gosec // in the operator's own directory
	if errors.Is(err, fs.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	return b, json.Unmarshal(data, &b.s)
}

// open reports whether name could be tried now.
func (b *budget) open(name string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.allows(name)
}

func (b *budget) allows(name string) bool {
	now := b.now()
	if now.Before(b.s.Hold) {
		return false
	}
	today, thisWeek := 0, 0
	for _, t := range b.s.Tries {
		switch age := now.Sub(t.At); {
		case age < day:
			if t.Name == name {
				return false
			}
			today++
			fallthrough
		case age < week:
			thisWeek++
		}
	}
	return today < b.daily && thisWeek < maxWeekly
}

// take spends one try on name. It is written down before the certificate authority hears of it: if that fails there is
// no try, so a crash or a full disk cannot make the honeypot ask again and again.
func (b *budget) take(name string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.allows(name) {
		return false
	}
	for len(b.s.Tries) > 0 && b.now().Sub(b.s.Tries[0].At) > remember {
		b.s.Tries = b.s.Tries[1:]
	}
	b.s.Tries = append(b.s.Tries, try{Name: name, At: b.now()})
	return b.save() == nil
}

// done records how the last try for name went. After a failure nothing is tried for an hour, then two, up to a day:
// the names of a zone all succeed or fail for the same reasons.
func (b *budget) done(name string, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := len(b.s.Tries) - 1; i >= 0; i-- {
		if b.s.Tries[i].Name == name {
			b.s.Tries[i].OK = ok
			break
		}
	}
	if ok {
		b.s.Fails, b.s.Hold = 0, time.Time{}
	} else {
		b.s.Hold = b.now().Add(min(time.Hour<<min(b.s.Fails, 5), day))
		b.s.Fails++
	}
	_ = b.save()
}

// names lists what has been issued, without repeats.
func (b *budget) names() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, t := range b.s.Tries {
		if t.OK && !seen[t.Name] {
			seen[t.Name] = true
			out = append(out, t.Name)
		}
	}
	return out
}

func (b *budget) save() error {
	data, err := json.Marshal(b.s)
	if err != nil {
		return err
	}
	return writeFile(b.path, data)
}

// writeFile replaces a file in one step, so a crash leaves the old one or the new one.
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // made with mode 0600
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// issuable reports whether a public certificate could be had for name, and is worth one of the few there are: an
// ordinary host name at most four labels below zone. A name the authority would turn down counts as a failure, so
// anything odd is left out, encoded international names too.
func issuable(name, zone string) bool {
	under, ok := strings.CutSuffix(name, "."+zone)
	if !ok || len(name) > 253 {
		return false
	}
	labels := strings.Split(under, ".")
	if len(labels) > 4 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || len(l) > 3 && l[2:4] == "--" {
			return false
		}
		for i := range len(l) {
			if c := l[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}
