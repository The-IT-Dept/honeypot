package fingerprint

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/svc"
)

const crowd = 20

// crowdOf are twenty installs of any age, from three hours to most of a year.
func crowdOf(t *testing.T) []svc.Deps {
	var all []svc.Deps
	for i := range crowd {
		all = append(all, install(t, fmt.Sprint("of the crowd ", i), "", time.Duration(3+i*i*17)*time.Hour))
	}
	return all
}

// field is the name of what follows it, in JSON, among headers or in the text of metrics: a product has its own.
var field = regexp.MustCompile(`^(\.[^=]*=|[A-Z][A-Za-z-]+: |[a-z]+(_[a-z]+)+:|[A-Za-z0-9_:]+(\{.*\})? [^ ]+$)`)

const gram = 24 // bytes of text that no two authors write alike by accident

// TestTheCrowdSharesNoText looks inside the strings: a sentence with a number in it that differs is still a sentence to
// search for, and so is one that all but a few have.
func TestTheCrowdSharesNoText(t *testing.T) {
	all, known := crowdOf(t), real(t)
	var wg sync.WaitGroup
	busy := make(chan struct{}, 48) // most of the time they wait for an answer to end
	for _, name := range svc.Names() {
		wg.Go(func() {
			every := make([]map[string]bool, crowd)
			var each sync.WaitGroup
			for i, d := range all {
				each.Go(func() {
					busy <- struct{}{}
					defer func() { <-busy }()
					every[i] = said(t, name, d)
				})
			}
			each.Wait()
			in := map[string]int{}
			var one []string // of an install, to put what was found back together
			for _, strs := range every {
				mine := map[string]bool{}
				for s := range strs {
					if known(name, s) {
						continue
					}
					s = s[len(field.FindString(s)):]
					one = append(one, s)
					for i := 0; i+gram <= len(s); i++ {
						mine[s[i:i+gram]] = true
					}
				}
				for g := range mine {
					in[g]++
				}
			}
			found := map[string]bool{}
			for _, s := range one {
				for i := 0; i+gram <= len(s); i++ {
					from := i
					for i+gram <= len(s) && in[s[i:i+gram]] >= crowd*9/10 {
						i++
					}
					if i > from {
						if text := s[from : i+gram-1]; !known(name, text) {
							found[text] = true
						}
					}
				}
			}
			for _, s := range slices.Sorted(maps.Keys(found)) {
				if !slices.ContainsFunc(slices.Collect(maps.Keys(found)), func(x string) bool { return x != s && strings.Contains(x, s) }) {
					t.Errorf("%s: nearly every install says %.300q", name, s)
				}
			}
		})
	}
	wg.Wait()
}
