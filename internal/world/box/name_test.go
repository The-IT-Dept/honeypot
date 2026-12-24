package box

import (
	"regexp"
	"strconv"
	"testing"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// Two containers without a name never quarrel about one.
func TestNamesAreFree(t *testing.T) {
	have := map[string]bool{}
	shape := regexp.MustCompile(`^[a-z]+_[a-z]+[0-9]?$`)
	for i := range 3000 {
		n := NewName(identity.Seed("names"), strconv.Itoa(i), func(s string) bool { return have[s] })
		if have[n] || !shape.MatchString(n) {
			t.Fatalf("container %d is called %q", i, n)
		}
		have[n] = true
	}
	if n := NewName(identity.Seed("names"), "0123", func(string) bool { return true }); n != "0123" {
		t.Error(n)
	}
}
