package world

import (
	"net/netip"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// TestFilesAreListedOnce is for the programs of the cloud, each of which asks for the buckets.
func TestFilesAreListedOnce(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	m := identity.New(identity.Seed("kept"), "b300", netip.MustParseAddr("192.0.2.1"), now)
	first := Buckets(m, now)
	if n := testing.AllocsPerRun(10, func() { Buckets(m, now.Add(time.Minute)); RaidUsed(m) }); n > 40 {
		t.Errorf("%v allocations for what is known", n)
	}
	again := Buckets(m.StartedAgain(time.Time{}, now.Add(time.Hour)), now.Add(time.Hour))
	for i, b := range again {
		if b.Name != first[i].Name || len(b.Objects) != len(first[i].Objects) || !b.Objects[0].At.Equal(first[i].Objects[0].At) {
			t.Errorf("%s is another after a restart", b.Name)
		}
	}
	first[0].Name = "changed"
	if Buckets(m, now)[0].Name == "changed" {
		t.Error("the list is the caller's to change")
	}
	if a, b := Buckets(m, now), Buckets(m, now.AddDate(0, 0, 1)); newest(a).Equal(newest(b)) {
		t.Error("no backup is made at night")
	}
}

func newest(l []Bucket) (at time.Time) {
	for _, b := range l {
		for _, o := range b.Objects {
			if o.At.After(at) {
				at = o.At
			}
		}
	}
	return at
}
