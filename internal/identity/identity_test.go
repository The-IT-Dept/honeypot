package identity

import (
	"net/netip"
	"reflect"
	"regexp"
	"testing"
	"time"
)

func TestSameSeedSameMachineAndDifferentSeedsDiffer(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	a, b := New(Seed("one"), "", netip.Addr{}, at), New(Seed("one"), "", netip.Addr{}, at)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("one seed gave two machines")
	}
	c := New(Seed("two"), "", netip.Addr{}, at)
	if a.MachineID == c.MachineID || a.GPUs[0].UUID == c.GPUs[0].UUID || a.Serial == c.Serial {
		t.Fatal("two seeds share identifiers")
	}
	if a.Uptime(at) < 19*24*time.Hour {
		t.Fatalf("uptime %s", a.Uptime(at))
	}
	if !regexp.MustCompile(`^GPU-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(a.GPUs[3].UUID) {
		t.Fatal(a.GPUs[3].UUID)
	}
}
