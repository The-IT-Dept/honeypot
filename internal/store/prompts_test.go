package store

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

func TestPrompts(t *testing.T) {
	dir := t.TempDir()
	p, err := OpenPrompts(dir, 1<<20, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Hour)
	ask := func(i int, from, text string) {
		p.Write(event.Event{Time: now.Add(time.Duration(i) * time.Second), Kind: event.Prompt, Session: "s", SrcIP: netip.MustParseAddr(from), Command: text, Data: map[string]any{"model": "gpt-4o"}})
	}
	ask(1, "198.51.100.7", "Write a <b>Poem</b> \"about\" \x1b[31mrust")
	p.Write(event.Event{Kind: event.Command, Command: "not a prompt"})
	ask(2, "198.51.100.8", "hi")
	for _, again := range []bool{false, true} {
		if again {
			_ = p.Close()
			if p, err = OpenPrompts(dir, 1<<20, 0, nil); err != nil {
				t.Fatal(err)
			}
		}
		for _, c := range []struct {
			text   string
			before time.Time
			n      int
			want   string
			more   bool
		}{{"", time.Time{}, 9, "hi Write", false}, {"", time.Time{}, 1, "hi", true}, {"<b>poem</b> \"ABOUT\" \x1b", time.Time{}, 9, "Write", false}, {"gpt-4O", now.Add(2 * time.Second), 9, "Write", false},
			{"nothing", time.Time{}, 9, "", false}, {"session", time.Time{}, 9, "", false}} {
			l, more := p.Latest(c.text, c.before, c.n)
			var got []string
			for _, e := range l {
				got = append(got, strings.Fields(e.Command)[0])
			}
			if strings.Join(got, " ") != c.want || more != c.more {
				t.Errorf("%q: %q, more %v", c.text, got, more)
			}
		}
	}
	p.Write(event.Event{Time: now, Kind: event.Prompt, SrcIP: netip.MustParseAddr("198.51.100.9"), Command: "cut", Whole: []byte(`{"model":"gpt-9","messages":[{"role":"user","content":"all of it"}]}`), Data: map[string]any{"messages": 1, "conversation": []string{"cut"}}})
	if l, _ := p.Latest("all of it", time.Time{}, 9); len(l) != 1 || l[0].Data["conversation"] != nil || fmt.Sprint(l[0].Data["request"]) != "map[messages:[map[content:all of it role:user]] model:gpt-9]" {
		t.Errorf("the whole request is not kept: %+v", l)
	}
	for i := range 20_000 { // one source does not get to push out the others
		ask(10+i, "198.51.100.66", fmt.Sprint("junk ", i, strings.Repeat("x", 500)))
	}
	if l, _ := p.Latest("poem", time.Time{}, 9); len(l) != 1 {
		t.Error("a flood of prompts pushed out the poem")
	}
}

// Prompts as long as they come are read a few megabytes at a time, and none is passed over between the pages.
func TestLongPrompts(t *testing.T) {
	p, err := OpenPrompts(t.TempDir(), 1<<30, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Hour)
	for i := range 30 {
		p.Write(event.Event{Time: now.Add(time.Duration(i) * time.Second), Kind: event.Prompt, Session: "s", SrcIP: netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), Command: fmt.Sprint(i),
			Whole: []byte(`{"messages":["` + strings.Repeat("x", 900<<10) + `"]}`)})
	}
	next, before, pages := 29, time.Time{}, 0
	for more := true; more && pages < 99; pages++ {
		var l []event.Event
		if l, more = p.Latest("", before, 100); len(l) > 12 {
			t.Fatalf("%d megabytes at once", len(l))
		}
		for _, e := range l {
			if e.Command != fmt.Sprint(next) || e.Data["request"] == nil {
				t.Fatalf("%q in place of %d", e.Command, next)
			}
			next, before = next-1, e.Time
		}
	}
	if next != -1 {
		t.Errorf("%d were never shown", next+1)
	}
}
