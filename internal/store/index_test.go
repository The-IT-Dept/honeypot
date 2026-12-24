package store

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

func openIndex(t testing.TB, o IndexOptions) *Index {
	t.Helper()
	x, err := OpenIndex(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = x.Close() })
	return x
}

func ids(l []Session) string {
	var out []string
	for _, s := range l {
		out = append(out, s.ID)
	}
	return strings.Join(out, " ")
}

// Whatever somebody sent can be found again, in memory, on disk and after a restart, and leads to its session.
func TestIndexFindsWhatWasDone(t *testing.T) {
	dir := t.TempDir()
	x := openIndex(t, IndexOptions{Dir: dir})
	now := time.Now().Add(-time.Minute)
	write := func(id, from string, ev ...event.Event) {
		for _, e := range ev {
			now = now.Add(time.Millisecond)
			e.Session, e.SrcIP, e.Time = id, netip.MustParseAddr(from), now
			if e.Service == "" {
				e.Service = "ssh"
			}
			x.Write(e)
		}
	}
	write("aaaa", "198.51.100.7",
		event.Event{Kind: event.ConnOpen},
		event.Event{Kind: event.Login, User: "root", Password: `Hunter"2\`},
		event.Event{Kind: event.Command, Command: "cat /root/.ssh/ID_RSA", Data: map[string]any{"cwd": "/root", "tty": true}},
		event.Event{Kind: "persistence.key", Key: "SHA256:abc", Data: map[string]any{"comment": "campaignA"}},
		event.Event{Kind: event.Command, Command: "exit"},
		event.Event{Kind: event.ConnClose})
	write("bbbb", "2001:db8:1:2::7",
		event.Event{Kind: event.HTTPRequest, Service: "http", Method: "GET", Path: "/.env?x=<b>", Data: map[string]any{"headers": map[string]string{"x": "in-a-header"}}},
		event.Event{Kind: event.FileUpload, SHA256: strings.Repeat("ab", 32), File: "x\u202e.sh"},
		event.Event{Kind: event.ConnClose})
	write("cccc", "198.51.100.8", event.Event{Kind: event.ConnOpen}, event.Event{Kind: event.ConnClose})
	check := func(when string) {
		t.Helper()
		for _, c := range []struct {
			q    Query
			want string
		}{
			{Query{Text: "id_rsa"}, "aaaa"}, {Query{Text: `root / hunter"2\`}, "aaaa"}, {Query{Text: "CampaignA"}, "aaaa"}, {Query{Text: "sha256:ABC"}, "aaaa"},
			{Query{Text: "/.env?x=<b>"}, "bbbb"}, {Query{Text: strings.Repeat("ab", 32)}, "bbbb"}, {Query{Text: "x\u202e.sh"}, "bbbb"},
			{Query{Text: "in-a-header"}, ""}, {Query{Text: "comment"}, ""}, {Query{Text: "service"}, ""}, {Query{Text: `","text":"`}, ""},
			{Query{Text: "198.51.100.7"}, "aaaa"}, {Query{Text: "198.51.100.0/24"}, "cccc aaaa"}, {Query{Text: "2001:db8:1:2::/64"}, "bbbb"}, {Query{Text: "bbbb"}, "bbbb"},
			{Query{Interactive: true}, "aaaa"}, {Query{Service: "http"}, "bbbb"}, {Query{Service: "htt"}, ""}, {Query{Rank: Asked}, "bbbb aaaa"}, {Query{}, "cccc bbbb aaaa"},
			{Query{Before: now.Add(-time.Millisecond)}, "bbbb aaaa"}, {Query{Limit: 1}, "cccc"},
		} {
			got, more := x.Search(c.q)
			if ids(got) != c.want || more != (c.q.Limit == 1) {
				t.Errorf("%s: %+v found %q, more %v", when, c.q, ids(got), more)
			}
		}
		if s, ok := x.Find("aaaa"); !ok || s.Line != "SHA256:abc  campaignA" || !s.Interactive || s.Rank != Settled || s.Commands != 2 || s.Events != 6 || s.Open {
			t.Errorf("%s: %v %+v", when, ok, s)
		}
		if _, ok := x.Find("aaa"); ok {
			t.Error("found by half its name")
		}
	}
	check("at once")
	if err := x.Close(); err != nil {
		t.Fatal(err)
	}
	x = openIndex(t, IndexOptions{Dir: dir})
	check("after a restart")
	for _, f := range []string{"sessions-000001.jsonl", "scans-000001.jsonl"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil || strings.ContainsAny(string(b), "\x1b\u202e") {
			t.Errorf("%s: %v, or it is not fit for a terminal", f, err)
		}
	}
}

// A long session is found by its beginning, with the summary of its end, and it takes little memory.
func TestIndexOfALongSession(t *testing.T) {
	x := openIndex(t, IndexOptions{Dir: t.TempDir()})
	for i := range 3000 {
		x.Write(in("long", event.Command, event.Event{Command: fmt.Sprintf("echo %d %s", i, strings.Repeat("y", 100))}))
	}
	if x.held > draftText {
		t.Errorf("%d bytes in memory", x.held)
	}
	if l, _ := x.Search(Query{Text: "echo 1 y"}); len(l) != 1 || l[0].Events < 2500 || !strings.HasPrefix(l[0].Line, "echo 2") {
		t.Errorf("%+v", l)
	}
	x.Write(in("long", event.ConnClose, event.Event{}))
	_ = x.Close()
	x = openIndex(t, IndexOptions{Dir: x.o.Dir})
	if l, _ := x.Search(Query{Text: "echo 1 y"}); len(l) != 1 || l[0].Events != 3001 {
		t.Errorf("%+v", l)
	}
}

// Scans push out scans, and one source its own. Whoever did something stays.
func TestIndexKeepsWhoDidSomething(t *testing.T) {
	const most = 1 << 20
	dir := t.TempDir()
	x := openIndex(t, IndexOptions{Dir: dir, Max: most})
	for i := range 20 {
		x.Write(in(fmt.Sprint("person", i), event.Command, event.Event{Command: "nvidia-smi", Data: map[string]any{"cwd": "/", "tty": true}}))
	}
	x.mu.Lock()
	x.settle(time.Now(), true)
	x.mu.Unlock()
	for i := range 30_000 {
		e := in(fmt.Sprint("scan", i), event.HTTPRequest, event.Event{Method: "GET", Path: fmt.Sprint("/", i)})
		e.SrcIP = netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)})
		if i%2 == 0 { // half of it from one source
			e.SrcIP = netip.MustParseAddr("198.51.100.66")
		}
		x.Write(e)
		x.Write(in(e.Session, event.ConnClose, event.Event{}))
		if i%1000 == 0 {
			x.mu.Lock()
			x.settle(time.Now().Add(time.Hour), false)
			x.mu.Unlock()
		}
	}
	if l, _ := x.Search(Query{Interactive: true}); len(l) != 20 {
		t.Errorf("%d of 20 people are left", len(l))
	}
	if l, _ := x.Search(Query{Text: "/29999"}); len(l) != 1 {
		t.Errorf("the latest is not there: %d", len(l))
	}
	size := int64(0)
	l, _ := os.ReadDir(dir)
	for _, e := range l {
		i, _ := e.Info()
		size += i.Size()
	}
	if size > most {
		t.Errorf("%d bytes on disk", size)
	}
	x.mu.Lock()
	x.settle(time.Now().Add(time.Hour), false)
	x.mu.Unlock()
	one, _ := x.Search(Query{Text: "198.51.100.66", Limit: 100_000})
	if n := len(one); n > most/64/150 {
		t.Errorf("one source has %d", n)
	}
}

func TestIndexForgetsWhatIsOld(t *testing.T) {
	dir := t.TempDir()
	x := openIndex(t, IndexOptions{Dir: dir})
	e := in("old", event.Command, event.Event{Command: "secret"})
	e.Time = time.Now().Add(-100 * 24 * time.Hour)
	x.Write(e)
	_ = x.Close()
	x = openIndex(t, IndexOptions{Dir: dir, Age: 90 * 24 * time.Hour})
	if l, _ := x.Search(Query{}); len(l) != 0 {
		t.Errorf("%q", ids(l))
	}
	x.Write(in("new", event.Command, event.Event{Command: "whoami"}))
	x.mu.Lock()
	x.settle(time.Now(), true)
	x.mu.Unlock()
	if l, _ := x.Search(Query{}); ids(l) != "new" {
		t.Errorf("%q", ids(l))
	}
}

func FuzzIndexLine(f *testing.F) {
	f.Add("root", `{"part":1,"rank":3,"id":"a","text":"root"}`)
	f.Add("198.51.100.0/24", `{"part":2,"rank":0,"id":"a","source":"198.51.100.7"}`)
	f.Fuzz(func(t *testing.T, q, line string) {
		s := newSearch(Query{Text: q, Service: "ssh"})
		s.scan([]byte(line))
		s = newSearch(Query{Text: q})
		// What was written is found again.
		b := encode(record{Part: 1, Session: Session{ID: "x"}, Text: strings.ToLower(strings.ToValidUTF8(q, "\ufffd"))})
		if s.scan(b); len(s.hits) != 1 && strings.ToValidUTF8(q, "") == q {
			t.Errorf("%q is not in %q", q, b)
		}
	})
}

// A million events, and the questions an operator asks of them.
func BenchmarkSearch(b *testing.B) {
	x := openIndex(b, IndexOptions{Dir: b.TempDir(), Max: 4 << 30})
	for i := range 250_000 {
		id := fmt.Sprintf("%016x", i)
		a := netip.AddrFrom4([4]byte{11, byte(i >> 12), byte(i >> 4), byte(i)})
		for _, e := range []event.Event{{Kind: event.ConnOpen}, {Kind: event.HTTPRequest, Method: "GET", Path: fmt.Sprint("/cgi-bin/", i, ".php"), UserAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"},
			{Kind: event.Login, User: "admin", Password: fmt.Sprint("pw", i)}, {Kind: event.ConnClose}} {
			e.Session, e.Service, e.SrcIP, e.Time = id, "http", a, time.Now()
			x.Write(e)
		}
		if i%5000 == 0 {
			x.mu.Lock()
			x.settle(time.Now().Add(time.Hour), false)
			x.mu.Unlock()
		}
	}
	for name, q := range map[string]Query{"latest": {Rank: Asked}, "common": {Text: "admin"}, "rare": {Text: "/cgi-bin/17.php"}, "none": {Text: "no such thing"}, "network": {Text: "11.0.0.0/30"}, "interactive": {Interactive: true}} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				x.Search(q)
			}
		})
	}
}
