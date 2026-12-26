package bait

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

var (
	now   = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	items = []Item{{Name: "database password", Value: "Pewter-0123456789"}, {Name: "registry password", Value: "abcdefABCDEF0123"}, {Name: "registry password", Value: "Y2k6YWJjZGVmQUJDREVGMDEyMw=="},
		{Name: "object store key", Value: "THEOBJECTSTOREKEY"}, {Name: "SSH private key of alice", Value: "b3BlbnNzaC1rZXktdjEAAAAA", Key: "SHA256:aaaa"}, {Name: "too short", Value: "abc"}}
)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestTheTapFindsWhatComesInPieces(t *testing.T) {
	l := New(items)
	text := "DB_PASSWORD=Pewter-0123456789\nTOKEN: " + base64.StdEncoding.EncodeToString([]byte("THEOBJECTSTOREKEY")) + "\nabc\n"
	for n := 1; n <= len(text); n++ {
		var tap Tap
		var got []string
		for p := []byte(text); len(p) > 0; p = p[min(n, len(p)):] {
			got = append(got, tap.See(l, p[:min(n, len(p))])...)
		}
		slices.Sort(got)
		if got = slices.Compact(got); !slices.Equal(got, []string{"database password", "object store key"}) {
			t.Fatalf("in pieces of %d: %q", n, got)
		}
	}
	var tap Tap
	tap.See(l, []byte("Pewter-01"))
	tap.Next()
	if got := tap.See(l, []byte("23456789")); got != nil {
		t.Fatalf("two answers make one: %q", got)
	}
}

func TestWhoItWasTakenBy(t *testing.T) {
	const name = "database password"
	take := func(from string, ago time.Duration) Taking {
		return Taking{From: ip(from), Session: from, Service: "http", Where: "GET /.env", At: now.Add(-ago)}
	}
	for _, x := range []struct {
		what string
		took []Taking
		from string
		by   string
		sure bool
	}{
		{"nobody", nil, "192.0.2.1", "", false},
		{"the only one", []Taking{take("198.51.100.1", time.Hour)}, "192.0.2.1", "198.51.100.1", true},
		{"itself, although another came later", []Taking{take("192.0.2.1", time.Hour), take("198.51.100.1", time.Minute)}, "192.0.2.1", "192.0.2.1", true},
		{"a neighbour", []Taking{take("192.0.2.9", time.Hour), take("198.51.100.1", time.Minute)}, "192.0.2.1", "192.0.2.9", true},
		{"one of many", []Taking{take("203.0.113.1", time.Hour), take("198.51.100.1", time.Minute)}, "192.0.2.1", "198.51.100.1", false},
		{"not one who comes after", []Taking{take("203.0.113.1", time.Hour), take("198.51.100.1", -time.Minute)}, "192.0.2.1", "203.0.113.1", false},
	} {
		l := New(items)
		for _, k := range x.took {
			l.Took([]string{name}, k)
		}
		u, ok := l.Used(name, "ssh", ip(x.from), now)
		if !ok || u.Session != x.by || u.Sure() != x.sure {
			t.Errorf("%s: %+v, sure %v", x.what, u, u.Sure())
		}
		if _, again := l.Used(name, "ssh", ip(x.from), now.Add(time.Minute)); again {
			t.Errorf("%s: told of twice", x.what)
		}
		if _, again := l.Used(name, "ssh", ip(x.from), now.Add(2*time.Hour)); !again {
			t.Errorf("%s: never told of again", x.what)
		}
	}
}

func TestNobodyPushesOutTheOthers(t *testing.T) {
	l := New(items)
	for i, from := range append([]string{"198.51.100.1"}, slices.Repeat([]string{"203.0.113.1"}, 5*maxTakers)...) {
		l.Took([]string{"database password"}, Taking{From: ip(from), Session: from, At: now.Add(time.Duration(i) * time.Second)})
	}
	if u, _ := l.Used("database password", "ssh", ip("198.51.100.1"), now.Add(time.Hour)); u.Session != "198.51.100.1" || u.N != 2 {
		t.Fatalf("%+v", u)
	}
}

func TestWatch(t *testing.T) {
	for _, x := range []struct {
		what string
		e    event.Event
		want string
	}{
		{"a login", event.Event{Kind: event.Login, User: "root", Password: "Pewter-0123456789"}, "database password in a login"},
		{"a key", event.Event{Kind: event.Login, User: "root", Key: "SHA256:aaaa"}, "SSH private key of alice in a login"},
		{"a command", event.Event{Kind: event.Command, Command: "psql postgresql://a:Pewter-0123456789@localhost/a"}, "database password in a command"},
		{"a header", event.Event{Kind: event.HTTPRequest, Data: map[string]any{"headers": map[string]string{"Authorization": "Basic Y2k6YWJjZGVmQUJDREVGMDEyMw=="}}}, "registry password in a web request"},
		{"a body", event.Event{Kind: event.HTTPRequest, Data: map[string]any{"body": `{"key":"THEOBJECTSTOREKEY"}`}}, "object store key in a web request"},
		{"our own answer", event.Event{Kind: event.Command, Command: "cat .env", Data: map[string]any{"output": "Pewter-0123456789"}}, ""},
		{"what a model of ours said", event.Event{Kind: event.Prompt, Command: "hi", Data: map[string]any{"reply": "Pewter-0123456789", "thought": "Pewter-0123456789", "replies_others": []string{"Pewter-0123456789"}}}, ""},
		{"what we were asked for", event.Event{Kind: event.BaitTaken, Data: map[string]any{"where": "Pewter-0123456789"}}, ""},
		{"something else", event.Event{Kind: event.Login, User: "root", Password: "Pewter-012345678"}, ""},
	} {
		x.e.SrcIP, x.e.Time, x.e.Session = ip("192.0.2.1"), now, "s"
		got := ""
		for _, u := range New(items).Watch(&x.e) {
			got += u.Data["bait"].(string) + " in " + u.Data["in"].(string)
			if u.Kind != event.BaitUsed || u.Session != "s" || u.Password != "" {
				t.Errorf("%s: %+v", x.what, u)
			}
		}
		if got != x.want {
			t.Errorf("%s: %q, not %q", x.what, got, x.want)
		}
	}
}

type drawer map[string][]byte

func (d drawer) Load(k string) []byte    { return d[k] }
func (d drawer) Save(k string, b []byte) { d[k] = b }

func TestItIsKnownAfterARestart(t *testing.T) {
	d := drawer{}
	l := New(items)
	l.Keep(d) // there is nothing
	at := time.Now().Add(-time.Hour)
	for _, a := range []string{"192.0.2.1", "198.51.100.1"} {
		l.Took([]string{"database password"}, Taking{From: ip(a), Session: a, At: at})
	}
	l.Save(d)
	if bytes.Contains(d[file], []byte("Pewter")) {
		t.Fatal("the credential is in the file")
	}
	l = New(items)
	l.Keep(d)
	if u, _ := l.Used("database password", "ssh", ip("192.0.2.1"), time.Now()); u.Session != "192.0.2.1" || u.N != 2 {
		t.Fatalf("%+v", u)
	}
	l.Forget(time.Now())
	if u, _ := l.Used("database password", "ftp", ip("192.0.2.1"), time.Now()); u.Session != "" {
		t.Fatalf("not forgotten: %+v", u)
	}
	l.Keep(drawer{file: []byte(`{"database password":null,"other":{"last":[{}]},"registry password":{"last":[{"from":""}]}}`)})
}

func TestUnpack(t *testing.T) {
	var g, z bytes.Buffer
	w := gzip.NewWriter(&g)
	_, _ = w.Write([]byte("Pewter-0123456789"))
	_ = w.Close()
	a := zip.NewWriter(&z)
	f, _ := a.Create("x/.env")
	_, _ = f.Write([]byte("Pewter-0123456789"))
	_ = a.Close()
	for _, b := range [][]byte{g.Bytes(), z.Bytes()} {
		if !strings.Contains(string(Unpack(b)), "Pewter-0123456789") {
			t.Errorf("%x", b)
		}
	}
	for _, b := range []string{"", "x", "\x1f\x8b", "PK\x03\x04", "x\x9c", "plain"} {
		if got := Unpack([]byte(b)); len(got) > 0 {
			t.Errorf("%q gives %q", b, got)
		}
	}
}

func BenchmarkTap(b *testing.B) {
	l := New(items)
	p := bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog, and Pewter pots. "), 512)
	b.SetBytes(int64(len(p)))
	for b.Loop() {
		var t Tap
		t.See(l, p)
	}
}

func TestWhoseKeyItWas(t *testing.T) {
	l := New([]Item{{Name: "SSH private key of ann", Value: "b3BlbnNzaC1rZXktdjE", Key: "SHA256:ann"}})
	at := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	want := func(from, taker string) {
		t.Helper()
		if p, ok := l.Taker(at(from), "SHA256:ann"); ok != (taker != "") || ok && p.Addr() != at(taker) {
			t.Errorf("%s has it from %v %v, want %q", from, p, ok, taker)
		}
	}
	want("192.0.2.9", "")
	took := func(from string) {
		l.Took([]string{"SSH private key of ann"}, Taking{From: at(from), At: time.Now()})
	}
	took("192.0.2.1")
	want("198.51.100.9", "192.0.2.1")
	want("192.0.2.1", "") // from nobody
	for i := range 5 {
		took(fmt.Sprintf("198.18.%d.1", i))
	}
	want("198.51.100.9", "")
	want("198.18.2.77", "198.18.2.1")
	if _, ok := l.Taker(at("198.18.2.77"), "SHA256:other"); ok {
		t.Error("a key that is not ours")
	}
}

// What somebody types is shown to him by his own terminal, which is not where he has it from.
func TestAnEchoIsNoSource(t *testing.T) {
	l := New(items)
	for _, ago := range []time.Duration{time.Hour, time.Minute, time.Second} {
		l.Took([]string{"database password"}, Taking{From: ip("192.0.2.1"), Session: ago.String(), At: now.Add(-ago)})
	}
	if u, _ := l.Used("database password", "ssh", ip("192.0.2.1"), now); u.Session != "1h0m0s" {
		t.Errorf("%+v", u)
	}
}

// Who uses a key from its file here has it from nobody, unless he had it when he came.
func TestUsedFromItsFile(t *testing.T) {
	const from, key = "192.0.2.1", "SSH private key of alice"
	login := event.Event{Kind: event.Login, User: "root", Key: "SHA256:aaaa", Machine: "gpu-2", Within: "ssh -i k gpu-2"}
	for _, x := range []struct {
		what  string
		first func(l *Ledger)
		e     event.Event
		why   string
	}{
		{"from its file", func(*Ledger) {}, login, byFile},
		{"others were shown it", func(l *Ledger) {
			l.Took([]string{key}, Taking{From: ip("198.51.100.1"), Session: "o", At: now.Add(-time.Hour)})
		}, login, byFile},
		{"he was shown it", func(l *Ledger) { l.Took([]string{key}, Taking{From: ip(from), Session: "s", At: now.Add(-time.Hour)}) }, login, bySame},
		{"another used it from its file", func(l *Ledger) { l.used(key, "ssh", ip("198.51.100.1"), now, "ssh") }, login, byFile},
		{"he typed it", func(l *Ledger) { l.Said("redis-cli -a Pewter-0123456789", ip(from)) },
			event.Event{Kind: event.Command, Command: "AUTH Pewter-0123456789", Within: "redis-cli -a …"}, byNone},
		{"from outside", func(*Ledger) {}, event.Event{Kind: event.Login, Key: "SHA256:aaaa"}, byNone},
	} {
		l := New(items)
		x.first(l)
		x.e.SrcIP, x.e.Time, x.e.Session = ip(from), now, "s"
		got := l.Watch(&x.e)
		if len(got) != 1 || got[0].Machine != x.e.Machine {
			t.Errorf("%s: %+v", x.what, got)
			continue
		}
		if why, _ := got[0].Data["why"].(string); why != x.why || why == byFile && got[0].Data["taken_where"] != x.e.Within {
			t.Errorf("%s: %v", x.what, got[0].Data)
		}
	}
}
