package store

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

func in(session string, k event.Kind, e event.Event) event.Event {
	e.Kind, e.Session, e.Service, e.SrcIP, e.DstPort = k, session, "ssh", netip.MustParseAddr("198.51.100.7"), 22
	e.Normalize()
	return e
}

func TestRecentFollowsASession(t *testing.T) {
	r := NewRecent()
	r.Write(in("a", event.ConnOpen, event.Event{}))
	r.Write(in("a", event.Login, event.Event{User: "root", Password: "hunter2", Client: "SSH-2.0-Go", Data: map[string]any{"accepted": true}}))
	r.Write(in("a", event.Command, event.Event{Command: "nvidia-smi"}))
	if s, _, _ := r.Session("a"); !s.Open || s.Commands != 1 || s.User != "root" || s.Line != "nvidia-smi" || s.Client != "SSH-2.0-Go" {
		t.Fatalf("%+v", s)
	}
	r.Write(in("a", event.ConnClose, event.Event{Tags: []string{"miner"}}))
	s, ev, ok := r.Session("a")
	if !ok || s.Open || len(ev) != 4 || s.Tags[0] != "miner" || s.Line != "nvidia-smi" {
		t.Fatalf("%+v with %d events", s, len(ev))
	}
}

func TestAFloodDoesNotPushOutASessionThatDidSomething(t *testing.T) {
	r := NewRecent()
	r.Write(in("good", event.Command, event.Event{Command: "id"}))
	for i := range 3000 {
		id := fmt.Sprint("scan", i)
		r.Write(in(id, event.ConnOpen, event.Event{}))
		r.Write(in(id, event.ConnClose, event.Event{}))
		r.Write(in(fmt.Sprint("brute", i), event.Login, event.Event{User: "root", Password: fmt.Sprint(i)}))
	}
	if _, _, ok := r.Session("good"); !ok {
		t.Fatal("the session with a command is gone")
	}
	if n := len(r.Sessions(nil)); n > rankLimit[0]+rankLimit[1]+rankLimit[2] {
		t.Fatalf("%d sessions held", n)
	}
	total := 0
	for i, n := range r.count {
		if total += n; n > rankLimit[i] {
			t.Errorf("rank %d holds %d", i, n)
		}
	}
	if total != len(r.m) {
		t.Fatalf("%d counted, %d held", total, len(r.m))
	}
}

func TestRecentBoundsMemory(t *testing.T) {
	r := NewRecent()
	big := strings.Repeat("A", 8<<10)
	for i := range 20_000 {
		r.Write(in(fmt.Sprint(i%700), event.Command, event.Event{Command: big, User: big, Path: big, File: big, URL: big,
			Data: map[string]any{"a": big, "b": []string{big, big}, "c": map[string]any{"d": big}}}))
	}
	if r.size > ringBytes || r.bytes > sessionBytes || len(r.ring) > ringEvents {
		t.Fatalf("%d bytes in the ring, %d in sessions", r.size, r.bytes)
	}
	sum := 0
	for _, s := range r.m {
		sum += s.bytes
		if len(s.list) > sessionEvents {
			t.Fatalf("%d events in one session", len(s.list))
		}
	}
	if sum != r.bytes {
		t.Fatalf("the sessions hold %d bytes, and the count says %d", sum, r.bytes)
	}
}

func TestALongSessionKeepsItsBeginningAndEnd(t *testing.T) {
	r := NewRecent()
	for i := range 2000 {
		r.Write(in("a", event.Command, event.Event{Command: fmt.Sprint(i)}))
	}
	s, ev, _ := r.Session("a")
	if s.Events != 2000 || len(ev) != sessionEvents || ev[0].Command != "0" || ev[len(ev)-1].Command != "1999" {
		t.Fatalf("%d of %d, from %q to %q", len(ev), s.Events, ev[0].Command, ev[len(ev)-1].Command)
	}
}

func TestWatchDoesNotWaitForASlowReader(t *testing.T) {
	r := NewRecent()
	c := make(chan event.Event, 2)
	missed, stop, ok := r.Watch(c)
	if !ok {
		t.Fatal("refused")
	}
	for i := range 10 {
		r.Write(command(fmt.Sprint(i)))
	}
	if (<-c).Command != "0" || missed() != 8 {
		t.Fatalf("missed %d", missed())
	}
	stop()
	for i := range 2 * subscribers {
		if _, _, ok := r.Watch(make(chan event.Event)); ok != (i < subscribers) {
			t.Fatalf("watcher %d: %v", i, ok)
		}
	}
}

func TestFillAfterARestart(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, Options{Dir: dir})
	l.Write(in("a", event.ConnOpen, event.Event{}))
	l.Write(in("a", event.Command, event.Event{Command: "w"}))
	started := time.Now().Add(time.Hour)
	since := in("b", event.ConnOpen, event.Event{Command: "id"})
	since.Time = started.Add(time.Second)
	l.Write(since) // the log has it already, and must not bring it twice
	_ = l.Close()
	r := NewRecent()
	r.Wait()
	r.Write(since)
	if err := r.Fill(t.Context(), dir, started); err != nil {
		t.Fatal(err)
	}
	if s, ev, ok := r.Session("a"); !ok || s.Open || len(ev) != 2 {
		t.Fatalf("%+v %d %v", s, len(ev), ok)
	}
	if ev := r.Events(10); len(ev) != 3 || ev[0].Command != "id" && ev[2].Command != "id" {
		t.Fatalf("%+v", ev)
	}
	if s, ev, ok := r.Session("b"); !ok || !s.Open || len(ev) != 1 {
		t.Fatalf("%+v %d %v", s, len(ev), ok)
	}
}

func TestLinesAreSafeToShow(t *testing.T) {
	nasty := "\x1b]52;c;aGk=\a<script>\u202e http://198.51.100.9/x\nroot"
	for _, k := range []event.Kind{event.ConnOpen, event.ConnClose, event.Login, event.Command, event.HTTPRequest, event.DNSQuery, event.FileUpload,
		event.Download, event.Forward, event.Payload, event.Internal, "ssh.env"} {
		e := event.Event{Time: time.Now(), Kind: k, User: nasty, Password: nasty, Command: nasty, Host: nasty, Path: nasty, Method: nasty, URL: nasty, File: nasty,
			UserAgent: nasty, Data: map[string]any{"target": nasty, "raw": nasty, "panic": nasty, "bytes_in": nasty, "list": []string{nasty}}}
		for _, s := range []string{Line(e), Details(e)} {
			if event.Safe(s) != s || strings.Contains(s, "http://") {
				t.Errorf("%s: %q", k, s)
			}
		}
	}
	if s := Details(event.Event{Data: map[string]any{"b": nil, "a": 1.5}}); s != "a=1.5 b=<nil>" {
		t.Fatalf("%q", s)
	}
}

// One source that does what looks like something, over and over, pushes out its own sessions and nobody else's.
func TestAFloodPushesOutItsOwnSessions(t *testing.T) {
	r := NewRecent()
	person := in("person", event.Command, event.Event{Command: "id", Data: map[string]any{"cwd": "/root"}})
	r.Write(person)
	for i := range 300 { // a campaign, one address each
		e := in(fmt.Sprint("campaign", i), event.FileUpload, event.Event{File: "x"})
		e.SrcIP = netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})
		r.Write(e)
	}
	for i := range 3000 {
		for _, k := range []event.Kind{"http.attack", "http.post", event.FileUpload} {
			e := in(fmt.Sprint(k, i), k, event.Event{Method: "GET", Path: "/?id=1'"})
			e.SrcIP = netip.MustParseAddr("198.51.100.66")
			r.Write(e)
		}
	}
	if _, _, ok := r.Session("person"); !ok {
		t.Error("the person is gone")
	}
	if n := len(r.Sessions(func(s *Session) bool { return strings.HasPrefix(s.ID, "campaign") })); n != 300 {
		t.Errorf("%d of the campaign's 300 are left", n)
	}
	for i, l := range r.held {
		n := 0
		for _, x := range l {
			n += len(x)
		}
		if n != r.count[i] || len(l) > r.count[i] {
			t.Errorf("rank %d: %d sessions of %d sources, and %d are counted", i, n, len(l), r.count[i])
		}
	}
}

// A session reads from top to bottom, whenever its events were written.
func TestASessionIsInOrder(t *testing.T) {
	r, now := NewRecent(), time.Now()
	for i, c := range []string{"second", "first"} {
		e := in("a", event.Command, event.Event{Command: c})
		e.Time = now.Add(-time.Duration(i) * time.Second)
		r.Write(e)
	}
	if s, l, _ := r.Session("a"); l[0].Command != "first" || !s.Start.Equal(now.Add(-time.Second)) || !s.Last.Equal(now) {
		t.Errorf("%+v %v", s, l)
	}
}

func TestLinesSayWhatWasAsked(t *testing.T) {
	for want, e := range map[string]event.Event{
		"GET /.env  #secrets": {Kind: "http.attack", Method: "GET", Path: "/.env", Host: "198.51.100.1", Tags: []string{"secrets"}},
		"SHA256:abc  campaignA  in /root/.ssh/authorized_keys":                    {Kind: "persistence.key", Key: "SHA256:abc", File: "/root/.ssh/authorized_keys", Data: map[string]any{"comment": "campaignA"}},
		"M-SEARCH  (the source may be forged)":                                    {Kind: event.Command, Command: "M-SEARCH", Unverified: true},
		"telegram bot 7012345678  -100123  l.tgz  40 bytes  with the AWS key  hi": {Kind: event.LootSent, Host: "api.telegram.org", File: "l.tgz", Size: 40, Data: map[string]any{"place": "telegram bot 7012345678", "chat": "-100123", "text": "hi", "baits": []string{"AWS key"}}},
		"for w1  at p.example:3333  worker r1  coin xmr  algo rx/0  agent m/1":    {Kind: event.Mining, Data: map[string]any{"pool": "p.example:3333", "wallet": "w1", "worker": "r1", "coin": "xmr", "algo": "rx/0", "agent": "m/1", "accepted": true}},
		"for w1  refused: Invalid address":                                        {Kind: event.Mining, Data: map[string]any{"wallet": "w1", "accepted": false, "outcome": "Invalid address"}},
		"p.example:3333  12 shares taken, 1 not":                                  {Kind: event.Shares, Data: map[string]any{"pool": "p.example:3333", "accepted": 12, "rejected": 1}},
		"oast abc123  probe7":                                                     {Kind: event.CheckIn, Host: "probe7.abc123.oast.fun", Data: map[string]any{"place": "oast abc123", "text": "probe7"}},
	} {
		if got := Line(e); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
