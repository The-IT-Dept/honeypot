package notify

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// listen is somebody's webhook, which answers with the codes in turn and then with 200.
func listen(t *testing.T, codes ...int) (*httptest.Server, chan string) {
	t.Helper()
	got := make(chan string, 100)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- r.Method + " " + r.URL.Path + " " + string(b)
		if len(codes) > 0 {
			if codes[0]/100 == 3 {
				w.Header().Set("Location", "/elsewhere")
			}
			w.WriteHeader(codes[0])
			codes = codes[1:]
		}
	}))
	t.Cleanup(s.Close)
	return s, got
}

func start(t *testing.T, s *httptest.Server, o Options) *Notifier {
	t.Helper()
	o.URL, o.client, o.wait, o.again = s.URL+"/hook/s3cr3t", s.Client(), 20*time.Millisecond, time.Millisecond
	n := New(o)
	go n.Run(t.Context())
	return n
}

func one(t *testing.T, got chan string) string {
	t.Helper()
	select {
	case s := <-got:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("nothing came")
		return ""
	}
}

func none(t *testing.T, got chan string) {
	t.Helper()
	select {
	case s := <-got:
		t.Fatalf("too much came: %s", s)
	case <-time.After(150 * time.Millisecond):
	}
}

func from(ip string, k event.Kind, data map[string]any) event.Event {
	return event.Event{Kind: k, Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), SrcIP: netip.MustParseAddr(ip), Session: "s" + ip, Service: "ssh", User: "SECRET", Password: "SECRET", Command: "SECRET", File: "SECRET", Data: data}
}

func TestOnlyTheFewThatMatter(t *testing.T) {
	s, got := listen(t)
	n := start(t, s, Options{Sensor: "one", New: func(_ netip.Addr, id string) (string, bool) { return "a party", id == "s192.0.2.3" }})
	for _, k := range []event.Kind{event.Login, event.Command, event.Prompt, event.BaitTaken, event.FileUpload, "persistence.key"} { // the last by one who is known
		n.Write(from("192.0.2.2", k, nil))
	}
	none(t, got)
	for _, x := range []struct {
		e          event.Event
		kind, text string
	}{
		{from("192.0.2.1", event.BaitUsed, map[string]any{"bait": "database password", "taken_by": "192.0.2.9", "taken_where": "SECRET", "after_s": 240}), "bait", "[one] Bait came back: 192.0.2.1 came with the database password over ssh, 4 minutes after 192.0.2.9 was shown it."},
		{from("192.0.2.1", event.BaitUsed, map[string]any{"bait": "SSH private key of ann", "taken_where": "SECRET"}), "bait", "[one] Bait was used: 192.0.2.1 used the SSH private key of ann from its file here, over ssh."},
		{from("192.0.2.1", event.RansomNote, map[string]any{"text": "SECRET", "where": "SECRET"}), "ransom", "[one] A demand for money: 192.0.2.1 left one over ssh."},
		{from("192.0.2.1", event.Theft, map[string]any{"to": "SECRET"}), "theft", "[one] Theft: 192.0.2.1 sent the coins of a pretend wallet away over ssh."},
		{from("192.0.2.3", "persistence.key", map[string]any{"comment": "SECRET"}), "break-in", "[one] Somebody new broke in: a party"},
	} {
		n.Write(x.e)
		n.Write(x.e) // which is not told of again
		said := one(t, got)
		var m Message
		if err := json.Unmarshal([]byte(said[strings.IndexByte(said, '{'):]), &m); err != nil {
			t.Fatal(err)
		}
		if m.Kind != x.kind || m.Text != x.text || m.Content != m.Text || m.Source != x.e.SrcIP || strings.Contains(said, "SECRET") || !strings.HasPrefix(said, "POST /hook/s3cr3t ") {
			t.Errorf("%s", said)
		}
	}
	none(t, got)
}

func TestSoManyAnHour(t *testing.T) {
	s, got := listen(t)
	n := start(t, s, Options{PerHour: 2})
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"} {
		n.Write(from(ip, event.RansomNote, nil))
	}
	one(t, got)
	one(t, got)
	none(t, got)
	n.mu.Lock()
	for i := range n.sent { // an hour goes by
		n.sent[i] = n.sent[i].Add(-time.Hour)
	}
	n.mu.Unlock()
	n.Write(from("192.0.2.5", event.RansomNote, nil))
	if m := one(t, got); !strings.Contains(m, "2 more that were not sent") {
		t.Errorf("%s", m)
	}
}

func TestItTriesAgainButGoesNowhereElse(t *testing.T) {
	for _, x := range []struct {
		codes []int
		asked int
	}{{[]int{500, 503}, 3}, {[]int{500, 500, 500, 500}, 3}, {[]int{404}, 1}, {[]int{302}, 1}} {
		var log bytes.Buffer
		s, got := listen(t, x.codes...)
		n := start(t, s, Options{Log: slog.New(slog.NewTextHandler(&log, nil))})
		n.Write(from("192.0.2.1", event.RansomNote, nil))
		for range x.asked {
			if m := one(t, got); strings.Contains(m, "elsewhere") {
				t.Errorf("%v: it followed", x.codes)
			}
		}
		none(t, got)
	}
}

func TestTheAddressStaysOutOfTheLog(t *testing.T) {
	s, _ := listen(t)
	s.Close()
	n := New(Options{URL: s.URL + "/hook/s3cr3t", client: s.Client(), wait: 1, again: 1})
	if err := n.send(t.Context(), Message{}); err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("%v", err)
	}
}

// TestABreakInIsToldOfOnce has one party do more and more, over connections and addresses of its own.
func TestABreakInIsToldOfOnce(t *testing.T) {
	s, got := listen(t)
	n := 0
	x := start(t, s, Options{New: func(netip.Addr, string) (string, bool) {
		n++
		return "a party that did " + strings.Repeat("more and ", n) + "more", true
	}})
	for i := range 3 {
		e := from("2001:db8::1", "persistence.key", nil)
		e.SrcIP = netip.MustParseAddr([]string{"2001:db8::1", "2001:db8:0:1::1", "2001:db8:0:2::1"}[i])
		e.Session = e.SrcIP.String()
		x.Write(e)
		if i == 0 {
			one(t, got)
		}
		none(t, got)
	}
}
