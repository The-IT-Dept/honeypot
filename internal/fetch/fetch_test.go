package fetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/svc"
)

var src = netip.MustParseAddr("198.51.100.7")

// local returns a Fetcher that may reach only the test server h, under the name files.example.test.
func local(t *testing.T, o Options, h http.Handler) (f *Fetcher, base string) {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	at := netip.MustParseAddrPort(s.Listener.Addr().String())
	f = New(o)
	f.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "files.example.test", "other.example.test":
			return []netip.Addr{at.Addr()}, nil
		case "inside.example.test":
			return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.0.0.1")}, nil
		}
		return nil, errors.New("no such host")
	}
	f.allowed = func(a netip.AddrPort) bool { return a.Addr() == at.Addr() && (a.Port() == 0 || a.Port() == at.Port()) }
	f.port = func(p uint16) bool { return p == at.Port() }
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	return f, "http://files.example.test:" + port
}

func TestURLRules(t *testing.T) {
	f := New(Options{})
	for _, u := range []string{"http://example.com", "http://example.com/x86_64", "https://example.com/a/b-c_d.e~f/", "http://8.8.8.8:8080/bins.sh",
		"http://example.com:8888/x", "http://example.com:43210/x", "http://[2606:4700::1111]/x", "http://example.com/" + strings.Repeat("a", 199)} {
		if _, err := f.check(src, u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"", "ftp://example.com/x", "file:///etc/passwd", "gopher://example.com/x", "http://", "http:///x", "//example.com/x",
		"http://user@example.com/", "http://user:pw@example.com/", "http://example.com/?a=1", "http://example.com/x?", "http://example.com/#x", "http://example.com/a%20b",
		"http://example.com/../x", "http://example.com/a..b", "http://example.com/a;b", "http://example.com/$(id)", "http://example.com/a\r\nX: y", "http://example.com/a\n",
		"http://example.com/" + strings.Repeat("a", 200), "http://example.com:22/x", "http://example.com:25/x", "http://example.com:6379/x", "http://example.com:11211/x",
		"http://example.com:0/x", "http://example.com:99999/x", "http://example.com:/x", "http://localhost/x", "http://0x7f.1/", "http://2130706433/", "http://0177.0.0.1/", "http://127.1/",
		"http://-a.example.com/", "http://a..example.com/", "http://example.com./", "http://[::1%25lo0]/", "http://[1.2.3.4]/", "http://example.com/cgi-bin/x", "http://example.com/a.CGI", "http://exämple.com/", "HTTP://example.com/"} {
		if _, err := f.check(src, u); !errors.Is(err, svc.ErrFetchRefused) {
			t.Errorf("%q was let through", u)
		}
	}
}

// What was planted here never goes out, neither in an address that somebody types nor in one that a redirect gives.
func TestBaitStaysHere(t *testing.T) {
	var asked atomic.Int32
	f, base := local(t, Options{Bait: func(s string) bool { return strings.Contains(s, "hf_planted") }}, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		asked.Add(1)
		http.Redirect(w, q, "/hf_planted", http.StatusFound)
	}))
	for _, u := range []string{"/hf_planted", "/a/hf_planted.sh"} {
		if _, _, err := f.Fetch(t.Context(), src, base+u); !errors.Is(err, svc.ErrFetchRefused) || asked.Load() > 0 {
			t.Errorf("%s: %v after %d requests", u, err, asked.Load())
		}
	}
	if _, _, err := f.Fetch(t.Context(), src, base+"/x"); !errors.Is(err, svc.ErrFetchRefused) || asked.Load() != 1 {
		t.Errorf("a redirect to it: %v after %d requests", err, asked.Load())
	}
}

// A server that could not be reached is remembered as that, for whatever else asks after it, until one answers there.
func TestWhatWasNotThereIsRemembered(t *testing.T) {
	f, base := local(t, Options{}, http.NotFoundHandler())
	at := netip.MustParseAddrPort(strings.TrimPrefix(strings.Replace(base, "files.example.test", "127.0.0.1", 1), "http://"))
	if _, ok := f.Missed(at); ok || f.Reached(at) {
		t.Error("nobody has asked yet")
	}
	_, _, _ = f.Fetch(t.Context(), src, base+"/x")
	if _, ok := f.Missed(at); ok || !f.Reached(at) {
		t.Error("it answered, if only that it has no such thing")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0") // a port that is nobody's as soon as this is closed
	if err != nil {
		t.Fatal(err)
	}
	gone := netip.MustParseAddrPort(l.Addr().String())
	_ = l.Close()
	f.allowed, f.port = func(a netip.AddrPort) bool { return a.Addr() == gone.Addr() }, func(uint16) bool { return true }
	_, _, _ = f.Fetch(t.Context(), src, fmt.Sprintf("http://files.example.test:%d/x", gone.Port()))
	if refused, ok := f.Missed(gone); !ok || !refused || f.Reached(gone) {
		t.Errorf("refused %v, known %v, reached %v", refused, ok, f.Reached(gone))
	}
}

// Who gives a server hardly any time has not found out whether it is there.
func TestTooLittleTimeSaysNothing(t *testing.T) {
	f, base := local(t, Options{}, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	at := netip.MustParseAddrPort(strings.TrimPrefix(strings.Replace(base, "files.example.test", "127.0.0.1", 1), "http://"))
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, _, _ = f.Fetch(ctx, src, base+"/x")
	if _, ok := f.Missed(at); ok || f.Reached(at) {
		t.Errorf("missed %v, reached %v", ok, f.Reached(at))
	}
}

// Some places are not for asking, and no redirect leads there either.
func TestSomeAreNeverAsked(t *testing.T) {
	var asked atomic.Int32
	f, base := local(t, Options{Never: func(u *url.URL) bool { return u.Hostname() == "other.example.test" }}, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		asked.Add(1)
		_, port, _ := net.SplitHostPort(q.Host)
		http.Redirect(w, q, "http://OTHER.example.test:"+port+"/id", http.StatusFound)
	}))
	other := strings.Replace(base, "files.", "Other.", 1) // which resolves, and has the port that is allowed
	if _, _, err := f.Fetch(t.Context(), src, other+"/id"); !errors.Is(err, svc.ErrFetchRefused) || asked.Load() != 0 {
		t.Errorf("%v after %d requests", err, asked.Load())
	}
	if _, _, err := f.Fetch(t.Context(), src, base+"/x"); !errors.Is(err, svc.ErrFetchRefused) || asked.Load() != 1 {
		t.Errorf("a redirect there: %v after %d requests", err, asked.Load())
	}
}

func TestOnlyPublicAddresses(t *testing.T) {
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2a00:1450::1"} {
		if !Public(netip.MustParseAddr(s)) {
			t.Errorf("%s is public", s)
		}
	}
	for _, s := range []string{"0.0.0.0", "0.1.2.3", "10.1.2.3", "100.64.0.1", "100.100.100.200", "127.0.0.1", "127.9.9.9", "169.254.169.254", "172.16.0.1", "172.31.255.255", "192.168.0.1", "192.0.0.1",
		"192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "239.1.1.1", "240.0.0.1", "255.255.255.255", "168.63.129.16", "::", "::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::127.0.0.1", "fe80::1", "fc00::1", "fd00:ec2::254",
		"ff02::1", "64:ff9b::7f00:1", "2001::1", "2001:db8::1", "2002:7f00:1::", "3fff::1", "100::1"} {
		if Public(netip.MustParseAddr(s)) {
			t.Errorf("%s is not public", s)
		}
	}
	f := New(Options{Own: []netip.Addr{netip.MustParseAddr("8.8.4.4")}})
	if f.allowed(netip.MustParseAddrPort("8.8.4.4:80")) || f.allowed(netip.MustParseAddrPort("[::ffff:8.8.4.4]:80")) || !f.allowed(netip.MustParseAddrPort("8.8.8.8:80")) {
		t.Error("the honeypot's own address must not be reachable")
	}
}

func TestRefusedBeforeConnecting(t *testing.T) {
	var hits atomic.Int32
	f, base := local(t, Options{}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	inside := strings.Replace(base, "files.", "inside.", 1)
	if _, _, err := f.Fetch(t.Context(), src, inside+"/x"); !errors.Is(err, svc.ErrFetchRefused) {
		t.Errorf("a name with one private address: %v", err)
	}
	// The name passes, and the address changes before the connection: the check on the socket still stops it.
	n := 0
	allowed := f.allowed
	f.allowed = func(a netip.AddrPort) bool { n++; return n == 1 && allowed(a) }
	if _, _, err := f.Fetch(t.Context(), src, base+"/rebind"); !errors.Is(err, svc.ErrFetchRefused) {
		t.Errorf("rebinding: %v", err)
	}
	if n != 2 || hits.Load() != 0 {
		t.Errorf("%d checks, %d requests", n, hits.Load())
	}
}

func TestTheRequestIsPlain(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	var got http.Header
	var zipped bytes.Buffer
	z := gzip.NewWriter(&zipped)
	_, _ = z.Write([]byte("#!/bin/sh"))
	_ = z.Close()
	f, base := local(t, Options{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header
		w.Header().Set("Set-Cookie", "a=b")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "application/x-sh")
		_, _ = w.Write(zipped.Bytes())
	}))
	b, ct, err := f.Fetch(t.Context(), src, base+"/x.sh")
	if err != nil || ct != "application/x-sh" || !bytes.Equal(b, zipped.Bytes()) {
		t.Fatalf("%q %q %v: the body must come undecoded", b, ct, err)
	}
	if len(got) != 1 || got.Get("User-Agent") != agent {
		t.Fatalf("headers: %v", got)
	}
}

func TestRedirects(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	mux := http.NewServeMux()
	to := func(p, l string) {
		mux.HandleFunc(p, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", l)
			w.WriteHeader(http.StatusFound)
		})
	}
	to("/1", "/2")
	to("/2", "3")
	to("/3", "/4")
	mux.HandleFunc("/4", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "payload") })
	to("/0", "/1")
	to("/loop", "/loop")
	to("/query", "/4?cmd=id")
	to("/inside", "http://169.254.169.254/latest/meta-data/")
	to("/port", other.URL+"/x")
	to("/scheme", "file:///etc/passwd")
	to("/bad", "http://[::1")
	f, base := local(t, Options{PerSource: 100, Total: 100}, mux)
	if b, _, err := f.Fetch(t.Context(), src, base+"/1"); err != nil || string(b) != "payload" {
		t.Errorf("three redirects are allowed: %q %v", b, err)
	}
	for _, p := range []string{"/0", "/loop"} {
		if _, _, err := f.Fetch(t.Context(), src, base+p); err == nil {
			t.Errorf("%s: four redirects are not allowed", p)
		}
	}
	for _, p := range []string{"/query", "/inside", "/port", "/scheme", "/bad"} {
		if _, _, err := f.Fetch(t.Context(), src, base+p); !errors.Is(err, svc.ErrFetchRefused) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if elsewhere.Load() != 0 {
		t.Error("a redirect reached a server the rules forbid")
	}
}

func TestSizeAndStatus(t *testing.T) {
	f, base := local(t, Options{MaxBytes: 1000, PerSource: 100}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fits":
			_, _ = w.Write(make([]byte, 1000))
		case "/declared":
			_, _ = w.Write(make([]byte, 1001))
		case "/endless":
			for {
				if _, err := w.Write(make([]byte, 4096)); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	if b, _, err := f.Fetch(t.Context(), src, base+"/fits"); err != nil || len(b) != 1000 {
		t.Errorf("%d %v", len(b), err)
	}
	at := netip.MustParseAddrPort("127.0.0.1" + strings.TrimPrefix(base, "http://files.example.test"))
	if !f.Reached(at) || f.Reached(netip.AddrPortFrom(at.Addr(), 1)) {
		t.Error("it does not know where it has been")
	}
	var code Status
	if _, _, err := f.Fetch(t.Context(), src, base+"/missing"); !errors.As(err, &code) || code != 404 {
		t.Errorf("a missing file: %v", err)
	}
	for _, p := range []string{"/declared", "/endless", "/missing"} {
		if b, _, err := f.Fetch(t.Context(), src, base+p); err == nil || errors.Is(err, svc.ErrFetchRefused) || b != nil {
			t.Errorf("%s: %d bytes, %v", p, len(b), err)
		}
	}
}

func TestOneRequestAnHour(t *testing.T) {
	var hits atomic.Int32
	f, base := local(t, Options{PerSource: 3, Total: 5}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		time.Sleep(20 * time.Millisecond)
		_, _ = io.WriteString(w, "x")
	}))
	now := time.Now()
	f.now = func() time.Time { return now }
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if b, _, err := f.Fetch(t.Context(), src, base+"/a"); err != nil || string(b) != "x" {
				t.Errorf("%q %v", b, err)
			}
		})
	}
	wg.Wait()
	if hits.Load() != 1 {
		t.Fatalf("%d requests for one URL", hits.Load())
	}
	get := func(a, p string) error {
		_, _, err := f.Fetch(t.Context(), netip.MustParseAddr(a), base+p)
		return err
	}
	for i, c := range []struct {
		from, path string
		ok         bool
	}{{"198.51.100.7", "/b", true}, {"198.51.100.7", "/c", true}, {"198.51.100.7", "/d", false}, {"198.51.100.7", "/a", true}, // from memory
		{"2606:4700:1:2::1", "/e", true}, {"2606:4700:1:2::9", "/f", false}, {"203.0.113.9", "/g", true}} { // the rest of the hour is for those who had nothing
		if err := get(c.from, c.path); (err == nil) != c.ok || err != nil && !errors.Is(err, svc.ErrFetchRefused) {
			t.Errorf("%d: %v", i, err)
		}
	}
	now = now.Add(time.Hour)
	if err := get("198.51.100.7", "/a"); err != nil || hits.Load() != 6 {
		t.Errorf("an hour later: %v, %d requests", err, hits.Load())
	}
	if len(f.pages) != 1 || f.bytes != 1 {
		t.Errorf("%d pages and %d bytes are still held", len(f.pages), f.bytes)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	f, base := local(t, Options{PerSource: 100, Total: 100}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 15<<20)) }))
	for _, p := range []string{"/1", "/2", "/3", "/4", "/5"} {
		if b, _, err := f.Fetch(t.Context(), src, base+p); err != nil || len(b) != 15<<20 {
			t.Fatal(err)
		}
	}
	if f.bytes > keep {
		t.Errorf("%d bytes held", f.bytes)
	}
	if _, _, err := f.Fetch(t.Context(), src, base+"/1"); !errors.Is(err, svc.ErrFetchRefused) {
		t.Errorf("a body that was let go must not be asked for again: %v", err)
	}
}

func TestAtMostFourAtOnceAndCancel(t *testing.T) {
	var now, most atomic.Int32
	free := make(chan struct{})
	f, base := local(t, Options{PerSource: 100}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		most.Store(max(most.Load(), now.Add(1)))
		<-free
		now.Add(-1)
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	for _, p := range strings.Split("abcdefghij", "") {
		wg.Go(func() {
			if _, _, err := f.Fetch(ctx, src, base+"/"+p); err == nil {
				t.Error("a server that never answers was waited for")
			}
		})
	}
	wg.Wait()
	close(free)
	if most.Load() > parallel || most.Load() == 0 {
		t.Errorf("%d at once", most.Load())
	}
}

func FuzzCheck(f *testing.F) {
	for _, s := range []string{"http://example.com/x", "http://[2606:4700::1111]:8080/x", "http://a@b/", "http://1.2.3.4:80", "http://example.com/a.sh?k=" + token} {
		f.Add(s)
	}
	x := New(Options{})
	f.Fuzz(func(t *testing.T, s string) {
		u, err := x.check(src, s)
		if err != nil {
			return
		}
		if u.User != nil || u.RawQuery != "" && !ticket(u.Path, u.RawQuery) || u.Fragment != "" || u.Hostname() == "" || strings.ContainsAny(u.String(), "%\r\n #@&;+") || strings.Count(u.String(), "?") > 1 || strings.Contains(u.Path, "..") {
			t.Fatalf("%q became %q", s, u)
		}
	})
}

// A few sources that ask for what is not there do not use up the hour of others.
func TestOneThatFetchedNothingStillCan(t *testing.T) {
	f, base := local(t, Options{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "x") }))
	nowhere := strings.Replace(base, "files.", "missing.", 1)
	for i := range 20 {
		from := netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})
		for k := range 40 {
			_, _, _ = f.Fetch(t.Context(), from, fmt.Sprintf("%s/%d-%d", nowhere, i, k))
		}
	}
	if b, _, err := f.Fetch(t.Context(), netip.MustParseAddr("203.0.113.9"), base+"/malware.sh"); err != nil || string(b) != "x" {
		t.Errorf("%q %v", b, err)
	}
	if n := len(f.spent); n > 181 { // it is still a limit
		t.Errorf("%d requests", n)
	}
}
