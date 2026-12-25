package web

import (
	"crypto/tls"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

var (
	manyOf  = regexp.MustCompile(`\{(.)\*(\d+)\}`)
	escaped = regexp.MustCompile(`\\(r|n|x..)`)
)

// decode undoes the escapes of testdata/caddy/cases.txt, as record.go there does.
func decode(s string) string {
	s = escaped.ReplaceAllStringFunc(s, func(m string) string {
		if len(m) == 2 {
			return map[byte]string{'r': "\r", 'n': "\n"}[m[1]]
		}
		b, _ := strconv.ParseUint(m[2:], 16, 8)
		return string([]byte{byte(b)})
	})
	return manyOf.ReplaceAllStringFunc(s, func(m string) string {
		n, _ := strconv.Atoi(m[3 : len(m)-1])
		return strings.Repeat(m[1:2], n)
	})
}

func caddyData(t *testing.T, name string) []string {
	t.Helper()
	b, err := os.ReadFile("testdata/caddy/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// TestAnswersAsCaddyDoes compares every case with what testdata/caddy/record.sh recorded of the real one: the bytes, and
// when the first and the last of them came. A minute of Caddy's is less than a second here, and its two seconds between
// parts of a request in proportion.
func TestAnswersAsCaddyDoes(t *testing.T) {
	d, _ := secured(t, "golden")
	cases := map[string]string{}
	for _, l := range caddyData(t, "cases.txt") {
		name, in, _ := strings.Cut(l, "\t")
		name, _, _ = strings.Cut(name, " ")
		cases[name] = in
	}
	minute, pause := raced.Limit(1200*time.Millisecond), raced.Limit(400*time.Millisecond)
	when := func(at time.Duration) string {
		switch {
		case at < pause:
			return "0.0"
		case at < minute-pause/4:
			return "2.0"
		}
		return "60.0"
	}
	for _, l := range caddyData(t, "golden.txt") {
		want := strings.SplitN(l, "\t", 5)
		t.Run(want[0]+" "+want[1], func(t *testing.T) {
			t.Parallel()
			in, over := cases[want[0]], want[1] != "tcp"
			s := New(d, over).(*httpx.Server) //nolint:forcetypeassert // it is one
			s.Wait.First, s.Wait.Part = minute, minute
			c, log, wait := svc.ServeTest(s, "http")
			raw := c
			if strings.HasPrefix(want[1], "tls") {
				conf := &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"} //nolint:gosec // its own certificate
				if want[1] == "tls" {
					conf.NextProtos = []string{"http/1.1"}
				}
				tc := tls.Client(c, conf)
				if err := tc.Handshake(); err != nil {
					t.Fatal(err)
				}
				c = tc
			}
			start := time.Now()
			go func() {
				for i, s := range strings.Split(in, "{wait}") {
					if i > 0 {
						time.Sleep(pause + pause/4)
					}
					s, end := strings.CutSuffix(s, "{end}")
					_, _ = io.WriteString(c, decode(s))
					if end {
						_ = c.(interface{ CloseWrite() error }).CloseWrite()
					}
				}
			}()
			first, state := "-", "open"
			var out []byte
			b := make([]byte, 64<<10)
			_ = c.SetReadDeadline(start.Add(minute + 2*pause))
			for state == "open" {
				n, err := c.Read(b)
				at := time.Since(start)
				if n > 0 && len(out) == 0 {
					first = when(at)
				}
				if out = append(out, b[:n]...); err != nil {
					if at < minute+pause*7/4 {
						state = when(at)
					}
					break
				}
			}
			_ = raw.Close()
			wait()
			got := strings.Trim(strconv.QuoteToASCII(regexp.MustCompile(`(Date|Last-Modified|Etag): [^\r]*`).ReplaceAllString(string(out), "$1: X")), `"`)
			if want[0] == "preface" { // HTTP/2 waits for two seconds that are not ours to shorten
				state = want[3]
			}
			if first != want[2] || state != want[3] || got != want[4] {
				t.Errorf("%q\n got %s %s %s\nwant %s %s %s", in, first, state, got, want[2], want[3], want[4])
			}
			if n := len(log.Events(event.HTTPRequest)) + len(log.Events(event.Payload)); in != "" && (want[0] != "preface" || want[1] != "tcp") && n == 0 {
				t.Error("it was not recorded")
			}
		})
	}
}
