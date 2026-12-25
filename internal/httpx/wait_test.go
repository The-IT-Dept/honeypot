package httpx

import (
	"io"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// Each server hangs up on a silent client in its own time: before the first request, and after an answer.
func TestSilenceEnds(t *testing.T) {
	s := *srv
	s.Wait = Wait{First: raced.Limit(100 * time.Millisecond), Next: raced.Limit(400 * time.Millisecond), Late: "too late"}
	for _, x := range []struct {
		name, ask string
		least     time.Duration
		says      string
	}{{"at first", "", s.Wait.First, "too late"}, {"after an answer", "GET /b HTTP/1.1\r\nHost: h\r\n\r\n", s.Wait.Next, ""}} {
		c, _, wait := svc.ServeTest(&s, "http")
		_, _ = io.WriteString(c, x.ask)
		at := time.Now()
		b, _ := io.ReadAll(c)
		_ = c.Close()
		wait()
		if d := time.Since(at); d < x.least || d > x.least+raced.Limit(250*time.Millisecond) || x.says != "" && string(b) != x.says {
			t.Errorf("%s: closed after %s with %q, want %s", x.name, d, b, x.least)
		}
	}
}
