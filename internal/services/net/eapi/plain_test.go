package eapi

import (
	"strconv"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world/eos"
)

// The lengths that are written out are right.
func TestPlainAnswers(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	s := App(d, eos.All(d.Machine)[0]).Style
	for _, x := range []string{string(s.Plain), s.Bad} {
		head, body, _ := strings.Cut(x, "\r\n\r\n")
		if !strings.Contains(head+"\r\n", "Content-Length: "+strconv.Itoa(len(body))+"\r\n") {
			t.Errorf("%d bytes behind\n%s", len(body), head)
		}
	}
}
