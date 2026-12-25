package httpx

import (
	"bufio"
	"net"
	"strings"

	"github.com/the-it-dept/honeypot/internal/svc"
)

// Speaks reports whether what comes on c begins with preface, which says that the client speaks another protocol than
// HTTP/1. If it does, the preface has been read; if not, nothing is lost: go on with the connection that it returns.
func Speaks(c *svc.Conn, preface string) (*svc.Conn, bool) {
	br := bufio.NewReaderSize(c, 512)
	up := c.Upgrade(func(net.Conn) net.Conn { return &peeked{Conn: c, r: br} })
	for n := 1; n <= len(preface); n++ {
		if b, err := br.Peek(n); err != nil || !strings.HasPrefix(preface, string(b)) {
			return up, false
		}
	}
	_, _ = br.Discard(len(preface))
	return up, true
}
