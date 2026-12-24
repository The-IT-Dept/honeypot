package redis

import (
	"bufio"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

const (
	maxArgs   = 1024
	maxBulk   = 8 << 20 // of one argument, and of one whole command
	maxInline = 64 << 10
)

// protocolError is what Redis says before it hangs up.
type protocolError string

func (e protocolError) Error() string { return "Protocol error: " + string(e) }

// read returns the next command: an array of bulk strings, or a line of words. An empty line gives no words.
func read(r *wire.Reader) ([]string, error) {
	b, err := r.Peek(1)
	if err != nil {
		return nil, err
	}
	l, err := r.Line(maxInline)
	if errors.Is(err, wire.ErrTooBig) {
		if b[0] == '*' {
			return nil, protocolError("too big mbulk count string")
		}
		return nil, protocolError("too big inline request")
	}
	if err != nil {
		return nil, err
	}
	if b[0] != '*' {
		return words(l)
	}
	n, err := strconv.Atoi(l[1:])
	if err != nil || n > maxArgs {
		return nil, protocolError("invalid multibulk length")
	}
	var out []string
	total := 0
	for range n {
		h, err := r.Line(maxInline)
		if errors.Is(err, wire.ErrTooBig) {
			return nil, protocolError("too big bulk count string")
		}
		if err != nil {
			return nil, err
		}
		if h == "" || h[0] != '$' {
			c := "\r"
			if h != "" {
				c = h[:1]
			}
			return nil, protocolError("expected '$', got '" + wire.OneLine(c, 1) + "'")
		}
		k, err := strconv.Atoi(h[1:])
		if err != nil || k < 0 || total+k > maxBulk {
			return nil, protocolError("invalid bulk length")
		}
		total += k
		a, err := r.Next(k+2, maxBulk+2)
		if err != nil {
			return nil, err
		}
		out = append(out, string(a[:k]))
	}
	return out, nil
}

// words splits an inline command, with redis-cli's quoting.
func words(l string) ([]string, error) {
	var out []string
	for i := 0; ; {
		for i < len(l) && (l[i] == ' ' || l[i] == '\t' || l[i] == 0) {
			i++
		}
		if i >= len(l) || len(out) == maxArgs {
			return out, nil
		}
		var w strings.Builder
		q := byte(0)
	word:
		for ; ; i++ {
			switch {
			case i >= len(l) && q != 0:
				return nil, protocolError("unbalanced quotes in request")
			case i >= len(l) || q == 0 && (l[i] == ' ' || l[i] == '\t'):
				break word
			case q == 0 && (l[i] == '"' || l[i] == '\''):
				q = l[i]
			case l[i] == q && q != 0:
				q = 0
			case l[i] == '\\' && q == '"' && i+1 < len(l):
				i++
				if l[i] == 'x' && i+2 < len(l) {
					if v, err := strconv.ParseUint(l[i+1:i+3], 16, 8); err == nil {
						w.WriteByte(byte(v))
						i += 2
						continue
					}
				}
				if j := strings.IndexByte("nrtba", l[i]); j >= 0 {
					w.WriteByte("\n\r\t\b\a"[j])
				} else {
					w.WriteByte(l[i])
				}
			case l[i] == '\\' && q == '\'' && i+1 < len(l) && l[i+1] == '\'':
				i++
				w.WriteByte('\'')
			default:
				w.WriteByte(l[i])
			}
		}
		out = append(out, w.String())
	}
}

// out writes replies. v3 is RESP3, which a client may ask for with HELLO.
type out struct {
	*bufio.Writer
	v3 bool
}

func (o *out) ok()             { o.simple("OK") }
func (o *out) simple(s string) { _, _ = o.WriteString("+" + s + "\r\n") }
func (o *out) fail(s string)   { _, _ = o.WriteString("-" + wire.OneLine(s, 2048) + "\r\n") }
func (o *out) int(n int)       { _, _ = fmt.Fprintf(o, ":%d\r\n", n) }
func (o *out) bulk(s string)   { _, _ = fmt.Fprintf(o, "$%d\r\n%s\r\n", len(s), s) }
func (o *out) array(n int)     { _, _ = fmt.Fprintf(o, "*%d\r\n", n) }
func (o *out) list(l ...string) {
	o.array(len(l))
	for _, s := range l {
		o.bulk(s)
	}
}

func (o *out) null() {
	if o.v3 {
		_, _ = o.WriteString("_\r\n")
	} else {
		_, _ = o.WriteString("$-1\r\n")
	}
}

// pairs starts a map of n pairs.
func (o *out) pairs(n int) {
	if o.v3 {
		_, _ = fmt.Fprintf(o, "%%%d\r\n", n)
	} else {
		o.array(2 * n)
	}
}
