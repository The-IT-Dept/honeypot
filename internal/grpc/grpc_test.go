package grpc_test

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/grpc"
	"github.com/the-it-dept/honeypot/internal/grpc/grpctest"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"

	"context"
	"errors"
	"os"
)

type service struct{ *grpc.Server }

func (s service) Serve(ctx context.Context, c *svc.Conn) {
	c.SetIdle(5 * time.Second)
	if c, ok := httpx.Speaks(c, grpc.Preface); ok {
		s.Server.Serve(ctx, c)
	} else {
		_, _ = io.Copy(c, c)
	}
}

func methods() *grpc.Server {
	left := 3
	return &grpc.Server{Methods: map[string]grpc.Handler{
		"/a.B/Echo": func(c *grpc.Call, m []byte) { c.Send(string(m)); c.End(grpc.OK, "") },
		"/a.B/Fail": func(c *grpc.Call, _ []byte) { c.End(grpc.NotFound, "no such thing: 100%\n") },
		"/a.B/Talk": func(c *grpc.Call, m []byte) { c.Send(string(m)); c.Send("again") },
		"/a.B/File": func(c *grpc.Call, _ []byte) {
			c.Stream(100<<10, func() []byte {
				if left--; left < 0 {
					return nil
				}
				return make([]byte, 100<<10)
			})
		},
	}}
}

func server(t testing.TB) (net.Conn, func()) {
	t.Helper()
	c, _, wait := svc.ServeTest(service{methods()}, "grpc")
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return c, func() { _ = c.Close(); wait() }
}

func TestCalls(t *testing.T) {
	for _, c := range []struct {
		method, in, status, message, last string
		messages, size                    int
		headers                           []string
	}{
		{"/a.B/Echo", strings.Repeat("x", 90000), "0", "", "x", 1, 90000, nil},
		{"/a.B/Fail", "", "5", "no such thing: 100%25%0A", "", 0, 0, nil},
		{"/a.B/File", "", "0", "", "\x00", 3, 300 << 10, nil},
		{"/a.B/None", "", "12", "unknown method None for service a.B", "", 0, 0, nil},
		{"/a.C/None", "", "12", "unknown service a.C", "", 0, 0, nil},
		{"/version", "", "12", `malformed method name: "/version"`, "", 0, 0, nil},
	} {
		conn, done := server(t)
		if len(c.in) > 16000 { // more than a frame has room for
			c.in, c.size = c.in[:16000], 16000
		}
		r := grpctest.Call(t, conn, c.method, c.in, 0)
		done()
		all := strings.Join(r.Messages, "")
		if r.Trailer["grpc-status"] != c.status || r.Trailer["grpc-message"] != c.message || len(r.Messages) != c.messages || len(all) != c.size || !strings.HasSuffix(all, c.last) {
			t.Errorf("%s: %v, %d messages with %d bytes", c.method, r.Trailer, len(r.Messages), len(all))
		}
	}
	conn, done := server(t)
	defer done()
	if r := grpctest.Call(t, conn, "/a.B/Talk", "hello", 2); r.Messages[0] != "hello" || r.Messages[1] != "again" || r.Head["content-type"] != "application/grpc" {
		t.Errorf("%+v", r)
	}
}

// What is not HTTP/2 must reach the service whole, also when it begins like it.
func TestOtherProtocol(t *testing.T) {
	for _, s := range []string{"GET / HTTP/1.1\r\n\r\n", "PRI * HTTP/1.1\r\n\r\n", "P"} {
		c, done := server(t)
		_, _ = io.WriteString(c, s)
		if s != "P" {
			b := make([]byte, len(s))
			if _, err := io.ReadFull(c, b); err != nil || string(b) != s {
				t.Errorf("%q came back as %q, %v", s, b, err)
			}
		}
		done()
	}
}

// A client may not make us keep what it does not take, nor open calls for ever.
func TestLimits(t *testing.T) {
	head := grpctest.Headers(":method", "POST", ":path", "/a.B/Talk", "content-type", "application/grpc")
	for name, s := range map[string]string{
		"large frame":  "\xff\xff\xff\x00\x00\x00\x00\x00\x01",
		"window":       strings.Repeat(grpctest.Frame(8, 0, 0, "\x7f\xff\xff\xff"), 2),
		"even stream":  grpctest.Frame(1, 4, 2, head),
		"bad headers":  grpctest.Frame(1, 4, 1, "\xff\xff\xff\xff\xff\xff"),
		"no headers":   grpctest.Frame(0, 0, 9, "x"),
		"long headers": grpctest.Frame(1, 0, 1, head) + strings.Repeat(grpctest.Frame(9, 0, 1, strings.Repeat("\x80", 16000)), 3),
	} {
		c, done := server(t)
		go func() { _, _ = io.WriteString(c, grpc.Preface+s) }()
		b, err := io.ReadAll(c)
		if err != nil || !strings.Contains(string(b), "\x07\x00\x00\x00\x00\x00") {
			t.Errorf("%s: %q, %v", name, b, err)
		}
		done()
	}
	c, done := server(t)
	defer done()
	go func() {
		_, _ = io.WriteString(c, grpctest.Open()+grpctest.Frame(4, 0, 0, "\x00\x04\x00\x00\x00\x00")+grpctest.Frame(1, 4, 1, head))
		m := grpctest.Frame(0, 0, 1, grpctest.Message(strings.Repeat("x", 16000)))
		for range 3000 { // the answers wait for a window that never opens
			if _, err := io.WriteString(c, m); err != nil {
				return
			}
		}
	}()
	if _, err := io.Copy(io.Discard, c); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the service does not hang up: %v", err)
	}
}

func FuzzServe(f *testing.F) {
	head := grpctest.Headers(":method", "POST", ":path", "/a.B/Echo", "content-type", "application/grpc")
	f.Add(grpctest.Frame(1, 4, 1, head) + grpctest.Frame(0, 1, 1, grpctest.Message("hi")))
	f.Add(grpctest.Frame(1, 0x2c, 1, "\x01\x00\x00\x00\x00\x00"+head+"\x00") + grpctest.Frame(0, 8, 1, "\x01"+grpctest.Message("hi")+"\x00") + grpctest.Frame(3, 0, 1, "\x00\x00\x00\x08"))
	f.Fuzz(func(t *testing.T, s string) { wiretest.Script(t, service{methods()}, []byte(grpctest.Open()+s)) })
}
