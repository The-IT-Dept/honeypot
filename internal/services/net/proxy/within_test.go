package proxy

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	_ "github.com/the-it-dept/honeypot/internal/cmds/sys" // what the programs of the machine find outside
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

// login is how the miners of one family begin.
var login = `{"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"4` + strings.Repeat("A", 94) + `.r1","pass":"x","agent":"m/1","algo":["rx/0"]}}` + "\n"

// Whoever goes by a proxy of the machine gets where he gets without it.
func TestAPoolBehindTheProxies(t *testing.T) {
	d, mem, stop := testkit.Deps()
	defer stop()
	if !Open(d) {
		t.Fatal("the web proxy of this machine asks for a login")
	}
	from := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22)
	join := func(name string, port uint16, s any) (net.Conn, *bufio.Reader) {
		t.Helper()
		c, err := svc.JoinLocal(t.Context(), from, port, name, s.(svc.Service))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		return c, bufio.NewReader(c)
	}
	mines := func(c net.Conn, r *bufio.Reader) {
		t.Helper()
		_, _ = io.WriteString(c, login)
		if l, err := r.ReadString('\n'); !strings.Contains(l, `"status":"OK"`) {
			t.Errorf("%q %v", l, err)
		}
		_ = c.Close()
	}
	web, socks := wiretest.With(t, NewHTTP, d), wiretest.With(t, NewSOCKS, d)
	c, r := join("http-proxy", 3128, web)
	_, _ = io.WriteString(c, "CONNECT xmr-eu.example.org:3333 HTTP/1.1\r\nHost: xmr-eu.example.org:3333\r\n\r\n")
	if l, _ := r.ReadString('\n'); !strings.Contains(l, " 200 ") {
		t.Fatalf("%q", l)
	}
	for l := "x"; strings.TrimSpace(l) != ""; {
		l, _ = r.ReadString('\n')
	}
	mines(c, r)
	c, r = join("socks5", 1080, socks)
	_, _ = io.WriteString(c, "\x05\x01\x00")
	_, _ = io.CopyN(io.Discard, r, 2)
	_, _ = io.WriteString(c, "\x05\x01\x00\x03\x12xmr-eu.example.org\x0d\x05")
	b := make([]byte, 10)
	if _, err := io.ReadFull(r, b); err != nil || b[1] != 0 {
		t.Fatalf("%x %v", b, err)
	}
	mines(c, r)
	// What refuses without a proxy refuses behind one, and what is silent is.
	for to, want := range map[string]string{"xmr-eu.example.org:3306": "ERR_CONNECT_FAIL 111", "1.1.1.1:81": "ERR_CONNECT_FAIL 110"} {
		c, r = join("http-proxy", 3128, web)
		_, _ = io.WriteString(c, "CONNECT "+to+" HTTP/1.1\r\nHost: "+to+"\r\nConnection: close\r\n\r\n")
		if l, _ := io.ReadAll(r); !strings.HasPrefix(string(l), "HTTP/1.1 503 ") || !strings.Contains(string(l), want) {
			t.Errorf("%s: %q", to, l)
		}
		_ = c.Close()
	}
	// One who comes from outside is served as well.
	o := tunnel(t, socks, "xmr-eu.example.org", 3333)
	o.Send(login)
	if l := o.Until("\n"); !strings.Contains(l, `"status":"OK"`) {
		t.Errorf("%q", l)
	}
	if e := wiretest.Find(t, o.End(), event.Mining, func(event.Event) bool { return true }); e.Data["pool"] != "xmr-eu.example.org:3333" || e.Data["worker"] != "r1" {
		t.Errorf("%v", e.Data)
	}
	stop()
	n := 0
	for _, e := range mem.Events() {
		if e.Kind == event.Mining {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d logins of two from inside", n)
	}
}
