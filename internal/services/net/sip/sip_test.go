package sip

import (
	"regexp"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func request(method, uri, more string) string {
	return method + " " + uri + " SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bK-1;rport\r\nMax-Forwards: 70\r\nTo: \"100\"<sip:100@203.0.113.10>\r\nFrom: \"100\"<sip:100@203.0.113.10>;tag=abc\r\nUser-Agent: friendly-scanner\r\nCall-ID: 12345@192.0.2.9\r\nContact: <sip:100@192.0.2.9:5060>\r\nCSeq: 1 " + method + "\r\nAccept: application/sdp\r\n" + more + "Content-Length: 0\r\n\r\n"
}

var nonce = regexp.MustCompile(`nonce="([^"]+)"`)

func answer(method, uri, reply, password string) string {
	n := nonce.FindStringSubmatch(reply)[1]
	r := wire.MD5(wire.MD5("100:asterisk:"+password) + ":" + n + ":" + wire.MD5(method+":"+uri))
	return `Authorization: Digest username="100",realm="asterisk",nonce="` + n + `",uri="` + uri + `",response="` + r + "\"\r\n"
}

// Over UDP every reply is within the size of what asked for it, and is still one that a client can use.
func TestUDP(t *testing.T) {
	s := wiretest.Make(t, New)
	b, _ := wiretest.Packet(t, s, []byte(request("OPTIONS", "sip:100@203.0.113.10", "")))
	if !strings.HasPrefix(string(b), "SIP/2.0 200 OK\r\n") || !strings.Contains(string(b), ";rport=4000;received=198.51.100.7") {
		t.Errorf("%q", b)
	}
	const uri = "sip:203.0.113.10"
	b, _ = wiretest.Packet(t, s, []byte(request("REGISTER", uri, "")))
	if !strings.HasPrefix(string(b), "SIP/2.0 401 Unauthorized\r\n") {
		t.Fatalf("%q", b)
	}
	b, ev := wiretest.Packet(t, s, []byte(request("REGISTER", uri, answer("REGISTER", uri, string(b), "1234"))))
	if !strings.HasPrefix(string(b), "SIP/2.0 200 OK\r\n") || !strings.Contains(string(b), "expires=60") {
		t.Errorf("%q", b)
	}
	wiretest.Login(t, ev, "100", "1234")
	for _, junk := range []string{"", "x", "SIP/2.0 200 OK\r\nVia: x\r\n\r\n", "OPTIONS x SIP/2.0\r\n\r\n", "OPTIONS sip:x SIP/2.0\r\nVia: " + strings.Repeat("v", 3000) + "\r\n\r\n"} {
		wiretest.Packet(t, s, []byte(junk))
	}
}

func TestTollFraud(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "sip")
	const uri = "sip:00441632960000@203.0.113.10"
	c.Send(request("INVITE", uri, ""))
	got := c.Until("\r\n\r\n")
	if !strings.Contains(got, "Server: "+server+"\r\nContent-Length:  0\r\n") {
		t.Errorf("%q", got)
	}
	c.Send(request("ACK", uri, "") + request("INVITE", uri, answer("INVITE", uri, got, "zz-not-common")))
	if got := c.Until("\r\n\r\n"); !strings.HasPrefix(got, "SIP/2.0 503 Service Unavailable\r\n") {
		t.Errorf("%q", got)
	}
	ev := c.End()
	wiretest.Find(t, ev, event.Forward, func(e event.Event) bool { return e.Data["target"] == "00441632960000" })
	if e := wiretest.Login(t, ev, "100", ""); e.Data["note"] != "sent, not readable" {
		t.Errorf("%+v", e.Data)
	}
	wiretest.Junk(t, wiretest.Make(t, New), "OPTIONS sip:x SIP/2.0\r\nContent-Length: 99999999\r\n\r\n", "OPTIONS sip:x SIP/2.0\r\nContent-Length: -5\r\n\r\n", "OPTIONS sip:x SIP/2.0\r\n"+strings.Repeat("a: b\r\n", 500)+"\r\n")
}

func FuzzPacket(f *testing.F) {
	f.Add([]byte(request("REGISTER", "sip:x", "Authorization: Digest username=\"a\",response=\"b\"\r\n")))
	f.Add([]byte("INVITE sips:1@x SIP/2.0\r\nv: SIP/2.0/UDP x;rport=1\r\n v\r\nt: <sip:a>;tag=x\r\n\r\nbody"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) {
		wiretest.Packet(t, s, b)
		wiretest.Script(t, s.(svc.Service), b)
	})
}
