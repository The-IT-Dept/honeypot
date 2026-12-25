package dnsd

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

var src = netip.MustParseAddrPort("198.51.100.7:5353")

type fakeTLS struct {
	certs.SelfSigned
	x certs.TXT
}

func (f *fakeTLS) TXT(n string) []string { return f.x.Lookup(n) }

func server4(t testing.TB, change func(*svc.Deps)) (*server, *event.Memory, func()) {
	t.Helper()
	d, mem, stop := testkit.Deps()
	if change != nil {
		change(&d)
	}
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	return s.(*server), mem, stop
}

func query(name string, qtype uint16) *dns.Msg {
	return new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype)
}

// ask sends q as a datagram would arrive, and checks the size of what comes back.
func ask(t testing.TB, s *server, q *dns.Msg) *dns.Msg {
	t.Helper()
	b, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	out := s.Packet(context.Background(), &svc.Packet{Sess: svc.NewSession(s.d.Bus, "dns", src, 53), Data: b})
	if out == nil {
		return nil
	}
	if len(out) > 512 || len(out) > s.MaxReply(len(b)) {
		t.Fatalf("%d bytes for %d", len(out), len(b))
	}
	r := new(dns.Msg)
	if err := r.Unpack(out); err != nil {
		t.Fatal(err)
	}
	if r.Id != q.Id || !r.Response || r.RecursionAvailable || len(r.Question) != 1 || r.Question[0] != q.Question[0] {
		t.Fatalf("bad reply\n%v", r)
	}
	return r
}

func records(l []dns.RR) string {
	var out []string
	for _, r := range l {
		out = append(out, strings.Join(strings.Fields(strings.ReplaceAll(r.String(), "\t", " ")), " "))
	}
	return strings.Join(out, "|")
}

func TestZone(t *testing.T) {
	tl := &fakeTLS{}
	tl.x.Add("_acme-challenge.example.test", "token-one")
	tl.x.Add("_acme-challenge.example.test", "token-two")
	s, _, stop := server4(t, func(d *svc.Deps) {
		d.TLS, d.Options = tl, map[string]string{"public_ipv6": "2001:db8::10", "name_servers": "ns1.example.com, ns2.example.com"}
	})
	defer stop()
	for _, c := range []struct {
		name  string
		qtype uint16
		want  string
	}{
		{"example.test", dns.TypeA, "example.test. 300 IN A 203.0.113.10"},
		{"WwW.ExAmPlE.tEsT", dns.TypeA, "WwW.ExAmPlE.tEsT. 300 IN A 203.0.113.10"}, // the case is echoed: resolvers check it
		{"a.b.c.d.example.test", dns.TypeAAAA, "a.b.c.d.example.test. 300 IN AAAA 2001:db8::10"},
		{"example.test", dns.TypeNS, "example.test. 300 IN NS ns1.example.com.|example.test. 300 IN NS ns2.example.com."},
		{"example.test", dns.TypeMX, "example.test. 300 IN MX 10 mail.example.test."},
		{"_acme-challenge.example.test", dns.TypeTXT, `_acme-challenge.example.test. 1 IN TXT "token-one"|_acme-challenge.example.test. 1 IN TXT "token-two"`},
		{"_dmarc.example.test", dns.TypeTXT, `_dmarc.example.test. 300 IN TXT "v=DMARC1; p=reject; adkim=s; aspf=s"`},
		{"example.test", dns.TypeANY, `example.test. 300 IN HINFO "RFC8482" ""`},
	} {
		r := ask(t, s, query(c.name, c.qtype))
		if got := records(r.Answer); got != c.want || !r.Authoritative || r.Rcode != 0 || len(r.Ns) > 0 {
			t.Errorf("%s %s:\n got %s\nwant %s", c.name, dns.Type(c.qtype), got, c.want)
		}
	}
	soa := ask(t, s, query("example.test", dns.TypeSOA)).Answer[0].(*dns.SOA)
	if soa.Ns != "ns1.example.com." || soa.Mbox != "hostmaster.example.test." || soa.Serial < 2020010100 {
		t.Errorf("%v", soa)
	}
	// The top of the zone has what the top of any zone has, and it is not in the source: a TXT record in a collection of
	// such records would find every install.
	txt := func(s *server) string { return records(ask(t, s, query("example.test", dns.TypeTXT)).Answer) }
	one := txt(s)
	if spf, rest, ok := strings.Cut(one, "|"); !ok || spf != `example.test. 300 IN TXT "v=spf1 -all"` || !regexp.MustCompile(`^example\.test\. 300 IN TXT "(?:[a-z]+-)*(?:verification=\w{30,43}|MS=ms\d{8})"$`).MatchString(rest) {
		t.Errorf("TXT: %s", one)
	}
	other, _, stop2 := server4(t, func(d *svc.Deps) {
		m := *d.Machine
		m.Seed = identity.Seed("another")
		d.Machine = &m
	})
	defer stop2()
	if txt(other) == one {
		t.Errorf("two installs have the same record: %s", one)
	}
	// Every name exists, so a missing type is an empty answer with the SOA, never NXDOMAIN.
	for _, q := range []*dns.Msg{query("x.example.test", dns.TypeCAA), query("example.test", dns.TypeCAA), query("x.example.test", dns.TypeHTTPS), query("x.example.test", dns.TypeSVCB),
		query("x.example.test", dns.TypeTXT), query("a.b.example.test", dns.TypeTXT), query("x.example.test", dns.TypeNS), query("x.example.test", dns.TypeSOA), query("x.example.test", dns.TypeCNAME), query("_acme-challenge.x.example.test", dns.TypeTXT), query("example.test", dns.TypeDNSKEY)} {
		if r := ask(t, s, q); r.Rcode != dns.RcodeSuccess || len(r.Answer) > 0 || len(r.Ns) != 1 || r.Ns[0].Header().Name != "example.test." || r.Ns[0].Header().Rrtype != dns.TypeSOA {
			t.Errorf("%v\n%v", q.Question[0], r)
		}
	}
}

func TestOutsideTheZones(t *testing.T) {
	s, _, stop := server4(t, nil)
	defer stop()
	for _, q := range []*dns.Msg{query("example.com", dns.TypeA), query(".", dns.TypeNS), query(".", dns.TypeANY), query("notexample.test", dns.TypeA), query("test", dns.TypeA),
		query("example.test", dns.TypeAXFR), query("example.test", dns.TypeIXFR)} {
		for _, edns := range []bool{false, true} {
			if edns {
				q.SetEdns0(4096, true)
			}
			b, _ := q.Pack()
			r := ask(t, s, q)
			out, _ := r.Pack()
			if r.Rcode != dns.RcodeRefused || r.Authoritative || len(r.Answer)+len(r.Ns) > 0 || len(out) > len(b) {
				t.Errorf("%d bytes for %d\n%v", len(out), len(b), r)
			}
		}
	}
	s, _, stop2 := server4(t, func(d *svc.Deps) { d.Zones, d.Options = nil, map[string]string{"any": "true"} })
	defer stop2()
	if r := ask(t, s, query("shop.example.com", dns.TypeA)); records(r.Answer) != "shop.example.com. 300 IN A 203.0.113.10" || !r.Authoritative {
		t.Errorf("any: %v", r)
	}
	if r := ask(t, s, query("shop.example.com", dns.TypeAAAA)); r.Rcode != 0 || len(r.Ns) != 1 || r.Ns[0].Header().Name != "shop.example.com." {
		t.Errorf("any, no such record: %v", r)
	}
	if r := ask(t, s, query(".", dns.TypeANY)); r.Rcode != dns.RcodeRefused {
		t.Errorf("the root is what amplifiers are tried with: %v", r)
	}
}

func TestVersionEDNSAndOddities(t *testing.T) {
	s, _, stop := server4(t, nil)
	defer stop()
	q := query("version.bind", dns.TypeTXT)
	q.Question[0].Qclass = dns.ClassCHAOS
	if got := records(ask(t, s, q).Answer); got != `version.bind. 0 CH TXT "`+world.BIND.Version+`"` {
		t.Error(got)
	}
	q = query("x.example.test", dns.TypeA)
	q.SetEdns0(4096, true)
	o := ask(t, s, q).IsEdns0()
	if o == nil || o.UDPSize() != ednsSize || o.Do() || len(o.Option) > 0 {
		t.Errorf("%v", o)
	}
	if ask(t, s, query("x.example.test", dns.TypeA)).IsEdns0() != nil {
		t.Error("an OPT record nobody asked for")
	}
	q.IsEdns0().SetVersion(9)
	b, _ := q.Pack()
	r := new(dns.Msg)
	if err := r.Unpack(s.reply(svc.NewSession(s.d.Bus, "dns", src, 53), b, maxUDP)); err != nil || r.Rcode != dns.RcodeBadVers || len(r.Answer) > 0 {
		t.Errorf("%v %v", err, r)
	}
	q = query("example.test", dns.TypeSOA)
	q.Opcode = dns.OpcodeUpdate
	if r := ask(t, s, q); r.Rcode != dns.RcodeNotImplemented {
		t.Errorf("%v", r)
	}
	// Whatever is not a query is met with silence.
	resp := query("example.test", dns.TypeA)
	resp.Response = true
	two := query("example.test", dns.TypeA)
	two.Question = append(two.Question, two.Question[0])
	for _, m := range []*dns.Msg{resp, two, {}} {
		if b, _ := m.Pack(); s.reply(svc.NewSession(s.d.Bus, "dns", src, 53), b, maxUDP) != nil {
			t.Errorf("answered %v", m)
		}
	}
}

func TestLongestNameFits(t *testing.T) {
	long := strings.Repeat(strings.Repeat("a", 63)+".", 3)
	zone := strings.Repeat("b", 40) + ".test"
	s, _, stop := server4(t, func(d *svc.Deps) { d.Zones = []string{zone} })
	defer stop()
	for _, qt := range []uint16{dns.TypeA, dns.TypeMX, dns.TypeTXT, dns.TypeANY, dns.TypeCAA} {
		if ask(t, s, query(long+zone, qt)) == nil {
			t.Errorf("%s: no answer", dns.Type(qt))
		}
	}
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf("a-long-name-for-a-server-%d.example.com", i))
	}
	s, _, stop2 := server4(t, func(d *svc.Deps) { d.Options["name_servers"] = strings.Join(many, ",") })
	defer stop2()
	if r := ask(t, s, query("example.test", dns.TypeNS)); !r.Truncated {
		t.Error("an answer over 512 bytes must send the client to TCP")
	}
}

func TestTCP(t *testing.T) {
	s, _, stop := server4(t, nil)
	defer stop()
	c, log, wait := svc.ServeTest(s, "dns")
	conn := &dns.Conn{Conn: c}
	for _, n := range []string{"a.example.test", "b.example.test"} {
		if err := conn.WriteMsg(query(n, dns.TypeA)); err != nil {
			t.Fatal(err)
		}
		if r, err := conn.ReadMsg(); err != nil || len(r.Answer) != 1 || r.Answer[0].Header().Name != n+"." {
			t.Fatalf("%v %v", r, err)
		}
	}
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	if b, _ := io.ReadAll(c); len(b) > 0 {
		t.Errorf("%q", b)
	}
	_ = c.Close()
	wait()
	if ev := log.Events(event.DNSQuery); len(ev) != 2 || ev[1].Host != "b.example.test" || ev[1].Data["qtype"] != "A" || ev[1].Data["tcp"] != true {
		t.Errorf("%+v", ev)
	}
	if ev := log.Events(event.Payload); len(ev) != 1 || !strings.HasPrefix(ev[0].Data["raw"].(string), "GET / HTTP") {
		t.Errorf("%+v", ev)
	}
	// A frame that is never finished ends with the connection.
	c, _, wait = svc.ServeTest(s, "dns")
	_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, 4000), 1, 2, 3))
	_ = c.Close()
	wait()
}

func TestFloodIsSampledAndLimited(t *testing.T) {
	s, mem, stop := server4(t, nil)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	r := &svc.Runner{Bus: s.d.Bus, Limits: svc.DefaultLimits}
	go func() { defer close(done); _ = r.ServePacket(ctx, "dns", pc, s) }()
	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := query("x.example.test", dns.TypeA).Pack()
	const all = 3000
	for range all {
		_, _ = c.Write(b)
	}
	n := 0
	buf := make([]byte, 1024)
	for {
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if _, err := c.Read(buf); err != nil {
			break
		}
		n++
	}
	cancel()
	<-done
	if n == 0 || n > all*3/4 {
		t.Errorf("%d replies to %d queries", n, all)
	}
	sess := svc.NewSession(s.d.Bus, "dns", src, 53)
	for range 2020 {
		s.reply(sess, b, maxUDP)
	}
	stop()
	var mine []event.Event
	for _, e := range mem.Events(event.DNSQuery) {
		if e.SrcIP == src.Addr() {
			mine = append(mine, e)
		}
	}
	if len(mine) != always+20 || mine[len(mine)-1].Data["sampled"] != oneIn {
		t.Errorf("%d events for 2020 queries", len(mine))
	}
	for i := range 3 * sources {
		s.sampler.keep(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32), 1)
	}
	if len(s.sampler.seen) > sources {
		t.Errorf("%d sources held", len(s.sampler.seen))
	}
}

func TestLogTagsAndHostileNames(t *testing.T) {
	s, mem, stop := server4(t, nil)
	ask(t, s, query("example.test", dns.TypeAXFR))
	ask(t, s, query("example.com", dns.TypeA))
	ask(t, s, query(`\027[31m\000\255.example.test`, dns.TypeA))
	stop()
	ev := mem.Events(event.DNSQuery)
	if len(ev) != 3 || !slices.Contains(ev[0].Tags, "zone-transfer") || !slices.Contains(ev[1].Tags, "resolver-probe") || ev[1].Data["rcode"] != "REFUSED" {
		t.Fatalf("%+v", ev)
	}
	if ev[2].Host != `\027[31m\000\255.example.test` {
		t.Errorf("%q", ev[2].Host)
	}
}

func TestBadOptions(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	for _, o := range []map[string]string{{"public_ipv6": "1.2.3.4"}, {"public_ipv6": "x"}, {"name_servers": "a..b"}} {
		d.Options = o
		if _, err := New(d); err == nil {
			t.Errorf("%v was taken", o)
		}
	}
	d.Options, d.Zones = nil, []string{"."}
	if _, err := New(d); err == nil {
		t.Error("the root is not a zone of ours")
	}
}

func FuzzReply(f *testing.F) {
	s, _, stop := server4(f, func(d *svc.Deps) { d.Options["any"] = "true" })
	defer stop()
	for _, q := range []*dns.Msg{query("example.test", dns.TypeA), query("a.b", dns.TypeANY), query("example.test", dns.TypeTXT).SetEdns0(512, true)} {
		b, _ := q.Pack()
		f.Add(b)
	}
	f.Add([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1}) // a name that points at itself
	sess := svc.NewSession(event.NewBus(""), "dns", src, 53)
	f.Fuzz(func(t *testing.T, b []byte) {
		out := s.reply(sess, b, maxUDP)
		if len(out) > 512 {
			t.Fatalf("%d bytes", len(out))
		}
		if out != nil && new(dns.Msg).Unpack(out) != nil {
			t.Fatalf("a reply nobody can read: %x", out)
		}
	})
}

// A resolver that asks for a list of names gets more than ten answers a second, and above the limit half of its queries
// are sent to TCP. All of them are counted.
func TestPace(t *testing.T) {
	s, mem, stop := server4(t, nil)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = (&svc.Runner{Bus: s.d.Bus, Limits: svc.DefaultLimits}).ServePacket(ctx, "dns", pc, s)
	}()
	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	const all = 1500
	full, short, none := 0, 0, 0
	for i := range all {
		b, _ := query(fmt.Sprintf("r%d.example.test", i), dns.TypeA).Pack()
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		in := make([]byte, 512)
		n, err := c.Read(in)
		if err != nil {
			none++
			continue
		}
		r := new(dns.Msg)
		switch err := r.Unpack(in[:n]); {
		case err != nil:
			t.Fatal(err)
		case r.Truncated:
			if short++; n > len(b) || len(r.Answer) > 0 {
				t.Fatalf("%d bytes for %d", n, len(b))
			}
		case len(r.Answer) == 1:
			full++
		}
	}
	_ = c.Close()
	cancel()
	<-done
	stop()
	if full < 400 || short == 0 || short+full < all/2 {
		t.Errorf("%d answered, %d sent to TCP, %d not", full, short, none)
	}
	told, over := 0, 0
	for _, e := range mem.Events() {
		n, _ := e.Data["sampled"].(int)
		if told += max(n, 1); e.Kind == limited {
			over += n
		}
	}
	if told < all-oneIn || told > all || over == 0 {
		t.Errorf("the log speaks of %d queries, %d of them over the limit", told, over)
	}
}

// Of a source that may be forged nobody can make a flood: the answer is never more than twice the question, and the
// version, which is what such servers are looked for with, is told over TCP. What a resolver asks about our zones comes
// back at once or sends it to TCP, whose answer is whole, and after that it has everything over UDP.
func TestAStrangerGetsNoMoreThanTwice(t *testing.T) {
	s, _, stop := server4(t, nil)
	defer stop()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Skip("the port is taken for TCP")
	}
	r := &svc.Runner{Bus: s.d.Bus, Limits: svc.DefaultLimits}
	go func() { _ = r.ServePacket(t.Context(), "dns", pc, s) }()
	go func() { _ = r.Serve(t.Context(), "dns", l, s) }()
	version := query("version.bind", dns.TypeTXT)
	version.Question[0].Qclass = dns.ClassCHAOS
	any := query("version.bind", dns.TypeANY)
	any.Question[0].Qclass = dns.ClassCHAOS
	over := func(q *dns.Msg) *dns.Msg {
		c := dns.Client{Timeout: 2 * time.Second}
		b, _ := q.Pack()
		a, _, err := c.Exchange(q, pc.LocalAddr().String())
		if err != nil {
			t.Fatal(q.Question[0], err)
		}
		if a.Compress = true; a.Len() > 2*len(b) {
			t.Errorf("%v: %d bytes for %d", q.Question[0], a.Len(), len(b))
		}
		return a
	}
	for _, edns := range []bool{false, true} {
		for _, q := range []*dns.Msg{version, any} {
			if q = q.Copy(); edns {
				q.SetEdns0(4096, true)
			}
			if a := over(q); !a.Truncated || len(a.Answer) > 0 {
				t.Errorf("a stranger is told the version: %v", a)
			}
		}
		for _, n := range []string{"example.test", "eXaMpLE.tEst", "a.example.test", "wWw.eXample.Test"} {
			q := query(n, dns.TypeA)
			if edns {
				q.SetEdns0(1232, true)
			}
			if a := over(q); a.Truncated || len(a.Answer) != 1 || a.Question[0].Name != q.Question[0].Name || a.Answer[0].Header().Name != q.Question[0].Name {
				t.Errorf("%s: %v", n, a)
			}
		}
		for _, x := range []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeMX, dns.TypeTXT, dns.TypeAAAA} {
			q := query("example.test", x)
			if edns {
				q.SetEdns0(1232, true)
			}
			if a := over(q); a.Rcode != dns.RcodeSuccess || !a.Truncated && len(a.Answer)+len(a.Ns) == 0 {
				t.Errorf("%s: neither an answer nor the way to one: %v", dns.Type(x), a)
			}
		}
	}
	tcp := dns.Client{Net: "tcp", Timeout: 2 * time.Second}
	for _, x := range []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeAAAA} {
		if a, _, err := tcp.Exchange(query("example.test", x), pc.LocalAddr().String()); err != nil || a.Truncated || len(a.Answer)+len(a.Ns) == 0 {
			t.Errorf("%s over TCP: %v %v", dns.Type(x), a, err)
		}
	}
	udp := dns.Client{Timeout: 2 * time.Second}
	for _, q := range []*dns.Msg{version, query("example.test", dns.TypeNS), query("example.test", dns.TypeSOA)} {
		if a, _, err := udp.Exchange(q, pc.LocalAddr().String()); err != nil || a.Truncated || len(a.Answer) == 0 {
			t.Errorf("%v for one that has used TCP: %v %v", q.Question[0], a, err)
		}
	}
}
