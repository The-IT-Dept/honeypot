// Package dnsd is the authoritative DNS server for the honeypot's own zones. Every name under them leads to the
// honeypot, so a scanner that guesses host names always finds one. It never asks another server anything.
package dnsd

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { svc.Register("dns", New) }

const (
	ttl      = 300
	negative = 60
	maxUDP   = 512  // no reply is longer, whatever the client says it can take: this is no amplifier
	ednsSize = 1232 // what BIND says it can take
	unproven = 2    // how many times its question an answer may be for a source that has not used TCP
)

type server struct {
	d       svc.Deps
	zones   []string // "example.com.", longest first
	ns      []string // for every zone; empty: ns1 and ns2 of the zone itself
	v4, v6  netip.Addr
	any     bool
	txt     func(name string) []string
	sampler sampler
	inner   bool // the site's own, on the control node
	over    atomic.Uint32
}

// New is the factory. Options: name_servers, a list for NS records; public_ipv6, the AAAA answer; any, "true" to
// answer for every name there is and not only those in the zones.
func New(d svc.Deps) (any, error) {
	if d.Machine.Serves() {
		return &server{d: d, inner: true}, nil
	}
	s := &server{d: d, v4: d.Machine.PublicIP.Unmap(), any: d.Options["any"] == "true", txt: func(string) []string { return nil }}
	if s.v4.Is6() {
		s.v4, s.v6 = netip.Addr{}, s.v4
	}
	if v := d.Options["public_ipv6"]; v != "" {
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is6() {
			return nil, fmt.Errorf("dns: public_ipv6 %q is not an IPv6 address", v)
		}
		s.v6 = a
	}
	for _, z := range d.Zones {
		if _, ok := dns.IsDomainName(z); !ok || strings.Trim(z, ".") == "" {
			return nil, fmt.Errorf("dns: %q is not a zone", z)
		}
		s.zones = append(s.zones, dns.CanonicalName(z))
	}
	for _, n := range strings.FieldsFunc(d.Options["name_servers"], func(r rune) bool { return r == ',' || r == ' ' }) {
		if _, ok := dns.IsDomainName(n); !ok {
			return nil, fmt.Errorf("dns: %q is not a name server", n)
		}
		s.ns = append(s.ns, dns.CanonicalName(n))
	}
	if c, ok := d.TLS.(interface{ TXT(name string) []string }); ok { // the certificate manager's DNS-01 records
		s.txt = c.TXT
	}
	return s, nil
}

// MaxReply implements svc.Amplifies.
func (s *server) MaxReply(int) int { return maxUDP }

// Rate implements svc.Paced. One resolver asks for all of its users, and whoever guesses names does it through one.
func (s *server) Rate() (perSecond, burst float64) { return 200, 400 }

// limited is the kind of event that stands for queries above that.
const limited event.Kind = "dns.limited"

// Over implements svc.Paced: every second query gets an empty answer that says to ask again over TCP, which a resolver
// does and a forged address cannot.
func (s *server) Over(p *svc.Packet) []byte {
	turn := s.over.Add(1)%2 == 0
	s.record(p.Sess, event.Event{Kind: limited, Data: map[string]any{}})
	q := new(dns.Msg)
	if !turn || q.Unpack(p.Data) != nil || q.Response || len(q.Question) != 1 {
		return nil
	}
	m := new(dns.Msg)
	m.SetReply(q)
	m.Truncated = true
	out, err := m.Pack()
	if err != nil || len(out) > p.Room {
		return nil
	}
	return out
}

// Packet implements svc.PacketService.
func (s *server) Packet(_ context.Context, p *svc.Packet) []byte {
	if !p.Sess.Unproven() {
		return s.reply(p.Sess, p.Data, maxUDP)
	}
	return s.reply(p.Sess, p.Data, min(maxUDP, unproven*len(p.Data)))
}

// Serve implements svc.Service: DNS over TCP, where each message has its length in front.
func (s *server) Serve(ctx context.Context, c *svc.Conn) {
	c.SetIdle(15 * time.Second)
	var size [2]byte
	for range 200 {
		if n, err := io.ReadFull(c, size[:]); err != nil {
			if n > 0 {
				c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": size[:n]}})
			}
			return
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n < 12 || n > 4096 { // no query is that long: this is some other protocol
			c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": append(size[:], svc.Sniff(c, 510, time.Second)...)}})
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(c, msg); err != nil || ctx.Err() != nil {
			return
		}
		out := s.reply(c.Sess, msg, 0)
		if out == nil {
			return
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
			return
		}
	}
}

// reply answers one message, or returns nil for one that deserves no answer: a response, which could start a loop
// between two servers, or something that is not a query. most is the longest that a datagram may be, and 0 stands for
// TCP. What does not fit is left out and the client told to ask again over TCP, as every resolver does and no forged
// address can. The version is no resolver's business, so a stranger is always told that: it is what amplifiers are
// tried with.
func (s *server) reply(sess *svc.Session, data []byte, most int) []byte {
	tcp := most == 0
	q := new(dns.Msg)
	if err := q.Unpack(data); err != nil || q.Response || len(q.Question) != 1 {
		s.record(sess, event.Event{Kind: event.Payload, Data: map[string]any{"raw": data[:min(len(data), 512)]}})
		return nil
	}
	m := new(dns.Msg)
	m.SetReply(q)
	opt := q.IsEdns0()
	switch {
	case q.Opcode != dns.OpcodeQuery:
		m.Rcode = dns.RcodeNotImplemented
	case opt != nil && opt.Version() != 0:
		m.Rcode = dns.RcodeBadVers // Pack puts its high bits in the OPT record
	default:
		s.answer(m, q.Question[0], tcp)
	}
	s.log(sess, q, m, tcp)
	if opt != nil {
		o := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		o.SetUDPSize(ednsSize)
		m.Extra = append(m.Extra, o)
	}
	m.Compress = true
	if !tcp {
		// Truncate takes nothing below 512 bytes for a limit, so a smaller one is seen to here: a client that is sent to TCP
		// has no use for a part.
		if m.Truncate(maxUDP); m.Len() > most || q.Question[0].Qclass == dns.ClassCHAOS && len(m.Answer) > 0 && most < maxUDP {
			m.Truncated, m.Answer, m.Ns = true, nil, nil
		}
	}
	out, err := m.Pack()
	if err != nil || !tcp && len(out) > max(most, len(data)) {
		return nil
	}
	return out
}

// zoneOf returns the zone name is in. With the option any, a name outside them all is a zone of its own.
func (s *server) zoneOf(name string) (string, bool) {
	var zone string
	for _, z := range s.zones {
		if dns.IsSubDomain(z, name) && len(z) > len(zone) {
			zone = z
		}
	}
	if zone == "" && s.any && name != "." {
		zone = name
	}
	return zone, zone != ""
}

func (s *server) answer(m *dns.Msg, q dns.Question, tcp bool) {
	name := dns.CanonicalName(q.Name)
	if q.Qclass == dns.ClassCHAOS {
		s.chaos(m, q, name)
		return
	}
	if s.inner {
		s.inside(m, q, strings.TrimSuffix(name, "."), tcp)
		return
	}
	zone, ok := s.zoneOf(name)
	if !ok || q.Qclass != dns.ClassINET || q.Qtype == dns.TypeAXFR || q.Qtype == dns.TypeIXFR {
		m.Rcode = dns.RcodeRefused
		return
	}
	m.Authoritative = true
	h := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: ttl}
	add := func(r dns.RR) { m.Answer = append(m.Answer, r) }
	switch q.Qtype {
	case dns.TypeA:
		if s.v4.IsValid() {
			add(&dns.A{Hdr: h, A: s.v4.AsSlice()})
		}
	case dns.TypeAAAA:
		if s.v6.IsValid() {
			add(&dns.AAAA{Hdr: h, AAAA: s.v6.AsSlice()})
		}
	case dns.TypeMX:
		add(&dns.MX{Hdr: h, Preference: 10, Mx: "mail." + zone})
	case dns.TypeTXT:
		for _, t := range s.text(name, zone) {
			r := &dns.TXT{Hdr: h, Txt: []string{t}}
			if strings.HasPrefix(name, "_acme-challenge.") {
				r.Hdr.Ttl = 1
			}
			add(r)
		}
	case dns.TypeNS:
		if name == zone {
			for _, n := range s.servers(zone) {
				add(&dns.NS{Hdr: h, Ns: n})
			}
		}
	case dns.TypeSOA:
		if name == zone {
			add(s.soa(q.Name, zone))
		}
	case dns.TypeANY: // RFC 8482: one record that says no
		add(&dns.HINFO{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeHINFO, Class: dns.ClassINET, Ttl: ttl}, Cpu: "RFC8482"})
	}
	if len(m.Answer) == 0 { // the name exists, as they all do, but has no such record
		m.Ns = append(m.Ns, s.soa(zone, zone))
	}
}

func (s *server) servers(zone string) []string {
	if len(s.ns) > 0 {
		return s.ns
	}
	return []string{"ns1." + zone, "ns2." + zone}
}

func (s *server) soa(owner, zone string) dns.RR {
	at := s.d.Machine.Boot.UTC()
	return &dns.SOA{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl}, Ns: s.servers(zone)[0], Mbox: "hostmaster." + zone,
		Serial: uint32(at.Year()*1000000 + int(at.Month())*10000 + at.Day()*100 + 1), Refresh: 7200, Retry: 900, Expire: 1209600, Minttl: negative}
}

// text returns the TXT records of a name. Those of the mail policy keep others from sending in the zone's name.
func (s *server) text(name, zone string) []string {
	first, _, _ := strings.Cut(name, ".")
	switch {
	case first == "_acme-challenge":
		return s.txt(name)
	case first == "_dmarc":
		return []string{"v=DMARC1; p=reject; adkim=s; aspf=s"}
	case strings.HasPrefix(name, "_"):
		return nil
	case name == zone:
		return []string{"v=spf1 -all", s.verification(zone)}
	}
	return nil // as in any zone with a wildcard address
}

// verification is the record that proved to some service or other whose zone this is.
func (s *server) verification(zone string) string {
	seed, label := s.d.Machine.Seed, "dns/verification/"+zone
	switch seed.Int(label, 4) {
	case 0:
		return "MS=ms" + seed.Digits(label+"/ms", 8)
	case 1:
		return "globalsign-domain-verification=" + token(seed, label, 43)
	case 2:
		return "facebook-domain-verification=" + strings.ToLower(token(seed, label, 30))
	}
	return "google-site-verification=" + token(seed, label, 43)
}

func token(seed identity.Seed, label string, n int) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	r := seed.Rand(label)
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[r.IntN(len(chars))]
	}
	return string(b)
}

// chaos answers the questions about the server itself, as BIND does when nobody has turned them off.
func (s *server) chaos(m *dns.Msg, q dns.Question, name string) {
	var t string
	switch {
	case q.Qtype != dns.TypeTXT && q.Qtype != dns.TypeANY:
	case name == "version.bind.":
		t = world.BIND.Version
	case name == "hostname.bind.":
		t = s.d.Machine.Hostname
	}
	if t == "" {
		m.Rcode = dns.RcodeRefused
		return
	}
	m.Authoritative = true
	m.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassCHAOS}, Txt: []string{t}}}
}

// record logs an event for one query, or for so many of its source's.
func (s *server) record(sess *svc.Session, e event.Event) {
	n := s.sampler.keep(svc.Source(sess.Src.Addr()), sess.Stands())
	if n > 1 {
		e.Data["sampled"] = n
	}
	if n > 0 {
		sess.Log(e)
	}
}

func (s *server) log(sess *svc.Session, q, m *dns.Msg, tcp bool) {
	x := q.Question[0]
	e := event.Event{Kind: event.DNSQuery, Host: strings.TrimSuffix(x.Name, "."), Data: map[string]any{
		"qtype": dns.Type(x.Qtype).String(), "qclass": dns.Class(x.Qclass).String(), "rcode": dns.RcodeToString[m.Rcode], "tcp": tcp, "rd": q.RecursionDesired}}
	switch {
	case x.Qtype == dns.TypeAXFR || x.Qtype == dns.TypeIXFR:
		e.Tags = append(e.Tags, "zone-transfer")
	case x.Qtype == dns.TypeANY || m.Rcode == dns.RcodeRefused && x.Qclass == dns.ClassINET:
		e.Tags = append(e.Tags, "resolver-probe") // somebody looking for open resolvers to use
	case x.Qclass == dns.ClassCHAOS:
		e.Tags = append(e.Tags, "scanner")
	}
	s.record(sess, e)
}
