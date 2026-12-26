package dnsd

import (
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/world"
)

// inside answers for the site's own DNS server, which only the pretend machines reach: the names of the site, both ways,
// and for the rest of the world what names knows of it. Nobody ever limited who may have the whole zone.
func (s *server) inside(m *dns.Msg, q dns.Question, name string, tcp bool) {
	zone := strings.ToLower(s.d.Machine.Domain)
	own := name == zone || strings.HasSuffix(name, "."+zone) || strings.HasSuffix(name, ".in-addr.arpa")
	m.Authoritative, m.RecursionAvailable = own, true
	h := func(name string, kind uint16) dns.RR_Header {
		return dns.RR_Header{Name: dns.Fqdn(name), Rrtype: kind, Class: dns.ClassINET, Ttl: world.ZoneTTL}
	}
	add := func(r dns.RR) { m.Answer = append(m.Answer, r) }
	ns := s.d.Machine.Hostname + "." + zone + "."
	soa := &dns.SOA{Hdr: h(zone, dns.TypeSOA), Ns: ns, Mbox: "hostmaster." + zone + ".", Serial: world.ZoneSerial(s.d.Machine), Refresh: world.ZoneRefresh, Retry: world.ZoneRetry, Expire: world.ZoneExpire, Minttl: world.ZoneTTL}
	switch {
	case q.Qclass != dns.ClassINET:
		m.Rcode = dns.RcodeRefused
	case q.Qtype == dns.TypeAXFR && (name != zone || !tcp):
		m.Rcode = dns.RcodeRefused
	case q.Qtype == dns.TypeAXFR:
		add(soa)
		add(&dns.NS{Hdr: h(zone, dns.TypeNS), Ns: ns})
		site := world.Hosts(s.d.Machine)
		if names.Devices != nil {
			site = append(site, names.Devices(s.d.Machine)...)
		}
		for _, x := range site {
			add(&dns.A{Hdr: h(x.Name+"."+zone, dns.TypeA), A: x.IP.AsSlice()})
		}
		all := world.Aliases(s.d.Machine)
		var l []string
		for n := range all {
			l = append(l, n)
		}
		slices.Sort(l)
		for _, n := range l {
			add(&dns.A{Hdr: h(n+"."+zone, dns.TypeA), A: all[n].AsSlice()})
		}
		add(soa)
	case q.Qtype == dns.TypePTR:
		if n := names.Reverse(s.d, addrOf(name)); n != "" {
			add(&dns.PTR{Hdr: h(name, dns.TypePTR), Ptr: n + "."})
			return
		}
		m.Rcode, m.Ns = dns.RcodeNameError, []dns.RR{soa}
	case name == zone:
		switch q.Qtype {
		case dns.TypeSOA:
			add(soa)
		case dns.TypeANY:
			add(soa)
			add(&dns.NS{Hdr: h(zone, dns.TypeNS), Ns: ns})
		case dns.TypeNS:
			add(&dns.NS{Hdr: h(zone, dns.TypeNS), Ns: ns})
		default:
			m.Ns = []dns.RR{soa}
		}
	default:
		if !strings.Contains(name, ".") {
			m.Rcode = dns.RcodeNameError // it is asked for whole names; whoever asks knows the search list
			return
		}
		x, err := names.Lookup(s.d, nil, "dns", name)
		if err != nil {
			m.Rcode = dns.RcodeServerFailure // nothing leaves here to ask the world
			if errors.Is(err, names.ErrNotFound) || own {
				m.Rcode, m.Ns = dns.RcodeNameError, []dns.RR{soa}
			}
			return
		}
		at := name
		if x.CNAME != "" {
			add(&dns.CNAME{Hdr: h(name, dns.TypeCNAME), Target: dns.Fqdn(x.CNAME)})
			at = x.CNAME
		}
		if q.Qtype == dns.TypeA || q.Qtype == dns.TypeANY {
			for _, a := range x.V4 {
				add(&dns.A{Hdr: h(at, dns.TypeA), A: a.AsSlice()})
			}
		}
		if q.Qtype == dns.TypeAAAA || q.Qtype == dns.TypeANY {
			for _, a := range x.V6 {
				add(&dns.AAAA{Hdr: h(at, dns.TypeAAAA), AAAA: a.AsSlice()})
			}
		}
		if len(m.Answer) == 0 && own {
			m.Ns = []dns.RR{soa}
		}
	}
}

// addrOf is the IPv4 address that a name for a reverse lookup stands for.
func addrOf(name string) netip.Addr {
	l := strings.Split(strings.TrimSuffix(name, ".in-addr.arpa"), ".")
	slices.Reverse(l)
	a, _ := netip.ParseAddr(strings.Join(l, "."))
	return a
}
