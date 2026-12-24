package story

import (
	"fmt"
	"strconv"
	"strings"
)

// scheme is how the organisation numbers its GPU machines.
type scheme struct {
	stem  string // before the number
	tail  string // after it
	self  int
	width int
	step  int  // racks count in units
	hex   bool // a serial number instead of a number
	pets  bool // a word instead
}

// name gives machine number n.
func (c scheme) name(n int) string { return c.stem + fmt.Sprintf("%0*d", c.width, n) + c.tail }

// zones are endings that nobody can register, so that no name of ours is somebody else's.
var zones = strings.Fields("internal internal lan local corp intra private intranet localdomain")

func (s *Story) names(o Options) {
	org, site := s.Short, s.Site.Code
	num := fmt.Sprint(1 + s.n("site/num", 4))
	role := s.pick("host/role", roles)
	zone, dept := s.pick("zone", zones), s.pick("dept", strings.Fields("corp hq ai ml gpu hpc prod infra eng research lab rnd ops dc cluster platform data core int net sys tech office"))
	s.Domain = [...]string{org + "." + zone, site + num + "." + org + "." + zone, dept + "." + org + "." + zone, org + "-" + dept + "." + zone, site + "." + dept + "." + zone,
		dept + "." + zone, site + num + "." + zone, org + dept + "." + zone, site + "-" + org + "." + zone}[s.n("domain/shape", 9)]
	if o.Domain != "" {
		s.Domain = strings.ToLower(strings.Trim(o.Domain, "."))
	}

	c := scheme{self: 1 + s.n("host/num", 60), width: 1 + s.n("host/width", 3), step: 1}
	sep := s.pick("host/sep", []string{"", "-", "-"})
	switch s.n("host/shape", 11) {
	case 0:
		c.stem = role + "-" + site + num + "-"
	case 1:
		c.stem = role + sep
	case 2:
		c.stem = site + num + "-" + role + sep
	case 3:
		c.stem = site + role + sep
	case 4:
		c.stem = strings.TrimRight(org[:min(len(org), 10)], "-") + "-" + role + sep
	case 5:
		c.stem, c.width, c.step = fmt.Sprintf("%s-r%02du", role, 1+s.n("host/rack", 40)), 2, 10
		c.self = 2 + 10*s.n("host/unit", 4)
	case 6:
		c.stem, c.hex = role+"-", true
	case 7:
		c.stem = s.Env + "-" + role + sep
	case 8:
		c.stem, c.tail = role+sep, "-"+site
	default:
		c.pets = true
	}
	given := strings.ToLower(o.Hostname)
	if given != "" {
		digits := given[len(strings.TrimRight(given, "0123456789")):]
		if n, err := strconv.Atoi(digits); err == nil && len(digits) < 5 {
			c = scheme{stem: strings.TrimSuffix(given, digits), self: n, width: len(digits), step: 1}
		} else { // a word, whose neighbours are words
			c = scheme{pets: true}
		}
	}
	s.scheme = c
	if s.Hostname = given; given == "" {
		s.Hostname = s.node(0)
	}

	word, code := strings.ToUpper(s.pick("win/word", strings.Fields("render ws gpuws sim vdi cad desk studio app sql file dc term build edit vfx draft model bench rds lab eng stage review paint"))), strings.ToUpper(s.seed.Hex("story/win/code", 12))
	random := func(n int) string { // of the letters Windows uses for the names it makes up
		b := make([]byte, n)
		for i := range b {
			b[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[s.n(fmt.Sprintf("win/random/%d", i), 36)]
		}
		return string(b)
	}
	up := strings.ToUpper(org[:min(len(org), 6)])
	n := 1 + s.n("win/num", 40)
	s.WinHostname = [...]string{"WIN-" + random(11), "WIN-" + random(11), "DESKTOP-" + random(7), word + fmt.Sprintf("%02d", n), up + "-" + word + fmt.Sprintf("%02d", n), strings.ToUpper(site) + "-" + word + "-" + fmt.Sprint(n), word + "-" + code[:5],
		strings.ToUpper(s.machine[len(s.machine)-1])}[s.n("win/shape", 8)]
	if o.WinHostname != "" {
		s.WinHostname = strings.ToUpper(o.WinHostname)
	}
	s.WinHostname = s.WinHostname[:min(len(s.WinHostname), 15)] // as long as NetBIOS allows

	short := strings.ToUpper(org[:min(len(org), 12)])
	s.WinDomain = [...]string{short, short, up + "AD", "AD", strings.ToUpper(dept), up + strings.ToUpper(dept)}[s.n("win/domain", 6)]
	s.WinDomain = s.WinDomain[:min(len(s.WinDomain), 15)]
	rest := s.Domain
	if strings.Count(rest, ".") > 1 || s.WinDomain == short && strings.Contains(rest, ".") {
		_, rest, _ = strings.Cut(rest, ".")
	}
	if s.WinDNSDomain = strings.ToLower(s.WinDomain) + "." + rest; strings.HasPrefix(rest, strings.ToLower(s.WinDomain)+".") {
		s.WinDNSDomain = rest
	}
	if o.WinDomain != "" {
		first, _, dotted := strings.Cut(o.WinDomain, ".")
		if s.WinDomain, s.WinDNSDomain = strings.ToUpper(first[:min(len(first), 15)]), strings.ToLower(o.WinDomain); !dotted {
			s.WinDNSDomain += "." + rest
		}
	}
}

// node is the i-th GPU machine; the 0th is this one.
func (s *Story) node(i int) string {
	c := s.scheme
	switch {
	case c.pets:
		return s.machine[i%len(s.machine)]
	case c.hex:
		return c.stem + s.seed.Hex(fmt.Sprintf("story/host/%d", i), 6)
	case i == 0:
		return c.name(c.self)
	}
	first := c.self - c.step*s.n("host/before", 4) // some of the neighbours have smaller numbers
	for first < 1 {
		first += c.step
	}
	n := first + c.step*(i-1)
	if n >= c.self {
		n += c.step
	}
	return c.name(n)
}

// Node is the name of the i-th neighbour with GPUs, from 1. No two are the same, and none is this machine.
func (s *Story) Node(i int) string {
	if n := s.node(i); n != s.Hostname || i == 0 {
		return n
	}
	return s.node(len(s.machine) - 2) // the configured name is one of ours
}

// Nodes is a pattern for ~/.ssh/config that covers this machine and its first n neighbours.
func (s *Story) Nodes(n int) string {
	if c := s.scheme; !c.pets {
		return c.stem + "*"
	}
	l := []string{s.Hostname}
	for i := range n {
		l = append(l, s.Node(i+1))
	}
	return strings.Join(l, " ")
}

// Host is the name of the machine that does a job: bastion, monitor, head, storage, registry, git, mail, database,
// backup, dns, build, directory, proxy or files.
func (s *Story) Host(job string) string {
	l, ok := jobs[job]
	if !ok {
		l = []string{job}
	}
	w := s.pick("job/"+job, l)
	switch s.n("job/prefix", 5) {
	case 0:
		w = s.Site.Code + "-" + w
	case 1:
		w = s.Short[:min(len(s.Short), 4)] + "-" + w
	}
	return w + [...]string{"01", "1", "-01", "-1", ""}[s.n("job/number", 5)]
}

// FQDN is a name with the network's domain.
func (s *Story) FQDN(host string) string { return host + "." + s.Domain }
