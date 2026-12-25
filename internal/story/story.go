// Package story invents the organisation the machine belongs to: its name, its people, its projects, how it names
// machines and data, and which products it runs. All of it follows the seed, and the words come in shapes that differ
// too, so that no search for a name or a title finds every install. Anything an install says that is not the text of a
// real product should come from here.
package story

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Seed is where the choices come from: identity.Seed.
type Seed interface {
	Int(label string, n int) int
	Hex(label string, n int) string
}

// Options are what the operator chose instead of the seed. Empty fields are invented.
type Options struct {
	Hostname, Domain       string
	WinHostname, WinDomain string // the domain is a DNS name, or the short one of old
	Organisation           string
	Site                   string // a Code of the sites, or a country's CC
	Network                string // whose the public address is: "AS64500 Example Networks"
	AllBait                bool   // the web root answers as every product it knows
	NoNotes                bool   // no notes that ask automated assistants who they are

	Kept *Kept // what an earlier start chose
}

// Person is somebody who works there.
type Person struct{ First, Last, Login string }

// Name is the person's full name.
func (p Person) Name() string { return p.First + " " + p.Last }

// Story is one install's. Its fields and methods give the same answers every time.
type Story struct {
	Organisation string // "Velmora Robotics", or "Holm & Pereira Imaging"
	Legal        string // with its ending: "Velmora Robotics Pty Ltd"
	Slug         string // "velmora-robotics"
	Short        string // "velmora"
	Site         Site
	Network      string // of the public address, where the operator told us
	Hostname     string
	Domain       string // the network's DNS domain
	WinHostname  string
	WinDomain    string // the NetBIOS name
	WinDNSDomain string
	Project      string // what the machine is mostly for: "kestrel"
	Team         string // "speech"
	Env          string // "prod"
	People       []Person
	Since        time.Time // when the counters began; identity sets it to the boot

	seed    Seed
	kept    *Kept
	units   *units
	theme   []string // code names, this install's first
	machine []string // and those of the machines, of another theme
	scheme  scheme
	places  [3][]string // products on the web, by place
	all     bool
	quiet   bool
}

// New writes the story of a seed.
func New(seed Seed, o Options) *Story {
	s := &Story{seed: seed, kept: o.Kept, all: o.AllBait, quiet: o.NoNotes, units: &units{}}
	s.organisation(o.Organisation)
	places := Sites(o.Site)
	if len(places) == 0 {
		places = sites
	}
	at := s.pick("site", codes(places))
	s.Site = places[max(0, slices.IndexFunc(places, func(p Site) bool { return p.Code == at }))]
	s.Network = o.Network
	s.theme = s.shuffled("theme", codenames[s.n("theme", len(codenames))])
	other := s.n("theme/machines", len(codenames)-1)
	if codenames[other][0] == codenames[s.n("theme", len(codenames))][0] {
		other = len(codenames) - 1
	}
	s.machine = s.shuffled("theme/machines", codenames[other])
	s.Project = s.theme[0]
	s.Team = s.pick("team", strings.Fields("speech vision language retrieval ranking agents perception reasoning multimodal foundation applied alignment robotics simulation forecasting imaging search safety translation planning"))
	s.Env = s.pick("env", envs)
	s.people()
	s.names(o)
	s.products()
	return s
}

// n is a number below n that says which of the shapes in this package it is.
func (s *Story) n(label string, n int) int {
	return s.kept.number("n/"+label, n, func() int { return s.seed.Int("story/"+label, n) })
}

func (s *Story) pick(label string, l []string) string {
	return s.kept.Word("word/"+label, func() string { return l[s.seed.Int("story/"+label, len(l))] })
}

// shuffled is l, whose words have no spaces, in an order of the seed's.
func (s *Story) shuffled(label string, l []string) []string {
	return strings.Fields(s.kept.Word("order/"+label, func() string {
		l := slices.Clone(l)
		for i := len(l) - 1; i > 0; i-- {
			j := s.seed.Int(fmt.Sprintf("story/%s/%d", label, i), i+1)
			l[i], l[j] = l[j], l[i]
		}
		return strings.Join(l, " ")
	}))
}

func (s *Story) organisation(given string) {
	coin := func(label string) string {
		w := s.pick(label+"/a", onsets)
		if s.n(label+"/long", 3) > 0 {
			w += s.pick(label+"/b", middles)
		}
		return tidy(w + s.pick(label+"/c", endings))
	}
	name, field := coin("org"), s.pick("org/field", fields)
	switch s.n("org/shape", 7) {
	case 0:
		s.Organisation, s.Short = name, name
	case 1:
		two := s.shuffled("org/partners", family)
		s.Organisation, s.Short = two[0]+" & "+two[1]+" "+field, two[0]+two[1]
	case 2:
		one := s.pick("org/founder", family)
		s.Organisation, s.Short = one+" "+field, one+field
	case 3:
		w := s.pick("org/word", codenames[s.n("org/words", len(codenames))])
		s.Organisation, s.Short = title(w)+" "+s.pick("org/noun", strings.Fields("Hill Point Bay Creek Bridge Street House Ridge Field Harbour Lane Park Rock Works Yard Peak Valley Cove Reach Row"))+" "+field, ""
		s.Short = strings.Join(strings.Fields(s.Organisation)[:2], "")
	case 4:
		s.Organisation, s.Short = name+" "+field, name+field
	default:
		s.Organisation, s.Short = name+" "+field, name
	}
	if given != "" {
		s.Organisation, s.Short = given, strings.Fields(given)[0]
	}
	s.Legal = s.Organisation + s.pick("org/legal", legal)
	s.Slug, s.Short = Slug(s.Organisation), strings.ReplaceAll(Slug(s.Short), "-", "")
	if s.Short == "" { // a name in another script
		s.Short = strings.ToLower(name)
		s.Slug = s.Short
	}
}

// tidy keeps an invented word pronounceable: no letter three times, no vowel doubled where the parts meet.
func tidy(w string) string {
	var b []rune
	for _, r := range w {
		if n := len(b); n > 0 && unicode.ToLower(b[n-1]) == r && (strings.ContainsRune("aiuyx", r) || n > 1 && b[n-2] == r) {
			continue
		}
		b = append(b, r)
	}
	return string(b)
}

func title(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// Slug makes a name fit for a host name, a path or a bucket: "holm-pereira-imaging".
func Slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-") && r != '\'':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func (s *Story) people() {
	first, last, shape := s.shuffled("people/first", given), s.shuffled("people/last", family), s.n("people/shape", 7)
	taken := map[string]bool{}
	for i := range 40 {
		p := Person{First: first[i], Last: last[i]}
		f, l := strings.ToLower(p.First), strings.ToLower(p.Last)
		p.Login = [...]string{f[:1] + l, f + "." + l, f, f + l[:1], l + f[:1], f[:1] + "." + l, l}[shape]
		if !taken[p.Login] {
			taken[p.Login] = true
			s.People = append(s.People, p)
		}
	}
}

// Codename is the i-th word this organisation names things with; Project is the first.
func (s *Story) Codename(i int) string {
	w := s.theme[i%len(s.theme)]
	if i >= len(s.theme) {
		w += fmt.Sprint(1 + i/len(s.theme))
	}
	return w
}

// Model is the name of the i-th model they trained themselves: "plover-13b-sft-v3".
func (s *Story) Model(i int) string {
	l := fmt.Sprintf("model/%d/", i)
	size := s.pick(l+"size", strings.Fields("1b 3b 7b 8b 9b 13b 14b 24b 30b 32b 34b 70b 72b small base large mini"))
	kind := s.pick(l+"kind", strings.Fields("sft dpo instruct chat it base rm coder embed grpo rl merged distil"))
	last := []string{fmt.Sprintf("v%d", 1+s.n(l+"v", 9)), fmt.Sprintf("v0.%d", 1+s.n(l+"v", 9)), fmt.Sprintf("%02d%02d", 1+s.n(l+"m", 12), 1+s.n(l+"d", 28)), fmt.Sprintf("step%d", 1000*(1+s.n(l+"s", 80))), s.seed.Hex("story/"+l+"h", 6)}[s.n("model/last", 5)]
	parts := [][]string{{s.Codename(i), size, kind, last}, {s.Short, s.Team, size, last}, {s.Codename(i), kind, last}, {s.Short, s.Codename(i), size}}[s.n("model/shape", 4)]
	return strings.Join(parts, s.pick("model/sep", []string{"-", "-", "_"}))
}

// Dataset is the name of the i-th data set: "heron-dialogue-2609".
func (s *Story) Dataset(i int) string {
	l := fmt.Sprintf("dataset/%d/", i)
	what := s.pick(l+"what", strings.Fields("dialogue web code math forum papers books news support speech captions pairs preferences traces synthetic filtered dedup multilingual legal medical tables queries"))
	tail := []string{fmt.Sprintf("2%d%02d", 5+s.n(l+"y", 2), 1+s.n(l+"m", 12)), fmt.Sprintf("v%d", 1+s.n(l+"v", 12)), fmt.Sprintf("%dM", 5*(1+s.n(l+"k", 90))), fmt.Sprintf("%dk", 20*(1+s.n(l+"k", 48)))}[s.n("dataset/tail", 4)]
	parts := [][]string{{s.Codename(i), what, tail}, {what, tail}, {s.Short, what, tail}, {s.Team, what, tail}}[s.n("dataset/shape", 4)]
	return strings.Join(parts, s.pick("dataset/sep", []string{"-", "_", "-"}))
}
