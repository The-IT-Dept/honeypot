package evidence

import (
	"cmp"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/fetch"
	"github.com/the-it-dept/honeypot/internal/source"
)

// IP is the kind of an indicator that is an address. The others are kinds of marks.
const IP = "ip"

// Indicator is something that others can look for or block.
type Indicator struct {
	Kind     string    `json:"kind"`
	Value    string    `json:"value"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Networks int       `json:"networks"`       // that had it: for a file or an address to fetch from, at least; settled is as far as it counts
	What     []string  `json:"what,omitempty"` // an address did
	Campaign string    `json:"campaign,omitempty"`
}

// Indicators are all that the casebook and the log have since a time, by kind and value. A link to a public code host is
// none: whoever blocks that blocks his own staff.
func (c *Casebook) Indicators(since time.Time, s *Sources) []Indicator {
	var out []Indicator
	in := map[netip.Prefix]string{}
	for _, x := range c.everything(since) {
		id := ""
		if x.Sessions > 1 {
			id = x.ID
			for _, o := range x.From {
				in[o.Net] = id
			}
		}
		for _, m := range x.Marks {
			if m.Kind == Script || m.Last.Before(since) || m.Kind == URL && common(hostOf(m.Value)) {
				continue
			}
			if m.Kind == Host && !blockable(m.Value) || c.ours(m.Mark) {
				continue
			}
			out = append(out, Indicator{Kind: m.Kind, Value: m.Value, First: m.First, Last: m.Last, Networks: len(m.Nets), Campaign: id})
		}
	}
	if s != nil {
		for a, d := range s.m {
			if d.last.Before(since) {
				continue
			}
			out = append(out, Indicator{Kind: IP, Value: a.String(), First: d.first.UTC(), Last: d.last.UTC(), Networks: 1, What: slices.Sorted(maps.Keys(d.what)), Campaign: in[source.Of(a)]})
		}
	}
	sortIndicators(out)
	return out
}

// ours reports whether a mark is a host, a key or a wallet of our own site, or may be: a host whose name is not all there.
func (c *Casebook) ours(m Mark) bool {
	switch m.Kind {
	case Host:
		return c.Own(m.Value) || unnamed(m.Value)
	case URL:
		h := hostOf(m.Value)
		return c.Own(h) || unnamed(h)
	case Key:
		return c.Own(m.Value + OwnKey)
	case Wallet:
		return c.Own(strings.ToLower(m.Value) + OwnWallet)
	}
	return false
}

func sortIndicators(l []Indicator) {
	slices.SortFunc(l, func(a, b Indicator) int { return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Value, b.Value)) })
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// blockable reports whether a host can be blocked without cutting off a network of one's own.
func blockable(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		return fetch.Public(a)
	}
	return !Local(host)
}

// Public is what of a list can be given to anybody. Whoever reads it learns neither which sensor it came from nor what
// is on that: only what several unrelated networks brought is in it, so that nobody finds a thing in it that he showed
// to one address only; nothing in it holds a word of ours; and times are weeks. content returns a file that was kept.
//
// Somebody who shows the same thing from many networks and then reads the list still learns that one of its sensors is
// where he showed it. There is no list of which that is not true.
func Public(l []Indicator, camps []Campaign, ours *Words, content func(sum string) ([]byte, bool)) []Indicator {
	big := map[string]bool{}
	for _, x := range camps {
		big[x.ID] = x.Networks >= settled
	}
	week := func(t time.Time) time.Time {
		d := t.UTC().Truncate(24 * time.Hour)
		return d.AddDate(0, 0, -(int(d.Weekday())+6)%7)
	}
	seen := map[Mark]bool{}
	var out []Indicator
	for _, i := range l {
		switch i.Kind {
		case IP:
			if !big[i.Campaign] {
				continue
			}
		case URL:
			u, err := url.Parse(i.Value)
			if err != nil {
				continue
			}
			// What stands behind a question mark is where stolen things and names of victims are sent.
			i.Value = (&url.URL{Scheme: strings.ToLower(u.Scheme), Host: strings.ToLower(u.Host), Path: u.Path}).String()
			if !ordinary(u.Hostname()) || !ordinary(u.Path) {
				continue
			}
		case Host:
			if !ordinary(i.Value) {
				continue
			}
		case Drop:
			if !numbered.MatchString(i.Value) {
				continue // a mailbox or a topic may have somebody's name
			}
		case File:
			b, kept := content(i.Value)
			if !kept || ours.In(string(b)) {
				continue // it may have been put together here, out of what lay about
			}
		}
		if i.Kind != IP && i.Networks < settled || ours.In(i.Value) || seen[Mark{i.Kind, i.Value}] {
			continue
		}
		seen[Mark{i.Kind, i.Value}] = true
		out = append(out, Indicator{Kind: i.Kind, Value: i.Value, First: week(i.First), Last: week(i.Last), Networks: min(i.Networks, settled)})
	}
	sortIndicators(out)
	return out
}

var (
	numbered = regexp.MustCompile(`^(?:telegram|discord) (?:bot|webhook) \d+$`)

	spelt = regexp.MustCompile(`^[A-Za-z0-9._~/-]*$`)
	// given is a part of a name that people give a file or a host: a word, a word with a small number after it, a small
	// number, or a kind of processor. What machines give each other has its figures among the letters.
	given = regexp.MustCompile(`^(?:[A-Z]?[a-z]+\d{0,2}|[A-Z]+\d{0,2}|\d{1,3}|x86|i[3-6]86|aarch64|arm64|amd64|armv?\d[a-z]{0,3}|ppc64(?:le)?|riscv64|s390x?|mips(?:32|64)?(?:el|le)?|sha256|md5|mp[34]|[bt]z2|7z|\d\dbit)$`)
	// pod is a name with the ending that Kubernetes puts there, which has no vowels.
	pod = regexp.MustCompile(`-[bcdfghjklmnpqrstvwxz2456789]{5}$`)
)

// ordinary reports whether a host or a path is one that somebody typed. In all others there may be a key, a number of a
// machine or a whole file, in clear or in some code: what our services say is not known here, so nothing that could be
// from them gets through.
func ordinary(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if !spelt.MatchString(s) || strings.Contains(Shape(strings.ReplaceAll(s, "/", " ")), "<id>") {
		return false
	}
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' }) {
		for _, w := range strings.FieldsFunc(p, func(r rune) bool { return strings.ContainsRune("._~-", r) }) {
			if !given.MatchString(w) {
				return false
			}
		}
		if pod.MatchString(p) {
			return false
		}
	}
	for _, r := range readings(s)[1:] {
		if !strings.ContainsFunc(r, func(c rune) bool { return c < ' ' && c != '\n' && c != '\t' || c > '~' }) {
			return false // it was text before it was put in code
		}
	}
	return true
}

// Words are those that only this machine has: its names, addresses, people, credentials and the hashes of its files.
type Words struct {
	by map[[wordKey]byte][]string // by their beginning
}

const wordKey = 5 // bytes; shorter words are in every text

// NewWords takes the words that are in ours and not in theirs, which is the same of another machine, and those of more
// whoever else has them.
func NewWords(ours, theirs, more []string) *Words {
	other := map[string]bool{}
	for _, s := range theirs {
		for w := range words(s) {
			other[w] = true
		}
	}
	x := &Words{by: map[[wordKey]byte][]string{}}
	done := map[string]bool{}
	for i, s := range slices.Concat(more, ours) {
		for w := range words(s) {
			// Bytes that are no text are all the same sign in small letters, which whatever else is no text then has too.
			if !done[w] && (i < len(more) || !other[w]) && !strings.ContainsRune(w, utf8.RuneError) {
				done[w] = true
				k := [wordKey]byte([]byte(w[:wordKey]))
				x.by[k] = append(x.by[k], w)
			}
		}
	}
	return x
}

// words calls yield with the words of a text in small letters: each run that has no space or quote in it, such as an
// address, a path or a password with a sign in it, the parts of that, and the longer of the parts of those.
func words(s string) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		cut := func(s, signs string) []string {
			return strings.FieldsFunc(s, func(r rune) bool { return r <= ' ' || strings.ContainsRune(signs, r) })
		}
		for _, f := range cut(strings.ToLower(s), "\"'`<>()[]{},;|") {
			if f = strings.Trim(f, ".:=&?/"); len(f) < wordKey {
				continue
			}
			if len(f) <= 200 && !yield(f) {
				return
			}
			for _, p := range cut(f, "/=:@&?#$%*!~^\\") {
				if p = strings.Trim(p, "."); len(p) < wordKey || p == f {
					continue
				}
				if len(p) <= 200 && !yield(p) {
					return
				}
			}
			for _, p := range cut(f, "/=:@&?#$%*!~^\\._+-") {
				if len(p) >= 8 && len(p) <= 200 && p != f && !yield(p) {
					return
				}
			}
		}
	}
}

// In reports whether any of the words is anywhere in a text, plain or as web addresses, base 64 and hex have it.
func (x *Words) In(s string) bool {
	if x == nil || len(x.by) == 0 {
		return false
	}
	return slices.ContainsFunc(readings(s), x.plain)
}

func (x *Words) plain(s string) bool {
	s = strings.ToLower(s)
	for i := 0; i+wordKey <= len(s); i++ {
		for _, w := range x.by[[wordKey]byte([]byte(s[i:i+wordKey]))] {
			if strings.HasPrefix(s[i:], w) {
				return true
			}
		}
	}
	return false
}

// Len is how many words there are.
func (x *Words) Len() (n int) {
	for _, l := range x.by {
		n += len(l)
	}
	return n
}
