package loot

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file tells a request that carries something out of the machine from one that only asks for something. The first is
// loot, and nobody fetches it; the second is a download, or word to somebody that his command ran.

// about is what is known of a machine that no address may say.
type about struct {
	self  []string        // which machine it is, or which of its neighbours that a visitor gets to, in small letters
	runs  string          // the kernel: a path with that asks for what fits it
	words map[string]bool // what whoami and hostname say, which count where they stand alone
	names []string        // of its world, in small letters without signs: these are only looked for in an address with a query
	bait  string          // the credentials, as they are and wrapped
}

// aboutOf reads it from the machine. The ledger of the machine keeps it.
func aboutOf(m *identity.Machine) *about {
	a := &about{words: map[string]bool{"www-data": true}, runs: strings.ToLower(m.Versions.Kernel)}
	self := []string{m.Hostname, m.WinHostname, m.Domain, m.WinDNSDomain, m.MachineID, m.Serial, m.MAC, m.Versions.Kernel}
	for _, x := range world.Peers(m) {
		if a.self = append(a.self, x.IP.String()); world.Neighbour(m, x.IP) != nil {
			self = append(self, x.Name)
			a.words[strings.ToLower(x.Name)] = true
		}
	}
	for _, s := range self {
		if len(s) >= shortName {
			a.self = append(a.self, strings.ToLower(s))
		}
	}
	for _, s := range []string{m.Hostname, m.WinHostname} {
		a.words[strings.ToLower(s)] = true
	}
	names := []string{m.Hostname, m.WinHostname, m.WinDomain, m.Domain, m.WinDNSDomain}
	if s := m.Story; s != nil {
		names = append(names, s.Slug, s.Short, s.Project)
		for _, p := range s.People {
			names = append(names, p.Login)
		}
	}
	for _, x := range world.Peers(m) {
		names = append(names, x.Name)
	}
	for _, x := range world.Accounts(m) {
		if x.UID == 0 || x.UID >= 1000 && x.UID < 60000 {
			a.words[strings.ToLower(x.Name)] = true
			if x.UID != 0 {
				names = append(names, x.Name)
			}
		}
	}
	for _, s := range names {
		if s = bare(s); len(s) >= shortName {
			a.names = append(a.names, s)
		}
	}
	for _, x := range []netip.Addr{m.PrivateIP, m.WinIP} {
		if x.IsValid() {
			a.self = append(a.self, x.String())
			a.names = append(a.names, spellings(x)...)
		}
	}
	if m.PublicIP.IsValid() { // whoever came here knows it, so it is no loot
		a.names = append(a.names, spellings(m.PublicIP)...)
	}
	var b strings.Builder
	for _, x := range bait.Of(m) {
		if strings.HasPrefix(x.Name, bait.Paper) {
			continue
		}
		v := []byte(x.Value)
		for _, s := range []string{x.Value, base64.RawURLEncoding.EncodeToString(v), base64.RawURLEncoding.EncodeToString(append([]byte{0}, v...)), base64.RawURLEncoding.EncodeToString(append([]byte{0, 0}, v...)), hex.EncodeToString(v)} {
			b.WriteString(s + "\n")
		}
	}
	a.bait = b.String()
	return a
}

// shortName is how long a name is that is looked for inside of others. A shorter one is in too many words.
const shortName = 5

// bare is s in small letters without the signs that people put between the parts of a name.
func bare(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		}
		return -1
	}, s)
}

// spellings are the ways to write an address without a dot, forwards and backwards.
func spellings(a netip.Addr) (l []string) {
	b := a.Unmap().AsSlice()
	for range 2 {
		l = append(l, hex.EncodeToString(b))
		if len(b) == 4 {
			l = append(l, fmt.Sprintf("%d%d%d%d", b[0], b[1], b[2], b[3]), fmt.Sprintf("%03d%03d%03d%03d", b[0], b[1], b[2], b[3]),
				fmt.Sprint(uint32(b[0])<<24|uint32(b[1])<<16|uint32(b[2])<<8|uint32(b[3])))
		}
		slices.Reverse(b)
	}
	return l
}

// maxPieces and maxPiece bound what is looked at of one address.
const (
	maxPieces = 64
	maxPiece  = 8 << 10
)

var (
	// output is how id and the files of accounts begin a line.
	output = regexp.MustCompile(`\buid=\d+\b|^[a-z_][a-z0-9_-]*:[^:\s]*:\d+:\d+:`)
	packed = []string{"\x1f\x8b", "BZh", "\xfd7zXZ", "PK\x03\x04"}
)

// tells reports whether s says something of the machine, be it wrapped. asWord is for a place where a word by itself is
// what somebody put there: the name of a user is one.
func (a *about) tells(s string, asWord bool) bool {
	s = s[:min(len(s), maxPiece)]
	says := func(s string) bool {
		s = strings.TrimSpace(s)
		low := strings.ToLower(s)
		return output.MatchString(s) || asWord && a.words[low] ||
			slices.ContainsFunc(a.self, func(x string) bool { return apart(low, x) })
	}
	return says(s) || strings.ContainsRune(strings.TrimSpace(s), '\n') || slices.ContainsFunc(unwrapped(s), func(b []byte) bool {
		return says(string(b)) || readable(b) || slices.ContainsFunc(packed, func(p string) bool { return len(b) > 8 && strings.HasPrefix(string(b), p) })
	})
}

// apart reports whether x stands in s other than as a piece of a longer word or number: a machine named maple is not meant
// by /maplestory.
func apart(s, x string) bool {
	same := func(a, b byte) bool {
		letter := func(c byte) bool { return c >= 'a' && c <= 'z' }
		digit := func(c byte) bool { return c >= '0' && c <= '9' }
		return letter(a) && letter(b) || digit(a) && digit(b)
	}
	for from := 0; ; {
		i := strings.Index(s[from:], x)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(x)
		if (i == 0 || !same(s[i-1], x[0])) && (end == len(s) || !same(x[len(x)-1], s[end])) {
			return true
		}
		from = i + 1
	}
}

// readable reports whether bytes are a text. Eight that are so by chance are one in three thousand.
func readable(b []byte) bool {
	letters := 0
	for _, c := range b {
		if (c < ' ' || c > '~') && c != '\n' && c != '\t' && c != '\r' {
			return false
		}
		if c|0x20 >= 'a' && c|0x20 <= 'z' {
			letters++
		}
	}
	return len(b) >= 8 && letters >= 3
}

// unwrapped is what s is if it is base 64, base 32 or hexadecimal digits. Nobody says where a piece of base 64 begins.
// Words can be read as either, but what is really that has digits or both kinds of letters.
func unwrapped(s string) (l [][]byte) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	if len(s) < 4 {
		return nil
	}
	if b, err := hex.DecodeString(s[:len(s)&^1]); err == nil && strings.ContainsAny(s, "abcdefABCDEF") { // a time or a number is no text
		l = append(l, b)
	}
	const digits, capitals = "0123456789", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	if b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(s)); err == nil && strings.ContainsAny(s, digits) {
		l = append(l, b)
	}
	if !strings.ContainsAny(s, capitals) || !strings.ContainsAny(s, strings.ToLower(capitals)) {
		return l
	}
	t := strings.NewReplacer("+", "-", "/", "_", " ", "-").Replace(s) // a + in a query is a space
	for i := range min(4, len(t)-3) {
		x := t[i:]
		if len(x)%4 == 1 {
			x = x[:len(x)-1]
		}
		if b, err := base64.RawURLEncoding.DecodeString(x); err == nil {
			l = append(l, b)
		}
	}
	return l
}

// values are those of a query, and the names of them.
func values(query string) (l, names []string) {
	for s := range strings.SplitSeq(query[:min(len(query), maxPiece)], "&") {
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			v = k
		} else {
			names = append(names, k)
		}
		if x, err := url.QueryUnescape(v); err == nil {
			v = x
		}
		if l = append(l, v); len(l) >= maxPieces {
			break
		}
	}
	return l, names
}

// carried is what an address tells of the machine: the pieces of it that do, in the order in which they stand.
func carried(m *identity.Machine, u *url.URL) (l []string) {
	a, host := ledger(m).about, strings.TrimSuffix(u.Hostname(), ".")
	seen := Watched(host)
	if _, err := netip.ParseAddr(host); err != nil {
		l = a.labels(host, seen)
	}
	path := strings.Split(strings.Trim(u.Path, "/"), "/")
	for _, s := range path[:min(len(path), maxPieces)] {
		x := s
		if !seen && a.runs != "" { // /modules/$(uname -r)/x.ko is how one asks for the module that fits
			x = strings.ReplaceAll(s, a.runs, "")
		}
		if a.tells(x, seen) {
			l = append(l, s)
		}
	}
	given, names := values(u.RawQuery)
	for _, s := range names {
		if a.tells(s, false) {
			l = append(l, s)
		}
	}
	for _, s := range given {
		if a.tells(s, true) {
			l = append(l, s)
		}
	}
	if len(l) == 0 {
		s := u.String()
		if accounts.Ours(m, u, nil, nil) || Hides(m, s) || len(Baits(m, []byte(s[:min(len(s), maxPiece)]))) > 0 {
			l = append(l, cmpOr(u.RawQuery, strings.Trim(u.Path, "/"), host))
		}
	}
	return l
}

// labels are those of a name that tell something. Of a long text each label has a part.
func (a *about) labels(host string, asWord bool) (l []string) {
	parts := strings.Split(host[:min(len(host), 255)], ".")
	parts = parts[:max(0, len(parts)-2)]
	for _, s := range parts {
		if a.tells(s, asWord) {
			l = append(l, s)
		}
	}
	if whole := strings.Join(parts, "."); len(l) == 0 && len(parts) > 1 && a.tells(whole, false) {
		l = append(l, whole)
	}
	return l
}

// Carried is what a request without a body carries out of the machine, in its address or in its head, or "".
func Carried(m *identity.Machine, u *url.URL, head http.Header) string {
	l := carried(m, u)
	n := 0
	for k, v := range head {
		if n++; n > maxPieces || k == "Host" {
			continue
		}
		s := strings.Join(v, " ")
		if a := ledger(m).about; a.tells(s, true) || len(Baits(m, []byte(s[:min(len(s), maxPiece)]))) > 0 {
			l = append(l, k+": "+s)
		}
	}
	return event.Cut(strings.Join(l, " "), maxPiece)
}

// Tells reports whether an address may not be asked for since it would tell whoever is there something: what a visitor
// had put into it of the machine or, where it has a query, that it was asked at all if he sees that, any name of the
// pretend world, an address of ours or of the visitor's, or a piece of a credential. zones are the names that this honeypot
// has in DNS.
func Tells(m *identity.Machine, zones []string, src netip.Addr, u *url.URL) bool {
	if len(carried(m, u)) > 0 {
		return true
	}
	if u.RawQuery == "" {
		return false
	}
	if under(u.Hostname(), inspected) {
		return true
	}
	a := ledger(m).about
	names := slices.Clone(a.names)
	for _, z := range zones {
		names = append(names, bare(z))
	}
	if src = src.Unmap(); src.IsValid() {
		names = append(names, spellings(src)...)
	}
	return slices.ContainsFunc([]string{u.Hostname(), u.Path, u.RawQuery}, func(s string) bool {
		all := []string{s}
		for _, b := range unwrapped(s[strings.IndexByte(s, '=')+1:]) {
			all = append(all, string(b))
		}
		for _, x := range all {
			back := []byte(x)
			slices.Reverse(back)
			for _, x := range []string{bare(x), bare(string(back))} {
				if slices.ContainsFunc(names, func(n string) bool { return len(n) >= shortName && strings.Contains(x, n) }) {
					return true
				}
			}
			if a.shares(x) || a.shares(string(back)) {
				return true
			}
		}
		return false
	})
}

// shares reports whether s has a piece of a credential in it.
func (a *about) shares(s string) bool {
	const piece = 10
	s = s[:min(len(s), 512)]
	for i := 0; i+piece <= len(s); i++ {
		if strings.Contains(a.bait, s[i:i+piece]) {
			return true
		}
	}
	return false
}

// watched are more hosts at which somebody sees who asks, and "*." all those under one. They are not played here: nothing
// is asked of them, and that somebody wanted to is recorded.
var watched = strings.Fields("interact.sh *.interact.sh oast.pro oast.live oast.site oast.online oast.fun oast.me requestbin.com *.requestbin.com requestbin.net *.requestbin.net requestb.in *.requestb.in requestcatcher.com *.requestcatcher.com " +
	"*.pipedream.net pipedream.com *.pipedream.com hookbin.com *.hookbin.com postb.in www.postb.in ptsv2.com ptsv3.com beeceptor.com *.beeceptor.com mockbin.org *.mockbin.org webhook.cool *.webhook.cool typedwebhook.tools *.typedwebhook.tools hookdeck.com *.hookdeck.com " +
	"canarytokens.com *.canarytokens.com canarytokens.org *.canarytokens.org iplogger.org *.iplogger.org iplogger.com *.iplogger.com iplogger.ru 2no.co yip.su grabify.link *.grabify.link " +
	"*.burpcollaborator.net *.oastify.com *.bxss.me *.xss.ht *.eyes.sh *.dnslog.link *.dnslog.cn *.ceye.io *.requestrepo.com")

// private are those of them of which each visitor has his own.
var private = slices.DeleteFunc(slices.Clone(watched), func(h string) bool { return h[0] != '*' })

// inspected are the tunnels whose owner has a list of all that was asked through them.
var inspected = strings.Fields("*.ngrok-free.app *.ngrok-free.dev *.ngrok.app *.ngrok.dev *.ngrok.io *.ngrok.pizza *.localtonet.com")

// under reports whether a host is one of l.
func under(host string, l []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return slices.ContainsFunc(l, func(h string) bool {
		all, ok := strings.CutPrefix(h, "*")
		return host == h || ok && strings.HasSuffix(host, all)
	})
}

// Watched reports whether a host is there to tell its owner who asks. That is all that a visit to it is for.
func Watched(host string) bool {
	return under(host, watched) || under(host, noted) || under(host, []string{"webhook.site", "*.webhook.site"})
}
