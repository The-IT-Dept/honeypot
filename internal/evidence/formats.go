package evidence

import (
	"crypto/sha1" //nolint:gosec // version 5 of UUIDs is made with it
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Formats are the forms a list can be written in, with what each is for.
var Formats = [][2]string{
	{"json", "everything, one object to a line"},
	{"blocklist", "addresses alone, one to a line, for a firewall"},
	{"stix", "a bundle of STIX 2.1, for a threat intelligence platform"},
	{"suricata", "rules for Suricata: who comes, and what was fetched from"},
}

// Export writes a list in one of Formats.
func Export(w io.Writer, format string, l []Indicator) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		for _, i := range l {
			if err := enc.Encode(i); err != nil {
				return err
			}
		}
		return nil
	case "blocklist":
		for _, i := range l {
			if i.Kind == IP {
				if _, err := fmt.Fprintln(w, i.Value); err != nil {
					return err
				}
			}
		}
		return nil
	case "stix":
		return stix(w, l)
	case "suricata":
		return suricata(w, l)
	}
	return fmt.Errorf("there is no format %q", format)
}

// stixIndicator is the one kind of object that a bundle of ours has.
type stixIndicator struct {
	Type        string   `json:"type"`
	Spec        string   `json:"spec_version"`
	ID          string   `json:"id"`
	Created     string   `json:"created"`
	Modified    string   `json:"modified"`
	Name        string   `json:"name"`
	Types       []string `json:"indicator_types"`
	Pattern     string   `json:"pattern"`
	PatternType string   `json:"pattern_type"`
	ValidFrom   string   `json:"valid_from"`
}

// names is a namespace of RFC 9562 for IDs made from what an object says: the same thing has the same ID in every
// bundle, so taking one up twice changes nothing. The one that STIX has itself is only for its observables.
var names = [16]byte{0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}

func uuid5(name string) string {
	h := sha1.Sum(append(names[:], name...)) //nolint:gosec // as the RFC has it
	h[6], h[8] = h[6]&0x0f|0x50, h[8]&0x3f|0x80
	s := hex.EncodeToString(h[:16])
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}

func stix(w io.Writer, l []Indicator) error {
	at := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
	objects := []stixIndicator{}
	all := ""
	for _, i := range l {
		name, pattern := stixPattern(i)
		x := stixIndicator{Type: "indicator", Spec: "2.1", ID: "indicator--" + uuid5(pattern), Created: at(i.First), Modified: at(i.Last), Name: name,
			Types: []string{"malicious-activity"}, Pattern: pattern, PatternType: "stix", ValidFrom: at(i.First)}
		all += x.ID + x.Modified
		objects = append(objects, x)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", " ")
	return enc.Encode(map[string]any{"type": "bundle", "id": "bundle--" + uuid5(all), "objects": objects})
}

func stixPattern(i Indicator) (name, pattern string) {
	v := "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(i.Value) + "'"
	addr := func() string {
		if a, err := netip.ParseAddr(i.Value); err == nil && a.Is6() {
			return "[ipv6-addr:value = " + v + "]"
		}
		return "[ipv4-addr:value = " + v + "]"
	}
	switch i.Kind {
	case IP:
		return "Attacking address", addr()
	case File:
		return "Malicious file", "[file:hashes.'SHA-256' = " + v + "]"
	case URL:
		return "Malware download", "[url:value = " + v + "]"
	case Host:
		if _, err := netip.ParseAddr(i.Value); err == nil {
			return "Malware server", addr()
		}
		return "Malware server", "[domain-name:value = " + v + "]"
	case Key: // the standard has no object for this one and the next two
		return "SSH key of an intruder", "[x-ssh-public-key:fingerprint = " + v + "]"
	case Drop:
		return "Where an intruder has loot or reports sent", "[x-loot-drop:value = " + v + "]"
	}
	return "Wallet of an intruder", "[x-cryptocurrency-wallet:address = " + v + "]"
}

const (
	sidFrom = 1_000_000 // where the numbers for local use begin; there are a million
	sidMost = 900_000
	perRule = 100 // addresses
)

// suricata writes a rule for each thing to fetch from, whose number stays the same from one list to the next, and one
// for every hundred addresses. The revision is a day, so that a newer list replaces an older one.
func suricata(w io.Writer, l []Indicator) error {
	taken, asked := map[uint32]bool{}, map[string]bool{}
	sid := func(i Indicator) uint32 {
		b, _ := hex.DecodeString(digest(i.Kind, i.Value))
		n := binary.BigEndian.Uint32(b) % sidMost
		for taken[n] {
			n = (n + 1) % sidMost
		}
		taken[n] = true
		return sidFrom + n
	}
	var err error
	rule := func(format string, a ...any) {
		if err == nil {
			_, err = fmt.Fprintf(w, format+"\n", a...)
		}
	}
	const about = "threshold:type limit, track by_src, count 1, seconds 3600; classtype:%s; sid:%d; rev:%d;)"
	var group []Indicator
	n, files := 0, 0
	flush := func() {
		if len(group) == 0 {
			return
		}
		var addrs []string
		var last time.Time
		for _, i := range group {
			addrs = append(addrs, i.Value)
			if i.Last.After(last) {
				last = i.Last
			}
		}
		rule(`alert ip [%s] any -> $HOME_NET any (msg:"Address seen attacking"; `+about, strings.Join(addrs, ","), "misc-attack", sidFrom+sidMost+n, dayOf(last))
		n++
		group = nil
	}
	for _, i := range l {
		day := dayOf(i.Last)
		switch i.Kind {
		case IP:
			if group = append(group, i); len(group) == perRule {
				flush()
			}
		case File:
			files++
		case Host:
			if _, bad := netip.ParseAddr(i.Value); bad == nil {
				rule(`alert ip $HOME_NET any -> [%s] any (msg:"Traffic to a server that malware is fetched from"; `+about, i.Value, "trojan-activity", sid(i), day)
				continue
			}
			rule(`alert dns $HOME_NET any -> any any (msg:"Question for a server that malware is fetched from"; dns.query; dotprefix; content:"%s"; nocase; endswith; `+about, content("."+i.Value), "trojan-activity", sid(i), day)
		case URL:
			u, bad := url.Parse(i.Value)
			if bad != nil || u.Scheme != "http" || len(u.Path) < 2 || asked[u.Host+u.Path] { // in others nobody on the way sees the path
				continue
			}
			asked[u.Host+u.Path] = true // more of them differ behind the question mark only
			rule(`alert http $HOME_NET any -> any any (msg:"Download of malware"; flow:established,to_server; http.host; content:"%s"; bsize:%d; http.uri; content:"%s"; startswith; `+about,
				content(strings.ToLower(u.Hostname())), len(u.Hostname()), content(u.Path), "trojan-activity", sid(i), day)
		}
	}
	flush()
	if files > 0 {
		rule("# %d hashes of files are not here: Suricata wants those in a list of their own, for filesha256.", files)
	}
	return err
}

// content is a text as a rule has it: what the language of rules has a use for, and all that is not plain, in hex.
func content(s string) string {
	var b strings.Builder
	for i := range len(s) {
		if c := s[i]; c <= ' ' || c > '~' || strings.IndexByte("\";:|\\,()[]", c) >= 0 {
			fmt.Fprintf(&b, "|%02X|", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
