package evidence

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

// TestNoBaitIsGivenAway puts every value that a visitor can have from the machine, in every form in which a program sends
// it home, into everything that a public list is made of.
func TestNoBaitIsGivenAway(t *testing.T) {
	now := time.Now()
	first := now.Add(-1000 * time.Hour)
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r <= ' ' || strings.ContainsRune("\"'`,;()[]{}<>=|&$\\/:?@", r) })
	}
	m := identity.New(identity.Seed("the one that runs here"), "b300", netip.MustParseAddr("9.9.9.9"), first)
	w := Ours(m, now, "sensor-7", "operator@example.net")
	if w.Len() < 1000 {
		t.Fatalf("only %d words", w.Len())
	}
	values := []string{m.FQDN(), m.Domain, m.Hostname, "9.9.9.9", "sensor-7", "operator@example.net"}
	bait := reflect.ValueOf(world.Bait(m))
	for i := range bait.NumField() {
		values = append(values, bait.Field(i).String())
	}
	for _, h := range world.Peers(m) {
		values = append(values, h.IP.String())
	}
	other := map[string]bool{} // what several machines have gives nobody away
	for _, seed := range []string{hash([]byte("the one that runs here")), "another"} {
		for _, s := range texts(identity.New(identity.Seed(seed), "", netip.MustParseAddr("9.9.9.10"), first), now) {
			for _, f := range split(strings.ToLower(s)) {
				other[strings.Trim(f, ".:")] = true
			}
		}
	}
	for _, s := range texts(m, now) {
		for _, f := range split(s) {
			f = strings.Trim(f, ".:")
			if len(f) >= 8 && len(f) <= 100 && !other[strings.ToLower(f)] && strings.ContainsAny(f, "0123456789") && !isDate(f) {
				values = append(values, f)
			}
		}
	}
	seen := map[string]bool{}
	var in []Indicator
	var from []string // the value each has in it
	add := func(kind, value, v string) {
		in = append(in, Indicator{Kind: kind, Value: value, Networks: settled, First: first, Last: first})
		from = append(from, v)
	}
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		b64, hexed := base64.StdEncoding.EncodeToString([]byte("a="+v)), hex.EncodeToString([]byte(v))
		add(URL, "http://drop.example/"+url.PathEscape(v), v)
		add(URL, "http://drop.example/x/"+base64.URLEncoding.EncodeToString([]byte(v)), v)
		add(URL, "http://drop.example/up/"+url.PathEscape(b64), v)
		add(Host, hexed+".drop.example", v)
		add(Host, strings.ToLower(strings.ReplaceAll(v, "/", ".")+".drop.example"), v)
		add(Key, v, v)
		add(Wallet, v, v)
		add(File, hash([]byte(v)), v)
	}
	if len(in) < 2000 {
		t.Fatalf("only %d", len(in))
	}
	// A file made here out of ours: it was kept, and has the value in it.
	files := map[string]string{}
	for i, x := range in {
		if x.Kind == File {
			files[x.Value] = "#!/bin/sh\\nkey=" + from[i] + "\\n"
		}
	}
	out := map[string]bool{}
	for _, x := range Public(in, nil, w, func(sum string) ([]byte, bool) { s, ok := files[sum]; return []byte(s), ok }) {
		out[x.Kind+x.Value] = true
	}
	n := 0
	for i, x := range in {
		if x.Kind == URL {
			u, _ := url.Parse(x.Value)
			x.Value = (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
		}
		if out[x.Kind+x.Value] {
			if n++; n < 20 {
				t.Errorf("%q is given away as %s %s", from[i], x.Kind, x.Value)
			}
		}
	}
	t.Logf("%d values in %d indicators, %d words, %d given away", len(seen), len(in), w.Len(), n)
	// And what is not ours still gets through.
	if l := Public([]Indicator{{Kind: URL, Value: "http://198.51.100.40/bins/x86_64", Networks: settled}, {Kind: Host, Value: "evil.example", Networks: settled}, {Kind: Key, Value: "SHA256:" + fmt.Sprint(strings.Repeat("Zq", 21)), Networks: settled}}, nil, w, nil); len(l) != 3 {
		t.Errorf("of three things that are theirs %d are left: %+v", len(l), l)
	}
}

// The vocabulary of a model is made of common words, which say nothing about the machine that has it.
func TestCommonWordsAreNotOurs(t *testing.T) {
	now := time.Now()
	if Ours(identity.New(identity.Seed("zz1"), "", netip.MustParseAddr("192.0.2.1"), now.Add(-time.Hour)), now).In("drop.example") {
		t.Error("drop.example is said to be ours")
	}
}

// isDate reports whether s is a day, which is in the logs of anybody who was at work then.
func isDate(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}
