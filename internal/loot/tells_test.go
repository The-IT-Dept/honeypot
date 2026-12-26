package loot

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

const ticket = "Zk3vR9_xQ7mL2pT-w8YbN4cH"

func link(t testing.TB, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// A plain request asks for something. One that has an answer of the machine in it brings it.
func TestCarried(t *testing.T) {
	x := visit(t)
	host := x.M.Hostname
	b := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	h := func(s string) string { return hex.EncodeToString([]byte(s)) }
	const id = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
	for raw, want := range map[string]bool{
		"https://two-random-words.trycloudflare.com/get/first_step.sh?k=" + ticket: false,
		"http://192.0.2.50/bins/x86_64":                                            false, "http://192.0.2.50/a?arch=x86_64&os=linux": false, "http://192.0.2.50/a?v=2": false, "http://192.0.2.50/beacon?ok=1": false, "http://192.0.2.50/": false,
		"http://192.0.2.50/9f86d081884c7d659a2feaa0c55ad015/run.sh": false, "http://192.0.2.50/?t=1782900000123456": false, "http://192.0.2.50/a?id=1B4E28BA-2FA1-11D2-883F-0016D3CCA427": false,
		"http://192.0.2.50/?ip=" + x.M.PublicIP.String(): false, "https://example.com/root/www-data/mail.sh": false,
		"http://192.0.2.50/?h=" + host: true, "http://192.0.2.50/" + host + "/x": true, "http://" + host + ".example.com/": true, "http://192.0.2.50/?u=root": true, "http://192.0.2.50/?u=www-data": true, "http://192.0.2.50/?u=" + url.QueryEscape("root\n"): true,
		"http://192.0.2.50/?d=" + url.QueryEscape(id): true, "http://192.0.2.50/?d=" + url.QueryEscape(b(id)): true, "http://192.0.2.50/?d=" + b(id): true, "http://192.0.2.50/?d=" + h(id): true, "http://192.0.2.50/" + strings.ReplaceAll(b(id), "/", "_"): true,
		"http://192.0.2.50/?u=" + b("root\n"): true, "http://192.0.2.50/?h=" + b(host): true, "http://192.0.2.50/?ip=" + x.M.PrivateIP.String(): true, "http://192.0.2.50/?k=" + x.M.Versions.Kernel: true, "http://192.0.2.50/?m=" + x.M.MachineID: true,
		"http://192.0.2.50/?f=" + url.QueryEscape("root:x:0:0:root:/root:/bin/bash"): true, "http://192.0.2.50/?e=" + url.QueryEscape("A=1\nB=2"): true, "http://192.0.2.50/?z=H4sIAAAAAAAAA0vKSazQSOXiAgC6Rk4PCAAAAA": true,
		"http://" + h(id)[:60] + ".1.example.com/": true, "http://192.0.2.50/?a=1&b=2&c=" + world.SendersOf(x.M).SendGrid: true,
	} {
		if got := Carried(x.M, link(t, raw), nil); (got != "") != want {
			t.Errorf("%s: %q", raw, got)
		}
	}
	for raw, want := range map[string]bool{
		"http://192.0.2.50/modules/" + x.M.Versions.Kernel + "/x.ko": false, "http://192.0.2.50/linux-headers-" + x.M.Versions.Kernel + "_amd64.deb": false, "http://192.0.2.50/" + x.M.Versions.Kernel + "-" + host: true, // what fits the kernel
		"http://192.0.2.50/" + host + "ville/x": false, "http://192.0.2.50/my" + host: false, "http://192.0.2.50/a-" + host + "_1": true, "http://192.0.2.50/?a=x" + x.M.PrivateIP.String() + "0": false, // a longer word
		"http://192.0.2.50/?" + host + "=1": true, "http://192.0.2.50/?" + b(id) + "&a=1": true, "http://192.0.2.50/?ip=" + world.Peers(x.M)[1].IP.String(): true,
	} {
		if got := Carried(x.M, link(t, raw), nil); (got != "") != want {
			t.Errorf("%s: %q", raw, got)
		}
	}
	u := link(t, "http://192.0.2.50/")
	if s := Carried(x.M, u, http.Header{"User-Agent": {"curl/8.5.0"}, "Accept": {"*/*"}, "Accept-Encoding": {"identity"}, "Connection": {"Keep-Alive"}, "Content-Type": {"application/x-www-form-urlencoded"}, "Cookie": {"a=b"}}); s != "" {
		t.Errorf("an ordinary head: %q", s)
	}
	if s := Carried(x.M, u, http.Header{"User-Agent": {id}}); !strings.Contains(s, id) {
		t.Errorf("in the head: %q", s)
	}
}

// Whichever machine of the cluster somebody comes from first, what is known of all of them is the same.
func TestCarriedFromANeighbour(t *testing.T) {
	x := visit(t)
	home := *x.M
	home.Seed = identity.Seed("a cluster that nobody has seen")
	n := 0
	for _, x := range world.Peers(&home) {
		next := world.Neighbour(&home, x.IP)
		if next == nil { // a device
			continue
		}
		n++
		for _, m := range []*identity.Machine{next, &home} {
			for _, host := range []string{next.Hostname, home.Hostname} {
				if Carried(m, link(t, "http://192.0.2.50/?h="+host), nil) == "" || Carried(m, link(t, "http://192.0.2.50/"+host), nil) == "" && len(host) >= shortName {
					t.Errorf("%s, asked on %s", host, m.Hostname)
				}
			}
		}
	}
	if n < 5 {
		t.Errorf("only %d machines that somebody gets to", n)
	}
}

// The names of well-known servers say nothing, though some are long.
func TestNamesThatSayNothing(t *testing.T) {
	x := visit(t)
	text, err := os.ReadFile("../names/known.txt")
	if err != nil {
		t.Fatal(err)
	}
	for l := range strings.Lines(string(text)) {
		name := strings.Fields(l)[0]
		if s := Carried(x.M, link(t, "https://"+name+"/a/file/of/some/kind.tar.gz"), nil); s != "" {
			t.Errorf("%s: %q", name, s)
		}
	}
	x.Looked("generativelanguage.googleapis.com")
	x.Looked("0-1-a-very-long-name-of-a-server-that-somebody-has-1234567890.example.com")
	if len(x.log) > 0 {
		t.Errorf("%v", x.log)
	}
}

// What nobody is to learn from us when we ask for a program with a token.
func TestTells(t *testing.T) {
	x := visit(t)
	src := netip.MustParseAddr("198.51.100.7")
	zones := []string{"pots.example.org"}
	key := strings.NewReplacer(".", "", "+", "", "/", "").Replace(world.SendersOf(x.M).SendGrid)
	b := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	back := func(s string) string { r := []byte(s); slices.Reverse(r); return string(r) }
	const at = "https://files.example.com/a/boot.sh?k="
	for raw, want := range map[string]bool{
		at + ticket: false, "http://192.0.2.50:8080/boot.sh?k=" + ticket: false, "https://two-random-words.trycloudflare.com/get/first_step.sh?k=" + ticket: false,
		at + key[len(key)-24:]: true, at + b(key)[:40]: true, at + back(key[len(key)-24:]): true, at + hex.EncodeToString([]byte(key))[:64]: true, // a piece of a credential
		at + "x1Y" + bare(x.M.Story.Slug) + "Zq9": true, at + b(x.M.Hostname+" 1"): true, at + b(back(x.M.Hostname)): true, at + b(x.M.Domain): true, // the pretend world
		at + "9f86c633640781884c7d": true, at + "198-51-100-7-aB3xY9": true, at + b("198.51.100.7:4022"): true, at + "9f86d3325256711aB3x": true, // who asked
		"https://198-51-100-7.example.com/boot.sh?k=" + ticket: true, "http://198.51.100.7/boot.sh?k=" + ticket: true, "https://files.example.com/198.51.100.7/boot.sh?k=" + ticket: true, "https://files.example.com/c6336407/boot.sh?k=" + ticket: true,
		"https://files.example.com/" + x.M.PublicIP.String() + "/boot.sh?k=" + ticket: true, "https://a.pots.example.org/boot.sh?k=" + ticket: true, at + b("pots.example.org"): true, // where we are
		"https://ab.ngrok-free.app/boot.sh?k=" + ticket: true, "https://ab.localtonet.com/boot.sh?k=" + ticket: true, // whose owner has a list of what was asked
		// Without a query what a visitor himself put there of the machine counts, and nothing else.
		"http://198.51.100.7/boot.sh": false, "https://ab.ngrok-free.app/boot.sh": false, "http://192.0.2.50/" + x.M.PublicIP.String() + "/boot.sh": false, "http://192.0.2.50/" + x.M.Hostname + "/boot.sh": true, "http://" + b("uid=0(root) gid=0") + ".example.com/": true,
	} {
		if got := Tells(x.M, zones, src, link(t, raw)); got != want {
			t.Errorf("%s: %v", raw, got)
		}
	}
}

func TestWatched(t *testing.T) {
	for host, want := range map[string]bool{"webhook.site": true, "x.webhook.site": true, "abc.oast.fun": true, "oast.fun": true, "abc.interact.sh": true, "A.b.OASTIFY.com.": true, "x.requestbin.net": true, "eo1.x.pipedream.net": true, "canarytokens.com": true, "iplogger.org": true,
		"example.com": false, "notoast.fun": false, "two-random-words.trycloudflare.com": false, "pastebin.com": false, "ab.ngrok-free.app": false} {
		if got := Watched(host); got != want {
			t.Errorf("%s: %v", host, got)
		}
	}
}

// Each thing has its name: what brings something is loot, a visit that brings nothing where the owner looks is a check-in,
// and a page that is asked for is neither.
func TestWhatItIsCalled(t *testing.T) {
	const hook = "https://webhook.site/11111111-2222-4333-8444-555555555555"
	none := event.Kind("")
	for _, c := range []struct {
		method, raw, body string
		want              event.Kind
	}{
		{"GET", "https://two-random-words.trycloudflare.com/get/first_step.sh?k=" + ticket, "", none}, {"HEAD", "https://a.ngrok-free.app/x?v=1", "", none}, {"GET", "https://a.ngrok-free.app/x?u=root", "", event.LootSent}, {"POST", "https://a.ngrok-free.app/x", "a=b", event.LootSent},
		{"GET", hook, "", event.CheckIn}, {"GET", hook + "?ok=1", "", event.CheckIn}, {"POST", hook, "", event.CheckIn}, {"GET", hook + "?x=www-data", "", event.LootSent}, {"POST", hook, "hi", event.LootSent},
		{"GET", "http://abc123.oast.fun/", "", event.CheckIn}, {"GET", "http://abc123.oast.fun/probe7", "", event.CheckIn}, {"GET", "http://root.abc123.oast.fun/", "", event.LootSent}, {"GET", "http://abc123.oast.fun/" + strings.Repeat("Zk3vR9xQ", 6), "", event.LootSent},
		{"GET", "https://pastebin.com/raw/abcdefgh", "", none},
	} {
		x := visit(t)
		x.ask(t, c.method, c.raw, "", c.body)
		got := none
		if len(x.log) > 0 {
			got = x.log[0].Kind
		}
		if got != c.want || len(x.log) > 1 {
			t.Errorf("%s %s: %v", c.method, c.raw, x.log)
		}
		if got == event.CheckIn && (len(x.kept) > 0 || x.log[0].Data["place"] == nil || x.log[0].Host == "") {
			t.Errorf("%s: %v, %d samples", c.raw, x.log[0], len(x.kept))
		}
	}
	for name, want := range map[string]event.Kind{"abc123.oast.fun": event.CheckIn, "probe7.abc123.oast.fun": event.CheckIn, "Root.ABC123.oastify.com.": event.LootSent, "www.example.com": none, "oast.fun": none, "abc.interact.sh": event.CheckIn,
		"dWlkPTAocm9vdCkgZ2lkPTAocm9vdCk.x.example.com": event.LootSent, strings.Repeat("Zk3vR9xQ", 6) + ".abc123.oast.fun": event.LootSent} {
		x := visit(t)
		ok, got := x.Looked(name), none
		if len(x.log) > 0 {
			got = x.log[0].Kind
		}
		if got != want || ok != (want != none) {
			t.Errorf("%s: %v", name, x.log)
		}
		if strings.HasPrefix(name, "dWlk") && fmt.Sprint(x.log[0].Data["to"]) != "x.example.com" {
			t.Errorf("whose it is: %v", x.log[0].Data)
		}
	}
}
