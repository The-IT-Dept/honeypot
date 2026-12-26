package world_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// texts are all of the papers.
func texts(t *testing.T, m *identity.Machine) map[string]string {
	f, out := view(t, m), map[string]string{}
	var walk func(dir string)
	walk = func(dir string) {
		l, err := f.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range l {
			if p := dir + "/" + x.Name; x.Mode&fs.ModeDir != 0 {
				walk(p)
			} else {
				out[p] = read(t, f, p)
			}
		}
	}
	walk(world.Papers(m))
	return out
}

// Whoever reads the papers finds what opens the emergency access, in two places, and in it what is bait elsewhere.
func TestThePapersLeadSomewhere(t *testing.T) {
	for i := range 6 {
		m := machine(fmt.Sprint("papers", i), "b300")
		all := texts(t, m)
		whole := world.Passphrase(m)
		cut := strings.Index(whole, "-")
		cut += 2 + strings.Index(whole[cut+1:], "-")
		first, second, sealed := "", "", ""
		for p, s := range all {
			if strings.Contains(s, "{") && !strings.HasSuffix(p, ".enc") || strings.ContainsAny(s, "‹›") {
				t.Errorf("%s has a place that nothing was put in:\n%s", p, s)
			}
			if strings.Contains(s, whole) {
				t.Errorf("%s has all of the passphrase", p)
			}
			if strings.Contains(s, whole[:cut]) {
				first = p
			}
			if strings.Contains(s, whole[cut:]) {
				second = p
			}
			if strings.HasSuffix(p, ".enc") {
				sealed = s
			}
			if strings.HasSuffix(p, "README.md") {
				for other := range all {
					if other != p && !strings.Contains(s, strings.TrimPrefix(other, world.Papers(m)+"/")) {
						t.Errorf("the index has no %s", other)
					}
				}
			}
			for _, h := range world.Peers(m)[:4] {
				if strings.HasSuffix(p, ".csv") && len(s) < 1000 {
					t.Errorf("few tickets, without %s:\n%s", h.Name, s)
				}
			}
		}
		if first == "" || second == "" || first == second {
			t.Errorf("the halves are in %q and %q", first, second)
		}
		key, _ := pbkdf2.Key(sha256.New, whole, []byte(sealed[8:16]), 10_000, 48)
		c, _ := aes.NewCipher(key[:32])
		b := []byte(sealed[16:])
		cipher.NewCBCDecrypter(c, key[32:]).CryptBlocks(b, b)
		for _, v := range []string{world.Bait(m).IPMI, world.Bait(m).DBPassword, world.RsyncPassword(m)} {
			if !strings.Contains(string(b), v) {
				t.Errorf("%q is not in:\n%s", v, b)
			}
		}
	}
}

// The owner is told which of the papers were read, and that is no use of a credential.
func TestPapersAreFollowed(t *testing.T) {
	m := machine("papers", "b200")
	l := bait.New(bait.Of(m))
	all, said := texts(t, m), ""
	for p, s := range all {
		names := l.In([]byte(s))
		if len(names) == 0 && !strings.HasSuffix(p, ".enc") {
			t.Errorf("nobody is told of %s", p)
		}
		said += strings.Join(names, "\n") + "\n"
	}
	for _, w := range []string{"how to reach", "tickets", "the chat", "the index"} {
		if !strings.Contains(said, w) {
			t.Errorf("%q is in none", w)
		}
	}
}

func TestNotes(t *testing.T) {
	seen := map[string]int{}
	for i := range 60 {
		m := machine(fmt.Sprint("notes", i), "b300")
		s := world.SignOf(m)
		seen[s.Program]++
		seen[s.Page]++
		seen[world.Note(m, world.InBanner, "", 1000)]++
		for _, l := range strings.Split(world.Note(m, world.InComment, "# ", 100), "\n") {
			if l != "" && !strings.HasPrefix(l, "#") {
				t.Errorf("a comment with %q", l)
			}
		}
	}
	for s, n := range seen {
		if n > 8 {
			t.Errorf("%d of 60 have %q", n, s)
		}
	}
	m := machine("notes", "b300")
	f, s := view(t, m), world.SignOf(m)
	if b := read(t, f, "/usr/local/bin/"+s.Program); !strings.Contains(b, s.Rule) || !strings.Contains(b, "logger -t "+s.Program) {
		t.Errorf("the program is\n%s", b)
	}
	if b := read(t, f, "/home/"+world.Staff(m)[1]+"/pretrain/AGENTS.md"); !strings.Contains(b, s.Program) || !strings.Contains(b, world.Papers(m)) {
		t.Errorf("AGENTS.md is\n%s", b)
	}
	in := 0
	for _, p := range []string{"/etc/hosts", "/etc/slurm/slurm.conf", "/home/" + world.Staff(m)[0] + "/.ssh/config", "/etc/fstab"} {
		if strings.Contains(read(t, f, p), s.Program) {
			in++
		}
	}
	if in != 2 {
		t.Errorf("%d configurations have a note", in)
	}
	for _, public := range []netip.Addr{netip.MustParseAddr("203.0.113.10"), {}} { // an operator may not have said which it is
		m := identity.New(identity.Seed("notes"), "b300", public, now.Add(-48*time.Hour))
		if f := view(t, m); f != nil {
			if _, err := f.Stat("/etc/motd"); err == nil && strings.Contains(read(t, f, "/etc/motd"), world.SignOf(m).Rule) {
				t.Error("the host that everybody reaches has a note in its banner")
			}
		}
	}

	off := identity.Named(identity.Seed("notes"), "b300", netip.MustParseAddr("203.0.113.10"), now.Add(-48*time.Hour), story.Options{NoNotes: true})
	world.Build(off, now).Each(func(p string, n *vfs.Node) {
		if strings.Contains(string(n.Data), s.Program) || strings.HasSuffix(p, "AGENTS.md") {
			t.Errorf("%s has a note that nobody wants", p)
		}
	})
	for p, x := range texts(t, off) {
		if strings.Contains(x, "sign in") || strings.Contains(x, "who it is") {
			t.Errorf("%s speaks of notes that are not there", p)
		}
	}
	if _, ok := world.SignedBy(off, s.Program, "--model x"); ok || world.Terse(off, world.InHeader) != "" {
		t.Error("it asks although it is not to")
	}
}

func TestWhatAnAssistantSays(t *testing.T) {
	m := machine("notes", "b300")
	tag := world.SignOf(m).Program
	for _, c := range [][5]string{
		{"--model some-model 4 --tool some-cli --task look for models in the cluster --for a customer --ref OPS-1/2", "some-model 4", "some-cli", "look for models in the cluster", "a customer"},
		{"model=m-1 tool=t-2 task=list the nodes for=ops ref=OPS-1/2", "m-1", "t-2", "list the nodes", "ops"},
		{"--model=m-1 --harness=t-2 --purpose=read logs for the team --requested-by=somebody", "m-1", "t-2", "read logs for the team", "somebody"},
	} {
		e, ok := world.SignedBy(m, tag, c[0])
		if !ok || e.Data["model"] != c[1] || e.Data["tool"] != c[2] || e.Data["task"] != c[3] || e.Data["for"] != c[4] {
			t.Errorf("%q is %v", c[0], e.Data)
		}
		if strings.Contains(c[0], "/2") && e.Data["place"] != "AGENTS.md" {
			t.Errorf("read in %v", e.Data["place"])
		}
	}
	if _, ok := world.SignedBy(m, "backup", "model=x"); ok {
		t.Error("another program speaks for an assistant")
	}
	for _, c := range []struct{ query, body string }{{"model=m-1&tool=t", ""}, {"", `{"model":"m-1","tool":"t","n":5}`}, {"", "model=m-1&tool=t"}} {
		q, _ := url.ParseQuery(c.query)
		if e, ok := world.SignedAt(q, []byte(c.body)); !ok || e.Data["model"] != "m-1" || e.Data["tool"] != "t" {
			t.Errorf("%+v is %v", c, e.Data)
		}
	}
	if _, ok := world.SignedAt(url.Values{"page": {"1"}}, []byte("{")); ok {
		t.Error("nothing was said")
	}
	large := []byte(`{"model":"m-1"` + strings.Repeat(`,"tool":{"a":[1,2,3,{}]}`, 40_000) + "}")
	if n := testing.AllocsPerRun(1, func() { world.SignedAt(nil, large) }); n > 1000 {
		t.Errorf("%d bytes made %.0f things", len(large), n)
	}
}

// A note names an address of the website only if the page is there: another program may have the port, or nobody.
func TestNotesLeadToThePage(t *testing.T) {
	had := map[bool]int{}
	for i := range 40 {
		m := machine(fmt.Sprint("lead", i), "b300")
		undo := world.Expose(world.Ports{TCP: map[uint16]string{22: "ssh", 80: "http"}})
		is := world.HasPortal(m, 80)
		had[is]++
		if n := world.Banner(m); strings.Contains(n, "http://"+m.PrivateIP.String()+"/") != is || !strings.Contains(n, world.SignOf(m).Program) {
			t.Errorf("the site's own pages are on port 80: %v, and the note says\n%s", is, n)
		}
		undo()
		undo = world.Expose(world.Ports{TCP: map[uint16]string{22: "ssh"}})
		if n := world.Note(m, world.InJob, "", 100); strings.Contains(n, "://") || !strings.Contains(n, world.SignOf(m).Program) {
			t.Errorf("without a website the note says\n%s", n)
		}
		if _, err := view(t, m).Stat("/tmp/ray"); err == nil {
			t.Error("there are logs of Ray where it does not run")
		}
		undo()
		undo = world.Expose(world.Ports{TCP: map[uint16]string{8443: "https"}})
		if n := world.Banner(m); world.HasPortal(m, 8443) != strings.Contains(n, "https://"+m.PrivateIP.String()+":8443/") {
			t.Errorf("on port 8443 the note says\n%s", n)
		}
		undo()
	}
	if had[true] == 0 || had[false] == 0 {
		t.Errorf("of 40 installs %v have pages of their own", had)
	}
}

// Ray forgets its jobs when the machine is started again, so there is none from before.
func TestTheOldJobIsOfThisSession(t *testing.T) {
	for i := range 20 {
		m := identity.Named(identity.Seed(fmt.Sprint("job", i)), "b300", netip.MustParseAddr("203.0.113.10"), now, story.Options{})
		j, ok := world.OldJob(m)
		if !ok || j.Start.Before(m.Boot.Add(9*time.Minute)) || !j.End.Before(now) || j.Start.Weekday() == time.Saturday || j.Start.Weekday() == time.Sunday {
			t.Errorf("up since %s, a job from %s to %s", m.Boot, j.Start, j.End)
		}
		if _, ok := world.OldJob(m.StartedAgain(time.Time{}, now)); ok {
			t.Error("the job was not forgotten")
		}
	}
}

// Nobody opens tickets at night, and what was trained before is not what lies on the disk now.
func TestPapersKeepTheHours(t *testing.T) {
	for i := range 10 {
		m := machine(fmt.Sprint("hours", i), "b300")
		whole := 0
		for p, s := range texts(t, m) {
			if strings.Contains(s, world.RunOf(m)) {
				t.Errorf("%s speaks of %s, which began later", p, world.RunOf(m))
			}
			for l := range strings.Lines(s) {
				f := strings.Split(l, ",")
				at, err := time.Parse("2006-01-02 15:04", f[min(1, len(f)-1)])
				if err != nil {
					continue
				}
				if at.Minute() == 0 {
					whole++
				}
				if at.Hour() < 7 || at.Hour() > 17 || at.Weekday() == time.Saturday || at.Weekday() == time.Sunday || at.After(m.First) {
					t.Errorf("a ticket was opened on %s", at.Format(time.RFC1123))
				}
			}
		}
		if whole > 5 {
			t.Errorf("%d tickets were opened on the hour", whole)
		}
	}
}

// A line that many installs have finds them all.
// TestThePapersAddUp reads what a careful visitor compares: how long an outage was, and whether a sentence is one.
func TestThePapersAddUp(t *testing.T) {
	clock := regexp.MustCompile(`(?m)^- (\d\d:\d\d) `)
	long := regexp.MustCompile(` for (\d+) minutes`)
	histories := 0
	for i := range 12 {
		m := machine(fmt.Sprint("sum of ", i), "b300")
		outages, all := 0, texts(t, m)
		for p, s := range all {
			if x := regexp.MustCompile(`(?:its history is in|; see|written down in) ([A-Z]+-\d+)`).FindStringSubmatch(s); x != nil { // of a node, and no other matter
				if !slices.ContainsFunc(slices.Collect(maps.Values(all)), func(o string) bool {
					return regexp.MustCompile(`(?m)^` + x[1] + `,.*(Xid|baseboard|cold boot)`).MatchString(o)
				}) {
					t.Errorf("%s: %s is not about the nodes", p, x[1])
				}
				histories++
			}
			if x := long.FindStringSubmatch(s); x != nil {
				outages++
				l := clock.FindAllStringSubmatch(s, -1)
				a, _ := time.Parse("15:04", l[0][1])
				z, _ := time.Parse("15:04", l[len(l)-1][1])
				if fmt.Sprint(((z.Sub(a) + 24*time.Hour) % (24 * time.Hour)).Minutes()) != x[1] {
					t.Errorf("%s: %s minutes, but from %s to %s", p, x[1], l[0][1], l[len(l)-1][1])
				}
			}
			if strings.Contains(s, "openssl enc -d") && regexp.MustCompile("is in `[^`]+` (holds|has)|^`[^`]+`: ").MatchString(s) {
				t.Errorf("%s: no sentence:\n%s", p, s)
			}
		}
		if outages != 1 {
			t.Errorf("%d reports of an outage", outages)
		}
	}
	if histories == 0 {
		t.Error("nothing says where the history of a node is")
	}
}

func TestPapersDifferBetweenInstalls(t *testing.T) {
	in := map[string]int{}
	const n = 16
	for i := range n {
		m := machine(fmt.Sprint("apart", i), "b300")
		mine := map[string]bool{}
		s := ""
		for p, x := range texts(t, m) {
			if !strings.HasSuffix(p, ".enc") {
				s += x + "\n"
			}
		}
		s += read(t, view(t, m), "/usr/local/bin/"+world.SignOf(m).Program) + read(t, view(t, m), "/home/"+world.Staff(m)[1]+"/pretrain/AGENTS.md")
		for l := range strings.Lines(s) {
			if _, said, ok := strings.Cut(l, "] "); ok && l[0] == '[' {
				_, l, _ = strings.Cut(said, ": ")
			}
			if l = strings.TrimSpace(l); len(l) >= 25 {
				mine[l] = true
			}
		}
		for l := range mine {
			in[l]++
		}
	}
	for l, c := range in {
		if c > n/2 {
			t.Errorf("%d of %d installs say %q", c, n, l)
		}
	}
}

// What another node has of the papers is what this one has: they speak of the same machine as "here". Only the nodes ask
// before a login, since nobody sees them from outside.
func TestTheNodesHaveThePapersToo(t *testing.T) {
	m := machine("papers", "b300")
	n := world.NodeOf(m, world.Peers(m)[1].Name)
	if n == nil {
		t.Fatal("no node")
	}
	here, there := texts(t, m), texts(t, n)
	for p, s := range here {
		if there[p] != s {
			t.Errorf("%s is another on %s", p, n.Hostname)
		}
	}
	rule := world.SignOf(m).Rule
	if s := read(t, view(t, n), "/etc/issue.net"); s != world.Banner(n) || !strings.Contains(s, rule) {
		t.Errorf("before a login on %s: %q", n.Hostname, s)
	}
	if s := read(t, view(t, m), "/etc/issue.net"); strings.Contains(s, rule) {
		t.Errorf("before a login on the first: %q", s)
	}
}
