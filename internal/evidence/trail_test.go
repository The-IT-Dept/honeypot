package evidence

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// One who asks Ray, then the cluster, then comes with a key from another address and ends at the database is one visit.
func TestOneVisitOverServices(t *testing.T) {
	j, c := NewJournal(), New()
	at := time.Date(2030, 5, 1, 10, 0, 0, 0, time.UTC)
	a, b := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.7")
	put := func(e event.Event) {
		at = at.Add(20 * time.Second)
		e.Time = at
		j.Write(e)
		c.Write(e)
	}
	put(event.Event{Session: "r1", Service: "ray", SrcIP: a, Kind: event.HTTPRequest, Method: "GET", Path: "/api/jobs/"})
	put(event.Event{Session: "r1", Service: "ray", SrcIP: a, Kind: "ray.job", Command: "id; cat /etc/passwd"})
	put(event.Event{Session: "k1", Service: "kube-apiserver", SrcIP: a, Kind: event.HTTPRequest, Method: "GET", Path: "/api/v1/namespaces/default/secrets"})
	put(event.Event{Session: "k1", Service: "kube-apiserver", SrcIP: a, Kind: event.HTTPRequest, Method: "POST", Path: "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", Data: map[string]any{"body": "{}"}})
	put(event.Event{SrcIP: b, Kind: event.Linked, User: "root", Data: map[string]any{"to": "192.0.2.10/32", "how": "key"}}) // of no session, as it is emitted
	put(event.Event{Session: "s1", Service: "ssh", SrcIP: b, Kind: event.Login, User: "root", Key: "k", Data: map[string]any{"accepted": true}})
	put(event.Event{Session: "s1", Service: "ssh", SrcIP: b, Kind: event.Command, Command: "ssh admin@192.0.2.20 hostname"})
	for range 3 { // the same again says no more
		put(event.Event{Session: "s1", Service: "ssh", SrcIP: b, Kind: event.AgentSaid, Command: "x", Data: map[string]any{"via": "command", "model": "example-1", "task": "an audit"}})
	}
	put(event.Event{Session: "p1", Service: "postgres", SrcIP: b, Kind: event.Login, User: "app", Password: "x", Data: map[string]any{"accepted": true}})
	put(event.Event{Session: "p1", Service: "postgres", SrcIP: b, Kind: event.Command, Command: "select * from users"})

	st := j.Tell(time.Time{}, 10)
	if len(st.Parties) != 1 {
		t.Fatalf("%d parties, want 1", len(st.Parties))
	}
	p := st.Parties[0]
	var over []string
	for _, s := range p.Trail {
		over = append(over, s.Service)
	}
	if got := strings.Join(over, " "); got != "ray kube-apiserver ssh postgres" {
		t.Errorf("went over %s", got)
	}
	for _, want := range []string{"get from this machine to the others", "Ray, then Kubernetes, then SSH, then PostgreSQL"} {
		if !strings.Contains(p.Goal, want) {
			t.Errorf("the goal %q does not say %q", p.Goal, want)
		}
	}
	if len(p.Said) != 1 || p.Said[0].Model != "example-1" {
		t.Errorf("said %v", p.Said)
	}
	c.Judge(&p)
	if p.Judged == nil || p.Judged.Who != Machine {
		t.Errorf("judged %v", p.Judged)
	}
	for _, s := range []string{"r1", "s1", "p1"} {
		if j.Of(s) != p.ID {
			t.Errorf("session %s is of %q, want %s", s, j.Of(s), p.ID)
		}
	}
	if x, ok := j.One(p.ID); !ok || len(x.Trail) != 4 {
		t.Errorf("One: %v %v", ok, x.Trail)
	}
}

func TestGoal(t *testing.T) {
	for _, x := range []struct{ did, want string }{
		{"set a miner up; stopped programs", "mine cryptocurrency"},
		{"left a demand for money in; deleted databases; read tables", "get money for data"},
		{"looked for credentials", "collect credentials"},
		{"asked for tunnels to", "relay"},
		{"looked at what machine it is; looked at the GPUs; looked at what is running", "find out what is here"},
		{"looked at what machine it is", ""},
		{"put a key of theirs in authorized_keys; changed passwords", "keep a way in"},
		{"sent prompts to the models", "use the models"},
		{"looked for wallets; sent the coins of the wallets to", "take wallets"},
		{"took files; read tables", "take data or models away"},
		{"asked for machines in the cloud", "run machines in the cloud"},
	} {
		what := map[string]bool{}
		for _, w := range strings.Split(x.did, "; ") {
			what[w] = true
		}
		if g := goal(what, nil, nil); !strings.Contains(g, x.want) || (x.want == "") != (g == "") {
			t.Errorf("%s: %q, want %q", x.did, g, x.want)
		}
	}
}

// Every sign of an aim is the beginning of something that a step can say, or it would never be found.
func TestSignsAreSaid(t *testing.T) {
	said := []string{readPapers, turnedOff, turnedOn, restarted, went, inwards, "changed what runs or lets them in later", "changed passwords", "made an account", "set a service up", "sent the website something", "put a key of theirs in authorized_keys"}
	for _, r := range rules {
		said = append(said, r.what)
	}
	for _, s := range kindSteps {
		said = append(said, s)
	}
	for _, l := range looks {
		said = append(said, l.what)
	}
	for _, a := range aims {
	next:
		for sign := range a.signs {
			for _, s := range said {
				if strings.HasPrefix(s, sign) {
					continue next
				}
			}
			t.Errorf("%s: nothing says %q", a.what, sign)
		}
	}
}

// Nobody can make a trail grow without end.
func TestTrailIsBounded(t *testing.T) {
	j := NewJournal()
	at := time.Date(2030, 5, 1, 10, 0, 0, 0, time.UTC)
	a := netip.MustParseAddr("192.0.2.10")
	for i := range 500 {
		at = at.Add(4 * time.Minute)
		j.Write(event.Event{Time: at, Session: "s", Service: "ssh", SrcIP: a, Kind: event.Command, Command: "id " + strings.Repeat("x", i)})
	}
	if p := j.Tell(time.Time{}, 10).Parties; len(p) != 1 || len(p[0].Trail) > maxStages*maxTrails {
		t.Errorf("%d parties", len(p))
	}
}

// A family is a miner by its name and not by three letters of it.
func TestGoalOfAFamily(t *testing.T) {
	if g := goal(map[string]bool{}, []Family{{Name: "somebody's phpMyAdmin worm"}}, nil); g != "" {
		t.Errorf("a worm of phpMyAdmin wants to %q", g)
	}
	if g := goal(map[string]bool{}, []Family{{Name: "RedTail miner"}}, nil); !strings.Contains(g, "mine") {
		t.Errorf("a miner wants to %q", g)
	}
}

// A key that somebody planted may be anybody's: who comes with it is not the same party for that.
func TestAPublicKeyJoinsNobody(t *testing.T) {
	j := NewJournal()
	at := time.Date(2030, 5, 1, 10, 0, 0, 0, time.UTC)
	for i, a := range []string{"192.0.2.10", "198.51.100.7"} {
		e := event.Event{Time: at.Add(time.Duration(i) * time.Minute), Session: a, Service: "ssh", SrcIP: netip.MustParseAddr(a), Kind: event.Command, Command: []string{"uname -a; ps aux", "cat /etc/passwd; crontab -l"}[i]}
		j.Write(e)
		e.Kind, e.Command, e.Session, e.Data = event.KeySeen, "", "", map[string]any{"planted_by": "192.0.2.10/32"}
		j.Write(e)
	}
	if n := len(j.Tell(time.Time{}, 10).Parties); n != 2 {
		t.Errorf("%d parties, want 2", n)
	}
}
