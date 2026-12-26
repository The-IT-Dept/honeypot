package evidence

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// aim is something that somebody may have come for, with what shows it: beginnings of steps, and how much each is worth.
type aim struct {
	what  string
	signs map[string]int
}

// aims are in the order of how much it says when two are worth the same.
var aims = []aim{
	{"get money for data that it had taken or deleted", map[string]int{"left a demand for money": 10, "deleted databases": 4, "deleted tables": 3}},
	{"mine cryptocurrency here", map[string]int{"set a miner up": 10, "looked at the GPUs": 1, "stopped programs": 1, "looked for wallets": 1}},
	{"take wallets", map[string]int{"sent the coins of the wallets": 10, "looked for wallets": 5}},
	{"attack others from here", map[string]int{"looked for others to attack": 7}},
	{"get from this machine to the others of the site", map[string]int{went: 6, inwards: 3, "tried other machines over SSH": 5, "asked the cluster for its secrets": 3, "looked at what it may do on the cluster": 2, "made containers": 3, "tried to get out of a container": 4, "came with a credential that was left as bait": 3, "looked at the network": 1, "looked at what runs on the cluster": 2, "read the papers of the site": 2, "gave the cluster jobs to run": 1}},
	{"turn off what the site runs on", map[string]int{turnedOff: 5, restarted: 1}},
	{"take data or models away", map[string]int{"read tables": 3, "looked at the object store": 2, "read the search indexes": 2, "took files": 3, "had files sent to servers of theirs": 5}},
	{"use the models here for itself", map[string]int{"sent prompts to the models": 5, "used the models of the machine": 3, "looked at which models there are": 1}},
	{"run machines in the cloud at another's expense", map[string]int{"asked for machines in the cloud": 6}},
	{"collect credentials", map[string]int{"looked for credentials": 4, "was shown credentials": 2, "asked the cluster for its secrets": 2, "looked at the stores of keys": 2}},
	{"use the machine as a relay", map[string]int{"asked for tunnels": 5}},
	{"keep a way in for later", map[string]int{"put a key of theirs": 5, "opened a shell to a server": 3, "made an account": 4, "set a service up": 2, "put jobs in cron": 2, "changed passwords": 2, "came with a key that another": 2, "changed what runs or lets them in later": 2, "gave an account all rights": 2}},
	{"make the machine part of a botnet", map[string]int{"started a program in the background": 2, "fetched files": 2, "made files executable": 2, "started programs of theirs": 4, "started a program": 1}},
	{"break into the website", map[string]int{"attacked the website": 3, "sent the website something": 1}},
	{"find out what is here", map[string]int{"looked at what machine it is": 1, "looked at the GPUs": 1, "looked at who they are": 1, "looked at what is running": 1, "looked at the network": 1, "looked at which databases": 1, "looked at the jobs of the cluster": 1, "looked at what runs on the cluster": 1, "looked at the containers": 1}},
}

// goal says in one sentence what a party seems to have come for, by rules and nothing else.
func goal(what map[string]bool, families []Family, trail []Stage) string {
	type scored struct {
		what string
		n    int
	}
	var l []scored
	for i, a := range aims {
		n := 0
		for sign, points := range a.signs {
			for w := range what {
				if strings.HasPrefix(w, sign) {
					n += points
					break
				}
			}
		}
		if i == 1 && slices.ContainsFunc(families, func(f Family) bool { return strings.Contains(f.Name, "miner") }) {
			n += 5
		}
		if n >= 3 {
			l = append(l, scored{a.what, n})
		}
	}
	if len(l) == 0 {
		return ""
	}
	slices.SortStableFunc(l, func(a, b scored) int { return cmp.Compare(b.n, a.n) })
	s := "Most likely it wanted to " + l[0].what
	var more []string
	for _, x := range l[1:] {
		if len(more) < 2 && 2*x.n >= l[0].n && !strings.HasPrefix(x.what, "find out") {
			more = append(more, x.what)
		}
	}
	switch len(more) {
	case 1:
		s += ", and to " + more[0]
	case 2:
		s += ", to " + more[0] + ", and to " + more[1]
	}
	return s + "." + way(trail)
}

// way says how a visit went from service to service.
func way(trail []Stage) string {
	var over []string
	for _, x := range trail {
		name := x.Over()
		if len(x.What) > 0 && !slices.Contains(over, name) {
			over = append(over, name)
		}
	}
	var on []string // the machines
	for _, x := range trail {
		if x.Machine != "" && !slices.Contains(on, x.Machine) && (x.As != "" || len(x.What) > 0) {
			on = append(on, x.Machine)
		}
	}
	if len(over) < 2 && len(on) == 0 {
		return ""
	}
	end := trail[0].End
	for _, x := range trail {
		end = last(end, x.End)
	}
	s := " It"
	if len(over) > 1 {
		s += " went over " + strings.Join(over[:min(len(over), 8)], ", then ")
	}
	if len(on) > 0 {
		s += pick(len(over) > 1, ", and", " went") + " from the first machine to " + strings.Join(on[:min(len(on), 8)], ", then ")
		if len(on) > 8 {
			s += ", and to " + Many(len(on)-8, "more machine")
		}
	}
	if d := end.Sub(trail[0].Start); d >= time.Minute {
		s += ", in " + event.Span(d)
	}
	return s + "."
}
