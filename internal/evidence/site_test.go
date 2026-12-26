package evidence

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// on is an event on another machine, or none if it is of a device.
func on(machine string, e event.Event) event.Event { e.Machine = machine; return e }

func TestTheWayThroughTheSite(t *testing.T) {
	j := NewJournal()
	const from = "192.0.2.7"
	key := func(k string) event.Event {
		return event.Event{Kind: event.Login, User: "root", Key: k, Client: "SSH-2.0-OpenSSH_ours", Data: map[string]any{"accepted": true}}
	}
	open := func(machine, session string) event.Event {
		return event.Event{Kind: event.ConnOpen, Machine: machine, Data: map[string]any{"from_session": session}}
	}
	used := func(name string) event.Event {
		return event.Event{Kind: event.BaitUsed, Data: map[string]any{"bait": name, "in": "a login", "why": "it used it from its file here", "taken_where": "ssh -i key gpu-2"}}
	}
	tale(j, from, "a", began, event.Event{Kind: "ssh.kex", Client: "SSH-2.0-Go", Data: map[string]any{"hassh": "aaaa"}}, login("root", "x", false), login("root", "hunter2", true), runs("ssh -i key gpu-2 'nvidia-smi; crontab x'; curl https://git.$D/x"))
	tale(j, from, "b", began.Add(10*time.Second), open("gpu-2", "a"), on("gpu-2", used("SSH private key of ann")), on("gpu-2", key("SHA256:ours")), on("gpu-2", runs("uname -a")),
		on("gpu-2", event.Event{Kind: "slurm.job", Command: "sbatch x.sh", Data: map[string]any{"tool": "sbatch"}}))
	tale(j, from, "c", began.Add(20*time.Second), open("gpu-3", "b"), on("gpu-3", login("root", "wrong", false)), on("gpu-3", login("root", "typed", true)))
	tale(j, from, "a", began.Add(40*time.Second),
		event.Event{Kind: event.Login, User: "ADMIN", Password: "x", Host: "gpu-4", Data: map[string]any{"accepted": true, "tool": "ssh", "device": "bmc"}},
		event.Event{Kind: event.Command, Command: "power off", Host: "gpu-4", Data: map[string]any{"device": "bmc"}},
		event.Event{Kind: "system.power", Command: "power off", Host: "gpu-4", Data: map[string]any{"device": "bmc"}},
		event.Event{Kind: event.Forward, Data: map[string]any{"target": "agent"}},
		event.Event{Kind: event.Download, URL: "http://git.site.internal/x"})
	// After a long pause it is still the same login.
	tale(j, from, "b", began.Add(5*time.Hour), on("gpu-2", runs("crontab x")))
	st := j.Tell(began, 5)
	if len(st.Parties) != 1 {
		t.Fatalf("%d parties", len(st.Parties))
	}
	p := st.Parties[0]
	if p.Entry != "over SSH as root with the password hunter2, at try 2" || p.Tries != 2 || p.Client != "HASSH aaaa" || p.Did != "acted" {
		t.Errorf("in: %q, %d tries, %q, %s", p.Entry, p.Tries, p.Client, p.Did)
	}
	var way []string
	for _, s := range p.Trail {
		if s.Machine == "" && slices.ContainsFunc(s.What, func(w string) bool { return w == "looked at the GPUs" || w == "put jobs in cron" || w == fetches }) {
			t.Errorf("done on the first machine: %q", s.What)
		}
		if s.Machine != "" {
			way = append(way, s.Through+" > "+s.Machine+" "+s.As+": "+strings.Join(s.What, ", "))
		}
	}
	for i, want := range []string{
		" > gpu-2 as root with the SSH private key of ann: came with a credential that was left as bait, looked at what machine it is, gave the cluster jobs to run",
		"gpu-2 > gpu-3 as root with the password typed: ",
		" > gpu-4-bmc as ADMIN with the password x: turned machines off: gpu-4",
		" > gpu-2 : put jobs in cron",
	} {
		if i >= len(way) || way[i] != want {
			t.Errorf("%d: %q, not %q", i, way[min(i, len(way)-1)], want)
		}
	}
	if len(p.Calls) > 0 || !strings.Contains(p.Goal, "to the others of the site") || !strings.Contains(p.Goal, "from the first machine to gpu-2, then gpu-3, then gpu-4-bmc") || strings.Contains(p.Goal, "relay") {
		t.Errorf("%v, %s", p.Calls, p.Goal)
	}
	if !slices.ContainsFunc(p.Left, func(l Left) bool { return l == Left{Kind: "job", What: "sbatch x.sh", Machine: "gpu-2"} }) {
		t.Errorf("%+v", p.Left)
	}
	if len(p.Baits) != 1 || !p.Baits[0].File || p.Baits[0].Where != "ssh -i key gpu-2" {
		t.Errorf("%+v", p.Baits)
	}
	for _, w := range whats(p) {
		if strings.HasPrefix(w, "asked for tunnels") || w == "fetched files" {
			t.Error(w)
		}
	}
}

func TestPowered(t *testing.T) {
	for command, want := range map[string]string{
		"reboot": restarted, "shutdown -r now": restarted, "shutdown -h now": turnedOff, "poweroff": turnedOff, "init 0": turnedOff, "init 6": restarted, "reload": restarted, "power off": turnedOff, "power on": turnedOn,
		"power cycle": restarted, "ipmitool -I lanplus -H gpu-bmc -U admin -P on1on chassis power off": turnedOff, "ipmitool -H x power on": turnedOn, "racadm serveraction powerup": turnedOn,
		"racadm serveraction powercycle": restarted, "racadm serveraction hardreset": restarted, "power ForceRestart": restarted, "power GracefulShutdown": turnedOff, "start /system1/pwrmgtsvc1": turnedOn, "stop /system1/pwrmgtsvc1": turnedOff,
	} {
		if got, _ := powered(&event.Event{Command: command}); got != want {
			t.Errorf("%s: %s, not %s", command, got, want)
		}
	}
}

func TestOldJobsAndKeysOfTheSite(t *testing.T) {
	j := NewJournal()
	j.Own = func(h string) bool { return h == "SHA256:site"+OwnKey || Local(h) }
	tale(j, "192.0.2.1", "a", began, login("root", "x", true),
		event.Event{Kind: "container.run", Command: "srun hostname", Data: map[string]any{"tool": "srun"}},
		event.Event{Kind: "container.run", Command: "scancel 4", Data: map[string]any{"tool": "scancel"}},
		event.Event{Kind: "container.run", Command: "docker run alpine", Data: map[string]any{"image": "alpine"}})
	tale(j, "198.51.100.1", "b", began, event.Event{Kind: event.Login, User: "ann", Key: "SHA256:site", Data: map[string]any{"accepted": true}}, runs("curl http://gitlab.site.lan/api/v4/projects"), runs("echo http://$H/x"))
	l := j.Tell(began, 5).Parties
	if len(l) != 2 || len(l[0].Left) != 2 || l[0].Left[0].Kind != "job" || l[0].Left[1].Kind != "container" {
		t.Fatalf("%+v", l)
	}
	if len(l[1].Calls) > 0 || !slices.Equal(whats(l[1]), []string{asks}) {
		t.Errorf("%+v", l[1])
	}
	c := New()
	c.Own = j.Own
	for _, from := range []string{"a", "b"} {
		for _, e := range []event.Event{
			{Kind: event.Login, Key: "SHA256:site"}, {Kind: event.Command, Command: "curl http://gitlab.site.lan/x"},
			{Kind: event.Command, Command: "D=$(hostname -d); curl https://git.$D/api https://${H}/x"},
			{Kind: event.ConnOpen, Data: map[string]any{"from_session": "z"}}, {Kind: event.HTTPRequest, Path: "/", UserAgent: "curl/ours", Client: "ours"},
		} {
			e.Session, e.SrcIP, e.Time = from, netip.MustParseAddr("192.0.2.1"), began
			c.Write(e)
		}
	}
	if got := c.Indicators(time.Time{}, nil); len(got) > 0 {
		t.Errorf("%+v", got)
	}
	if got := c.New(time.Time{}, 50); slices.ContainsFunc(got, func(s Sight) bool { return s.Kind == Agent || s.Kind == Client || s.Kind == Key }) {
		t.Errorf("%+v", got)
	}
}
