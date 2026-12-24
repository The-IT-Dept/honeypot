package sys

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	bin(systemctl, "systemctl")
	sbin(service, "service")
	sbin(powerCmd, "reboot", "shutdown", "halt", "poweroff", "init", "telinit")
}

// unitState is what an attacker did to a unit.
type unitState struct {
	Off, On, Masked bool
	PID             int
	Since           int64
}

// unit is a service as systemctl shows it.
type unit struct {
	name, desc, file, exec, docs string
	found, active, enabled       bool
	oneshot                      bool // finished, "active (exited)"
	masked                       bool
	pid, tasks                   int
	since                        time.Time
	rss                          int64
	cpu                          time.Duration
	base                         *world.Unit
	wanted                       string
}

// quiet are units that ran once at boot and are done.
var quiet = map[string]string{"apparmor": "Load AppArmor profiles", "ufw": "Uncomplicated firewall", "systemd-sysctl": "Apply Kernel Variables", "nvidia-cdi-refresh": "Refresh NVIDIA CDI specification file", "keyboard-setup": "Set the console keyboard layout", "systemd-modules-load": "Load Kernel Modules", "networkd-dispatcher": "Dispatcher daemon for systemd-networkd", "nvidia-mlnx-config": "Configure Mellanox adapters for GPUDirect"}

func unitName(n string) string {
	n = path.Base(n)
	n = strings.TrimSuffix(n, ".service")
	if n == "sshd" {
		n = "ssh"
	}
	return clip(n, 200)
}

func loadUnits(p *shell.Proc) map[string]unitState {
	st := map[string]unitState{}
	load(p, "units", &st)
	return st
}

// findUnit puts together the machine's units, the attacker's unit files and what was started or stopped.
func findUnit(p *shell.Proc, name string, st map[string]unitState) unit {
	u := unit{name: unitName(name), wanted: "multi-user.target"}
	m := p.Deps.Machine
	alive := func(pid int) (shell.Process, bool) {
		for _, x := range p.Procs.List() {
			if x.PID == pid {
				return x, true
			}
		}
		return shell.Process{}, false
	}
	for _, x := range world.Units(m) {
		if x.Name == u.name {
			u.found, u.desc, u.docs, u.exec, u.pid, u.tasks, u.since, u.rss, u.base = true, x.Desc, x.Docs, x.Args, x.PID, x.Tasks, m.Boot, x.RSS, &x
			_, u.active = alive(x.PID)
			u.cpu = time.Duration(x.CPU / 100 * float64(p.Now().Sub(m.Boot)))
		}
	}
	if d := quiet[u.name]; d != "" && !u.found {
		u.found, u.desc, u.active, u.oneshot, u.since, u.enabled = true, d, true, true, m.Boot.Add(9*time.Second), true
		u.file = "/usr/lib/systemd/system/" + u.name + ".service"
	}
	r := rootFS(p)
	for _, d := range []string{"/etc/systemd/system/", "/run/systemd/system/", "/usr/lib/systemd/system/"} {
		f := d + u.name + pick(strings.Contains(u.name, "."), "", ".service")
		b, err := r.ReadFile(f)
		if err != nil {
			continue
		}
		u.file, u.found = f, true
		for i, l := range strings.Split(clip(string(b), 64<<10), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
			if !ok || i > 500 {
				continue
			}
			switch v = strings.TrimSpace(v); strings.TrimSpace(k) {
			case "Description":
				u.desc = clip(v, 300)
			case "ExecStart":
				if u.base == nil {
					u.exec = clip(strings.TrimLeft(v, "-@+!:"), 4096)
				}
			case "WantedBy":
				if f := strings.Fields(v); len(f) > 0 {
					u.wanted = clip(path.Base(f[0]), 100)
				}
			}
		}
		break
	}
	if u.desc == "" {
		u.desc = u.name + ".service"
	}
	if _, err := r.Lstat("/etc/systemd/system/" + u.wanted + ".wants/" + u.name + ".service"); err == nil {
		u.enabled = true
	}
	if s, ok := st[u.name]; ok {
		u.masked = s.Masked
		if s.Off {
			u.active, u.since = false, time.Unix(s.Since, 0)
		} else if s.On {
			_, ok := alive(s.PID)
			u.active, u.pid, u.since, u.cpu = ok || s.PID == 0, s.PID, time.Unix(s.Since, 0), 0
			u.tasks = max(u.tasks, 1)
			u.rss = max(u.rss, 6212)
		}
	}
	return u
}

func (u unit) state() (active, sub string) {
	switch {
	case !u.active:
		return "inactive", "dead"
	case u.oneshot:
		return "active", "exited"
	}
	return "active", "running"
}

// startUnit starts u: it appears in ps. What it would run is recorded, not run.
func startUnit(p *shell.Proc, u unit, st map[string]unitState) {
	s := st[u.name]
	s.Off, s.On, s.Since = false, true, p.Now().Unix()
	args := u.exec
	stat := "Ssl"
	who, vsz := "root", int64(18220)
	if u.base != nil {
		stat, who, vsz = u.base.Stat, u.base.User, u.base.VSZ
	} else {
		args = strings.Join(strings.Fields(args), " ")
	}
	if args != "" && !u.oneshot {
		s.PID = p.Procs.Add(shell.Process{PPID: 1, User: who, TTY: "?", Stat: stat, Start: p.Now(), VSZ: vsz, RSS: max(u.rss, 6212), Args: clip(args, 1024)})
	}
	if len(st) < 256 || st[u.name] != (unitState{}) {
		st[u.name] = s
	}
}

func stopUnit(p *shell.Proc, u unit, st map[string]unitState) {
	if u.pid > 0 {
		world.Reap(p.Sys, u.pid)
	}
	s := st[u.name]
	s.Off, s.On, s.PID, s.Since = true, false, 0, p.Now().Unix()
	if len(st) < 256 || st[u.name] != (unitState{}) {
		st[u.name] = s
	}
}

func recordUnit(p *shell.Proc, verb string, u unit) {
	d := map[string]any{"unit": u.name, "action": verb}
	if u.base == nil && u.exec != "" {
		d["exec"] = u.exec
		tag(p, "persistence")
	}
	record(p, event.Event{Kind: Service, Command: typed(p), File: u.file, Data: d})
}

func systemctl(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("t:,type a,all l,full q,quiet no-pager now f,force user system global state: p:,property r,recursive H: M: n:,lines o: no-legend no-block no-ask-password plain failed version h,help value runtime no-wall no-reload s: signal: kill-who: i dry-run job-mode: root: message: when: reverse after before show-types P:", p.Args)
	if bad != "" {
		return fail(p, 1, "%s '%s'", pick(strings.HasPrefix(bad, "--"), "unrecognized option", "invalid option --"), strings.TrimPrefix(bad, pick(strings.HasPrefix(bad, "--"), "", "-")))
	}
	if o.has("version") {
		put(p, "systemd 255 (255.4-1ubuntu8.12)\n+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 -PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -BPF_FRAMEWORK -XKBCOMMON +UTMP +SYSVINIT default-hierarchy=unified\n")
		return 0
	}
	if o.has("h") {
		put(p, "systemctl [OPTIONS...] COMMAND ...\n\nQuery or send control commands to the system manager.\n\nUnit Commands:\n  list-units [PATTERN...]             List units currently in memory\n  list-timers [PATTERN...]            List timer units currently in memory,\n                                      ordered by next elapse\n  is-active PATTERN...                Check whether units are active\n  status [PATTERN...|PID...]          Show runtime status of one or more units\n  show [PATTERN...|JOB...]            Show properties of one or more\n                                      units/jobs or the manager\n  cat PATTERN...                      Show files and drop-ins of specified units\n  start UNIT...                       Start (activate) one or more units\n  stop UNIT...                        Stop (deactivate) one or more units\n  reload UNIT...                      Reload one or more units\n  restart UNIT...                     Start or restart one or more units\n\nUnit File Commands:\n  list-unit-files [PATTERN...]        List installed unit files\n  enable [UNIT...|PATH...]            Enable one or more unit files\n  disable UNIT...                     Disable one or more unit files\n  mask UNIT...                        Mask one or more units\n  unmask UNIT...                      Unmask one or more units\n\nSee the systemctl(1) man page for details.\n")
		return 0
	}
	verb, args := "list-units", o.args
	if len(args) > 0 {
		verb, args = args[0], args[1:]
	}
	args = args[:min(len(args), 32)]
	st := loadUnits(p)
	change := func(words string, need bool, f func(u unit) int) int {
		status := 0
		if len(args) == 0 {
			warn(p, "Too few arguments.")
			return 1
		}
		for _, a := range args {
			u := findUnit(p, a, st)
			full := u.name + pick(strings.Contains(u.name, "."), "", ".service")
			if !root(p) && !o.has("user") {
				warn(p, "Failed to %s %s: Interactive authentication required.\nSee system logs and 'systemctl status %s' for details.", words, clip(full, 200), clip(full, 200))
				status = 1
				continue
			}
			if need && !u.found {
				if slices.Contains([]string{"enable", "disable", "mask"}, words) {
					warn(p, "Failed to %s unit: Unit file %s does not exist.", words, full)
					status = 1
				} else {
					warn(p, "Failed to %s %s: Unit %s not found.", words, full, full)
					status = 5
				}
				continue
			}
			if s := f(u); s != 0 {
				status = s
			}
		}
		store(p, "units", st)
		return status
	}
	start := func(u unit) int {
		if u.masked {
			warn(p, "Failed to start %s.service: Unit %[1]s.service is masked.", u.name)
			return 1
		}
		if !u.active {
			startUnit(p, u, st)
		}
		recordUnit(p, "start", u)
		return 0
	}
	switch verb {
	case "start":
		return change(verb, true, start)
	case "restart", "try-restart", "reload-or-restart", "condrestart", "force-reload":
		if !pause(ctx, p, 400*time.Millisecond) {
			return 130
		}
		return change("restart", true, func(u unit) int {
			if u.pid > 0 && u.active {
				world.Reap(p.Sys, u.pid)
			}
			startUnit(p, u, st)
			recordUnit(p, "restart", u)
			return 0
		})
	case "reload":
		return change(verb, true, func(u unit) int {
			if !u.active {
				warn(p, "%s.service is not active, cannot reload.", u.name)
				return 1
			}
			return 0
		})
	case "stop", "kill":
		return change(verb, true, func(u unit) int {
			if u.active {
				stopUnit(p, u, st)
			}
			recordUnit(p, verb, u)
			return 0
		})
	case "enable", "reenable":
		return change("enable", true, func(u unit) int {
			if !u.enabled {
				dir, r := "/etc/systemd/system/"+u.wanted+".wants", rootFS(p)
				link := dir + "/" + u.name + ".service"
				_ = r.MkdirAll(dir, 0o755)
				if err := r.Symlink(u.file, link); err == nil {
					warn(p, "Created symlink %s → %s.", link, u.file)
				}
			}
			recordUnit(p, "enable", u)
			if o.has("now") {
				return start(u)
			}
			return 0
		})
	case "disable":
		return change(verb, true, func(u unit) int {
			link := "/etc/systemd/system/" + u.wanted + ".wants/" + u.name + ".service"
			if err := rootFS(p).Remove(link); err == nil {
				warn(p, "Removed \"%s\".", link)
			}
			if o.has("now") && u.active {
				stopUnit(p, u, st)
			}
			recordUnit(p, verb, u)
			return 0
		})
	case "mask", "unmask":
		return change(verb, false, func(u unit) int {
			s := st[u.name]
			link := "/etc/systemd/system/" + u.name + ".service"
			if s.Masked = verb == "mask"; s.Masked {
				if err := rootFS(p).Symlink("/dev/null", link); err == nil {
					warn(p, "Created symlink %s → /dev/null.", link)
				}
				if o.has("now") && u.active {
					stopUnit(p, u, st)
					s = st[u.name]
					s.Masked = true
				}
			} else if i, err := rootFS(p).Lstat(link); err == nil && i.Target == "/dev/null" {
				_ = rootFS(p).Remove(link)
				warn(p, "Removed \"%s\".", link)
			}
			if len(st) < 256 {
				st[u.name] = s
			}
			recordUnit(p, verb, u)
			return 0
		})
	case "daemon-reload", "daemon-reexec", "reset-failed", "set-default", "isolate", "preset", "set-property", "revert", "import-environment", "set-environment":
		if !root(p) && !o.has("user") {
			warn(p, "Failed to reload daemon: Interactive authentication required.")
			return 1
		}
		return 0
	case "is-active", "is-enabled", "is-failed":
		status := pick(verb == "is-enabled", 1, 3)
		for _, a := range args {
			u := findUnit(p, a, st)
			active, _ := u.state()
			s, ok := active, u.active
			switch verb {
			case "is-enabled":
				s, ok = pick(u.enabled, "enabled", "disabled"), u.enabled
				if u.masked {
					s, ok = "masked", false
				}
				if !u.found {
					s = "not-found"
					status = 4
				}
			case "is-failed":
				ok = false
			default:
				if !u.found {
					status = 4
				}
			}
			if ok {
				status = 0
			}
			if !o.has("q") {
				put(p, s+"\n")
			}
		}
		return status
	case "is-system-running":
		put(p, "running\n")
		return 0
	case "get-default":
		put(p, "graphical.target\n")
		return 0
	case "status":
		return unitStatus(p, args, st)
	case "cat":
		status := 0
		for _, a := range args {
			u := findUnit(p, a, st)
			b, err := rootFS(p).ReadFile(u.file)
			if !u.found || err != nil {
				warn(p, "No files found for %s.service.", u.name)
				status = 1
				continue
			}
			put(p, "# "+u.file+"\n"+string(b))
		}
		return status
	case "show":
		for _, a := range args {
			u := findUnit(p, a, st)
			active, sub := u.state()
			kv := [][2]string{{"Type", pick(u.oneshot, "oneshot", "simple")}, {"Restart", "on-failure"}, {"MainPID", strconv.Itoa(pick(u.active, u.pid, 0))}, {"ExecStart", "{ path=" + strings.SplitN(u.exec+" ", " ", 2)[0] + " ; argv[]=" + u.exec + " ; ignore_errors=no }"}, {"Id", u.name + ".service"}, {"Names", u.name + ".service"}, {"Description", u.desc}, {"LoadState", pick(u.found, "loaded", "not-found")}, {"ActiveState", active}, {"SubState", sub}, {"FragmentPath", u.file}, {"UnitFileState", pick(u.enabled, "enabled", "disabled")}}
			want := strings.Split(strings.Join(append(o.all("p"), o.all("P")...), ","), ",")
			for _, x := range kv {
				if want[0] == "" || slices.Contains(want, x[0]) {
					put(p, pick(o.has("value", "P"), "", x[0]+"=")+x[1]+"\n")
				}
			}
		}
		return 0
	case "list-units", "list-unit-files", "list-timers", "list-sockets":
		return listUnits(p, verb, o, args, st)
	case "poweroff", "reboot", "halt", "kexec", "suspend", "hibernate":
		if verb == "suspend" || verb == "hibernate" {
			warn(p, "Call to %s failed: Sleep verb '%s' not supported", strings.ToUpper(verb[:1])+verb[1:], verb)
			return 1
		}
		return power(p, typed(p))
	}
	warn(p, "Unknown command verb '%s', did you mean 'status'?", clip(verb, 200))
	return 1
}

func unitStatus(p *shell.Proc, args []string, st map[string]unitState) int {
	m := p.Deps.Machine
	if len(args) == 0 {
		say(p, "● %s\n    State: running\n    Units: 742 loaded (incl. loaded aliases)\n     Jobs: 0 queued\n   Failed: 0 units\n    Since: %s; %s ago\n  systemd: 255.4-1ubuntu8.12\n   CGroup: /\n           ├─init.scope\n           │ └─1 /sbin/init\n           └─system.slice\n", hostName(p), m.Boot.UTC().Format("Mon 2006-01-02 15:04:05 MST"), sinceText(p.Now().Sub(m.Boot)))
		var on []unit
		for _, x := range world.Units(m) {
			if u := findUnit(p, x.Name, st); u.active {
				on = append(on, u)
			}
		}
		for i, u := range on {
			last := i == len(on)-1
			say(p, "             %s%s.service\n             %s └─%d %s\n", pick(last, "└─", "├─"), u.name, pick(last, "  ", "│ "), u.pid, strings.TrimPrefix(u.exec, "@"))
		}
		return 0
	}
	status := 0
	for i, a := range args {
		if n, err := strconv.Atoi(a); err == nil { // a PID
			for _, x := range world.Units(m) {
				if x.PID == n {
					a = x.Name
				}
			}
		}
		u := findUnit(p, a, st)
		if !u.found {
			warn(p, "Unit %s.service could not be found.", u.name)
			status = 4
			continue
		}
		if i > 0 {
			put(p, "\n")
		}
		active, sub := u.state()
		dot := pick(u.active, "●", "○")
		if p.IsTTY(1) && u.active {
			dot, active = "\x1b[0;1;32m●\x1b[0m", "\x1b[0;1;32mactive"
			sub += ")\x1b[0m"
		} else {
			sub += ")"
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%s %s.service - %s\n     Loaded: loaded (%s; %s; preset: enabled)\n     Active: %s (%s", dot, u.name, u.desc, u.file, pick(u.masked, "masked", pick(u.enabled, "enabled", "disabled")), active, sub)
		if !u.since.IsZero() {
			fmt.Fprintf(&b, " since %s; %s ago", u.since.UTC().Format("Mon 2006-01-02 15:04:05 MST"), sinceText(p.Now().Sub(u.since)))
		}
		b.WriteByte('\n')
		if u.docs != "" {
			b.WriteString("       Docs: " + u.docs + "\n")
		}
		if u.active && !u.oneshot {
			mem := float64(u.rss) / 1024
			fmt.Fprintf(&b, "   Main PID: %d (%s)\n      Tasks: %d (limit: 629145)\n     Memory: %.1fM (peak: %.1fM)\n        CPU: %s\n     CGroup: /system.slice/%s.service\n             └─%d %s\n", u.pid, world.Comm(u.exec), u.tasks, mem, mem*1.4, cpuText(u.cpu), u.name, u.pid, pick(strings.HasPrefix(u.exec, "sshd:"), `"`+u.exec+`"`, strings.TrimPrefix(u.exec, "@")))
		}
		put(p, b.String())
		var l []world.LogLine
		for _, x := range journal(p, p.Now().Add(-48*time.Hour), p.Now()) {
			if x.Unit == u.name {
				l = append(l, x)
			}
		}
		if l = l[max(0, len(l)-10):]; len(l) > 0 && u.active {
			put(p, "\n")
			for _, x := range l {
				say(p, "%s %s %s[%d]: %s\n", x.At.UTC().Format("Jan 02 15:04:05"), hostName(p), x.Prog, x.PID, x.Text)
			}
		}
		if !u.active {
			status = 3
		}
	}
	return status
}

// sinceText is how long ago, the way systemd says it: "2 weeks 3 days".
func sinceText(d time.Duration) string {
	days := int(d.Hours()) / 24
	n := func(v int, s string) string { return fmt.Sprintf("%d %s%s", v, s, plural(v, "", "s")) }
	switch {
	case days >= 60:
		return n(days/30, "month") + " " + n(days%30, "day")
	case days >= 14:
		return n(days/7, "week") + " " + n(days%7, "day")
	case days > 0:
		return n(days, "day")
	case d >= time.Hour:
		return fmt.Sprintf("%dh %dmin", int(d.Hours()), int(d.Minutes())%60)
	case d >= time.Minute:
		return fmt.Sprintf("%dmin %ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%ds", max(0, int(d.Seconds())))
}

func cpuText(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%.3fs", max(d, 41*time.Millisecond).Seconds())
	}
	s := int(d.Seconds())
	t := fmt.Sprintf("%dmin %d.%03ds", s/60%60, s%60, d.Milliseconds()%1000)
	if s >= 3600 {
		t = fmt.Sprintf("%dh ", s/3600) + t
	}
	return t
}

func listUnits(p *shell.Proc, verb string, o *opts, args []string, st map[string]unitState) int {
	m := p.Deps.Machine
	names := map[string]bool{}
	for _, u := range world.Units(m) {
		names[u.Name] = true
	}
	for n := range quiet {
		names[n] = true
	}
	for n := range st {
		names[n] = true
	}
	if l, err := rootFS(p).ReadDir("/etc/systemd/system"); err == nil {
		for _, x := range l {
			if n, ok := strings.CutSuffix(x.Name, ".service"); ok && len(names) < 2000 {
				names[n] = true
			}
		}
	}
	var units []unit
	for n := range names {
		u := findUnit(p, n, st)
		ok := len(args) == 0
		for _, a := range args {
			g, err := path.Match(clip(strings.TrimSuffix(a, ".service"), 200), u.name)
			ok = ok || err == nil && g
		}
		if u.found && ok {
			units = append(units, u)
		}
	}
	slices.SortFunc(units, func(a, b unit) int { return strings.Compare(a.name, b.name) })
	if t := o.get("t", "service"); t != "service" {
		units = nil
	}
	legend := !o.has("no-legend")
	switch verb {
	case "list-timers":
		now := p.Now().UTC()
		rows := [][]string{{"NEXT", "LEFT", "LAST", "PASSED", "UNIT", "ACTIVATES"}}
		f := "Mon 2006-01-02 15:04:05 MST"
		for _, t := range []struct {
			name  string
			every time.Duration
			at    time.Duration
		}{{"sysstat-collect", 10 * time.Minute, 0}, {"apt-daily", 12 * time.Hour, 0}, {"motd-news", 12 * time.Hour, 0}, {"dpkg-db-backup", 24 * time.Hour, 0}, {"logrotate", 24 * time.Hour, 0}, {"apt-daily-upgrade", 24 * time.Hour, 6 * time.Hour}, {"fstrim", 7 * 24 * time.Hour, 0}} {
			d := time.Duration(m.Seed.Int("timer/"+t.name, int(min(t.every, time.Hour)/time.Second))) * time.Second
			last := now.Add(-t.at - d).Truncate(t.every).Add(t.at + d)
			next := last.Add(t.every)
			rows = append(rows, []string{next.Format(f), sinceText(next.Sub(now)), last.Format(f), sinceText(now.Sub(last)) + " ago", t.name + ".timer", t.name + ".service"})
		}
		put(p, table(rows, "llllll", " "))
		if legend {
			say(p, "\n%d timers listed.\nPass --all to see loaded but inactive timers, too.\n", len(rows)-1)
		}
		return 0
	case "list-sockets":
		put(p, "LISTEN                        UNIT                         ACTIVATES\n/run/dbus/system_bus_socket   dbus.socket                  dbus.service\n/run/docker.sock              docker.socket                docker.service\n/run/systemd/journal/socket   systemd-journald.socket      systemd-journald.service\n0.0.0.0:22                    ssh.socket                   ssh.service\n\n4 sockets listed.\n")
		return 0
	case "list-unit-files":
		rows := [][]string{}
		if legend {
			rows = append(rows, []string{"UNIT FILE", "STATE", "PRESET"})
		}
		for _, u := range units {
			s := pick(u.masked, "masked", pick(u.enabled, "enabled", "disabled"))
			if v := o.get("state", ""); v != "" && v != s {
				continue
			}
			rows = append(rows, []string{u.name + ".service", s, "enabled"})
		}
		put(p, table(rows, "lll", " "))
		if legend {
			say(p, "\n%d unit files listed.\n", len(rows)-1)
		}
		return 0
	}
	rows := [][]string{}
	if legend {
		rows = append(rows, []string{"  UNIT", "LOAD", "ACTIVE", "SUB", "DESCRIPTION"})
	}
	want := o.get("state", "")
	n := 0
	for _, u := range units {
		a, s := u.state()
		if o.has("failed") || want != "" && !slices.Contains(strings.Split(want, ","), a) && !slices.Contains(strings.Split(want, ","), s) || want == "" && !o.has("a") && !u.active {
			continue
		}
		n++
		rows = append(rows, []string{"  " + u.name + ".service", "loaded", a, s, u.desc})
	}
	if n == 0 {
		put(p, "  UNIT LOAD ACTIVE SUB DESCRIPTION\n\n0 loaded units listed.\n")
		return 0
	}
	put(p, table(rows, "lllll", " "))
	if legend {
		say(p, "\nLegend: LOAD   → Reflects whether the unit definition was properly loaded.\n        ACTIVE → The high-level unit activation state, i.e. generalization of SUB.\n        SUB    → The low-level unit activation state, values depend on unit type.\n\n%d loaded units listed.%s\n", n, pick(o.has("a"), "", " Pass --all to see loaded but inactive units, too.\nTo show all installed unit files use 'systemctl list-unit-files'."))
	}
	return 0
}

func service(ctx context.Context, p *shell.Proc) int {
	switch {
	case len(p.Args) == 0 || p.Args[0] == "--help" || p.Args[0] == "-h":
		warn(p, "Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]")
		return 1
	case p.Args[0] == "--status-all":
		st := loadUnits(p)
		for _, n := range []string{"apparmor", "cron", "dbus", "docker", "irqbalance", "mosquitto", "munge", "rpcbind", "slurmd", "ssh", "ufw"} { //nolint:misspell // the broker
			say(p, " [ %s ]  %s\n", pick(findUnit(p, n, st).active, "+", "-"), n)
		}
		return 0
	case len(p.Args) == 1:
		warn(p, "Usage: /etc/init.d/%s {start|stop|restart|force-reload|status}", clip(p.Args[0], 200))
		return 1
	}
	q := *p
	q.Name, q.Args = "systemctl", []string{p.Args[1], p.Args[0]}
	if p.Args[1] == "--full-restart" {
		q.Args[0] = "restart"
	}
	if !findUnit(p, p.Args[0], loadUnits(p)).found {
		warn(p, "%s: unrecognized service", clip(p.Args[0], 200))
		return 4
	}
	return systemctl(ctx, &q)
}

func powerCmd(ctx context.Context, p *shell.Proc) int {
	name := self(p)
	switch name {
	case "init", "telinit":
		if len(p.Args) == 0 {
			warn(p, "init: required argument missing.")
			return 1
		}
		if p.Args[0] != "0" && p.Args[0] != "6" {
			if !root(p) {
				warn(p, "Failed to set runlevel: Interactive authentication required.")
				return 1
			}
			return 0
		}
	case "shutdown":
		o, bad := getopt("H,halt P,poweroff r,reboot h k c no-wall show help", p.Args)
		switch {
		case bad != "":
			return fail(p, 1, "invalid option -- '%s'", strings.TrimLeft(bad, "-"))
		case o.has("c"):
			return 0
		}
		when := "+1"
		if len(o.args) > 0 {
			when = o.args[0]
		}
		if when != "now" && when != "+0" {
			if !root(p) {
				break
			}
			var at time.Time
			if n, err := strconv.Atoi(strings.TrimPrefix(when, "+")); err == nil && n >= 0 && n < 1e6 {
				at = p.Now().UTC().Add(time.Duration(n) * time.Minute)
			} else if t, err := time.Parse("15:04", when); err == nil {
				at = p.Now().UTC().Truncate(24 * time.Hour).Add(time.Duration(t.Hour()*60+t.Minute()) * time.Minute)
				if at.Before(p.Now()) {
					at = at.Add(24 * time.Hour)
				}
			} else {
				warn(p, "Failed to parse time specification: %s", clip(when, 100))
				return 1
			}
			record(p, event.Event{Kind: Power, Command: typed(p)})
			warn(p, "Shutdown scheduled for %s, use 'shutdown -c' to cancel.", at.Format("Mon 2006-01-02 15:04:05 MST"))
			return 0
		}
	}
	if st := power(p, typed(p)); st != 0 {
		return st
	}
	pause(ctx, p, time.Second)
	return 0
}

// power records the order and takes the session down with the machine: the connection drops as it would.
func power(p *shell.Proc, line string) int {
	if !root(p) {
		warn(p, "Failed to set wall message, ignoring: Interactive authentication required.\nCall to %s failed: Interactive authentication required.", pick(strings.Contains(line, "reboot") || strings.Contains(line, "-r"), "Reboot", "PowerOff"))
		return 1
	}
	record(p, event.Event{Kind: Power, Command: line})
	if p.IsTTY(1) {
		down := pick(strings.Contains(line, "reboot") || strings.Contains(line, "-r") || strings.Contains(line, "6"), "reboot", "power off")
		say(p, "\nBroadcast message from root@%s on %s (%s):\n\nThe system will %s now!\n\n", hostName(p), p.TTY, p.Now().UTC().Format("Mon 2006-01-02 15:04:05 MST"), down)
	}
	list := map[int]shell.Process{}
	for _, x := range p.Procs.List() {
		list[x.PID] = x
	}
	top := 0
	for x, ok := list[p.PID]; ok && x.PID > 1 && top != x.PID; x, ok = list[x.PPID] {
		top = x.PID
	}
	if top > 0 {
		p.Procs.Kill(top)
	}
	return 0
}

// jobGone reports whether the inference job was killed.
func jobGone(p *shell.Proc) bool {
	pid := telemetry.JobOf(p.Deps.Machine).PID
	return !slices.ContainsFunc(p.Procs.List(), func(x shell.Process) bool { return x.PID == pid })
}
