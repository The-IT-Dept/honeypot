package sys

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	bin(systemctl, "systemctl")
	sbin(service, "service")
	sbin(powerCmd, "reboot", "shutdown", "halt", "poweroff", "init", "telinit", "runlevel")
}

// unitState is what an attacker did to a unit.
type unitState struct {
	Off, On, Masked bool
	PID             int
	Since           int64

	// Of a unit that the visitor brought and that has really run:
	Sub       string // running, exited, dead, failed, start, auto-restart, waiting
	Result    string // exit-code or signal, when it failed
	Main, Pre ran    // its main process, and the last that ended
	Took      int64  // milliseconds

	Again, Quick int // how often systemd has started it again, and how often since First
	First        int64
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
	sysv                         bool // made of a script in /etc/init.d
	now                          unitState
	unitFile
}

// quiet are units that ran once at boot and are done.
var quiet = map[string]string{"apparmor": "Load AppArmor profiles", "ufw": "Uncomplicated firewall", "netfilter-persistent": "netfilter persistent configuration", "systemd-sysctl": "Apply Kernel Variables", "nvidia-cdi-refresh": "Refresh NVIDIA CDI specification file", "keyboard-setup": "Set the console keyboard layout", "systemd-modules-load": "Load Kernel Modules", "networkd-dispatcher": "Dispatcher daemon for systemd-networkd", "nvidia-mlnx-config": "Configure Mellanox adapters for GPUDirect"}

// quietOn are those of a machine.
func quietOn(m *identity.Machine) map[string]string {
	if !m.Serves() {
		return quiet
	}
	l := maps.Clone(quiet)
	maps.DeleteFunc(l, func(n, _ string) bool { return strings.HasPrefix(n, "nvidia") })
	if m.Role == "storage" {
		l["nfs-server"] = "NFS server and services"
	}
	return l
}

func unitName(n string) string {
	n = path.Base(n)
	n = strings.TrimSuffix(n, ".service")
	switch n {
	case "sshd":
		n = "ssh"
	case "nfs-kernel-server":
		n = "nfs-server"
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
	for _, x := range world.Services(m, p.Deps.Bus) {
		if x.Name == u.name {
			u.found, u.desc, u.docs, u.exec, u.pid, u.tasks, u.since, u.rss, u.base = true, x.Desc, x.Docs, x.Args, x.PID, x.Tasks, m.Boot, x.RSS, &x
			_, u.active = alive(x.PID)
			u.cpu = time.Duration(x.CPU / 100 * float64(p.Now().Sub(m.Boot)))
		}
	}
	d := quietOn(m)[u.name]
	if _, up := postMaster(p); u.name == "postfix" && up { // the unit that stands for all its instances
		d, u.docs = "Postfix Mail Transport Agent", "man:postfix(1)"
	}
	if d != "" && !u.found {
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
		u.unitFile = parseUnit(b)
		u.desc = pick(u.unitFile.desc == "", u.desc, u.unitFile.desc)
		if l := u.unitFile.docs; len(l) > 0 && u.base == nil {
			u.docs = clip(strings.Join(l, " "), 300)
		}
		if l := u.start; len(l) > 0 && u.base == nil {
			line, _ := commandOf(l[0])
			u.exec = clip(line, 4096)
		}
		if l := u.unitFile.wanted; len(l) > 0 {
			u.wanted = clip(path.Base(l[0]), 100)
		}
		break
	}
	for _, f := range dropIns(p, u) {
		b, _ := r.ReadFile(f)
		more := parseUnit(b)
		u.restart, u.oom = cmp.Or(more.restart, u.restart), cmp.Or(more.oom, u.oom)
	}
	if !u.found {
		sysv(p, &u)
	}
	if u.desc == "" {
		u.desc = u.full()
	}
	if _, err := r.Lstat("/etc/systemd/system/" + u.wanted + ".wants/" + u.full()); err == nil {
		u.enabled = true
	}
	if s, ok := st[u.name]; ok {
		u.masked, u.now = s.Masked, s
		if s.Sub != "" && u.base == nil {
			_, ok := alive(s.PID)
			u.pid, u.since, u.cpu, u.tasks, u.rss = s.PID, time.Unix(s.Since, 0), 0, 1, 6212
			if s.Sub == "running" && !ok { // whoever ran it is gone
				u.now.Sub = "dead"
			}
			u.active = slices.Contains([]string{"running", "exited", "waiting"}, u.now.Sub)
			u.oneshot = u.now.Sub == "exited"
		} else if s.Off {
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
	case u.now.Sub == "failed":
		return "failed", "failed"
	case u.now.Sub == "start" || u.now.Sub == "auto-restart":
		return "activating", u.now.Sub
	case !u.active:
		return "inactive", "dead"
	case u.now.Sub == "waiting":
		return "active", "waiting"
	case u.oneshot:
		return "active", "exited"
	}
	return "active", "running"
}

// brought reports whether the unit is the visitor's own and has something to run.
func (u unit) brought() bool {
	_, _, packaged := daemonOf(u.exec)
	if packaged && !slices.ContainsFunc(slices.Collect(maps.Values(daemons)), func(d daemon) bool { return d.exec == u.exec }) {
		packaged = !slices.Contains([]string{"redis-server", "nginx", "apache2"}, path.Base(strings.Fields(u.exec)[0])) // it runs: see tell
	}
	return u.base == nil && !u.oneshot && u.file != "" && !packaged && (len(u.start) > 0 || u.after > 0)
}

// startUnit starts u and reports whether it did. One of the machine's own only appears in ps.
func startUnit(ctx context.Context, p *shell.Proc, u unit, st map[string]unitState, wait bool) bool {
	if u.brought() || u.base == nil && u.now.Sub == "exited" {
		return launchUnit(ctx, p, u, st, wait)
	}
	pretend(p, u, st)
	if slices.Contains(ready, u.name) {
		logUnit(p, u.name, "", 0, "Starting %s...", u.title())
	}
	logUnit(p, u.name, "", 0, "Started %s.", u.title())
	return true
}

// pretend has u in the process table without running anything.
func pretend(p *shell.Proc, u unit, st map[string]unitState) {
	s := st[u.name]
	s = unitState{Masked: s.Masked, On: true, Since: p.Now().Unix()}
	args := u.exec
	stat := "Ssl"
	var who string
	vsz := int64(18220)
	if u.base != nil {
		stat, who, vsz = u.base.Stat, u.base.User, u.base.VSZ
	} else {
		args, who = shown(args)
		args = strings.Join(strings.Fields(args), " ")
	}
	if args != "" && !u.oneshot {
		s.PID = p.Procs.Add(shell.Process{PPID: 1, User: who, TTY: "?", Stat: stat, Start: p.Now(), VSZ: vsz, RSS: max(u.rss, 6212), Cgroup: groupOf(p, u.full()), Args: clip(args, 1024)})
	}
	setUnit(p, st, u.name, s)
}

func stopUnit(p *shell.Proc, u unit, st map[string]unitState) {
	if ran := (jobKey{p.FS.Overlay(), u.name}).end(); ran || u.brought() || u.base != nil && u.active {
		logUnit(p, u.name, "", 0, "Stopping %s...", u.title())
		logUnit(p, u.name, "", 0, "%s: Deactivated successfully.", u.full())
		logUnit(p, u.name, "", 0, "Stopped %s.", u.title())
	}
	if u.pid > 0 {
		world.Reap(p.Sys, u.pid)
	}
	now := unitState{Masked: st[u.name].Masked, Off: true, Since: p.Now().Unix()}
	if u.base != nil && u.pid > 0 && u.active {
		sig := 0 // most catch SIGTERM and leave tidily
		if u.name == "cron" {
			sig = 15
		}
		now.over(p, u, u.pid, sig)
	}
	setUnit(p, st, u.name, now)
}

// over notes how the main process of one of the machine's own services ended.
func (s *unitState) over(p *shell.Proc, u unit, pid, sig int) {
	s.Took = p.Now().Sub(u.since).Milliseconds()
	s.Main = ran{PID: pid, Which: "ExecStart", Line: u.exec, Sig: sig, Over: true, Terminated: sig != 0}
	if len(u.start) > 0 {
		s.Main.Line = u.start[0]
	}
	s.Pre = s.Main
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
			full := u.full()
			if !root(p) && !o.has("user") {
				warn(p, "Failed to %s %s: Interactive authentication required.\nSee system logs and 'systemctl status %s' for details.", words, clip(full, 200), clip(full, 200))
				status = 1
				continue
			}
			if need && !u.found {
				if slices.Contains([]string{"enable", "disable", "mask"}, words) {
					warn(p, "Failed to %s unit: Unit file %s does not exist.", words, full)
					status = 1
				} else if words == "kill" {
					warn(p, "Failed to kill unit %s: Unit %[1]s not loaded.", full)
					status = 1
				} else {
					warn(p, "Failed to %s %s: Unit %s not %s.", words, full, full, pick(words == "stop", "loaded", "found"))
					status = 5
				}
				continue
			}
			if s := f(u); s != 0 {
				status = s
			}
		}
		return status
	}
	run := func(u unit, verb string) int {
		full := u.full()
		if why := u.bad(p); why != "" && !u.masked {
			recordUnit(p, verb, u)
			if why != "none" {
				logUnit(p, u.name, "", 0, "%s", why)
				logUnit(p, u.name, "", 0, "%s: Unit configuration has fatal error, unit will not be started.", full)
			}
			warn(p, "Failed to %s %s: Unit %[2]s has a bad unit file setting.\nSee system logs and 'systemctl status %[2]s' for details.", verb, full)
			return 1
		}
		if u.masked {
			warn(p, "Failed to %s %s: Unit %[2]s is masked.", verb, full)
			return 1
		}
		recordUnit(p, verb, u)
		if (verb == "restart" || !u.active) && !startUnit(ctx, p, u, st, !o.has("no-block")) {
			warn(p, "Job for %s failed because the control process exited with error code.\nSee \"systemctl status %[1]s\" and \"journalctl -xeu %[1]s\" for details.", full)
			return 1
		}
		return 0
	}
	start := func(u unit) int { return run(u, "start") }
	switch verb {
	case "start":
		return change(verb, true, start)
	case "restart", "try-restart", "reload-or-restart", "condrestart", "force-reload":
		if !pause(ctx, p, 400*time.Millisecond) {
			return 130
		}
		return change("restart", true, func(u unit) int {
			if u.masked || u.bad(p) != "" {
				return run(u, "restart")
			}
			if u.active || (jobKey{p.FS.Overlay(), u.name}).goes() {
				stopUnit(p, u, st)
			}
			return run(u, "restart")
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
			if u.active || (jobKey{p.FS.Overlay(), u.name}).goes() {
				stopUnit(p, u, st)
			}
			recordUnit(p, verb, u)
			return 0
		})
	case "enable", "reenable":
		return change("enable", true, func(u unit) int {
			switch {
			case u.sysv:
				warn(p, "%s is not a native service, redirecting to systemd-sysv-install.\nExecuting: /usr/lib/systemd/systemd-sysv-install enable %s", u.full(), u.name)
				rcLinks(p, u.name, true)
			case u.static():
				warn(p, "%s", noInstall)
			case !u.enabled:
				dir, r := "/etc/systemd/system/"+u.wanted+".wants", rootFS(p)
				link := dir + "/" + u.full()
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
			link := "/etc/systemd/system/" + u.wanted + ".wants/" + u.full()
			if u.sysv {
				warn(p, "%s is not a native service, redirecting to systemd-sysv-install.\nExecuting: /usr/lib/systemd/systemd-sysv-install disable %s", u.full(), u.name)
				rcLinks(p, u.name, false)
			} else if err := rootFS(p).Remove(link); err == nil {
				warn(p, "Removed \"%s\".", link)
			}
			if o.has("now") && (u.active || (jobKey{p.FS.Overlay(), u.name}).goes()) {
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
			setUnit(p, st, u.name, s)
			recordUnit(p, verb, u)
			return 0
		})
	case "set-property":
		if !root(p) {
			warn(p, "Failed to set unit properties on %s: Interactive authentication required.", strings.Join(args[:min(len(args), 1)], ""))
			return 1
		}
		return setProperty(p, args, o.has("runtime"), st)
	case "daemon-reload", "daemon-reexec", "reset-failed", "set-default", "isolate", "preset", "revert", "import-environment", "set-environment":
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
				s = u.filed()
				ok = u.enabled && !u.masked || s == "static"
				if !u.found {
					s = "not-found"
					status = 4
				}
			case "is-failed":
				ok = active == "failed"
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
		for _, s := range st {
			if s.Sub == "failed" {
				put(p, "degraded\n")
				return 1
			}
		}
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
			if l, ok := loginUnit(p, a); ok && len(l.files) > 0 { // it has nothing but drop-ins
				for i, f := range l.files {
					b, _ := rootFS(p).ReadFile(f)
					put(p, pick(i > 0, "\n", "")+"# "+f+"\n"+string(b))
				}
				continue
			}
			u := findUnit(p, a, st)
			b, err := rootFS(p).ReadFile(u.file)
			if !u.found || err != nil {
				warn(p, "No files found for %s.service.", u.name)
				status = 1
				continue
			}
			put(p, "# "+u.file+"\n"+string(b))
			for _, f := range dropIns(p, u) {
				b, _ := rootFS(p).ReadFile(f)
				put(p, "\n# "+f+"\n"+string(b))
			}
		}
		return status
	case "show":
		for _, a := range args {
			var kv [][2]string
			if l, ok := loginUnit(p, a); ok {
				kv = l.shown(p)
			} else {
				kv = unitShown(p, findUnit(p, a, st))
			}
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
		return power(ctx, p, verb == "poweroff" || verb == "halt")
	}
	warn(p, "Unknown command verb '%s', did you mean 'status'?", clip(verb, 200))
	return 1
}

// unitShown is what systemctl show has for a unit.
func unitShown(p *shell.Proc, u unit) [][2]string {
	active, sub := u.state()
	kv := [][2]string{{"Type", pick(u.oneshot && u.kind == "", "oneshot", pick(u.kind == "", "simple", u.kind))}, {"Restart", pick(u.brought(), pick(u.restart == "", "no", u.restart), "on-failure")}, {"MainPID", strconv.Itoa(pick(u.active && !u.sysv, u.pid, 0))}, {"ExecStart", "{ path=" + strings.SplitN(u.exec+" ", " ", 2)[0] + " ; argv[]=" + u.exec + " ; ignore_errors=no }"}, {"Id", u.full()}, {"Names", u.full()}, {"Description", u.desc}, {"LoadState", pick(u.found, "loaded", "not-found")}, {"ActiveState", active}, {"SubState", sub}, {"FragmentPath", u.file}, {"UnitFileState", pick(u.enabled, "enabled", "disabled")}, {"Result", pick(u.now.Result == "", "success", u.now.Result)}, {"ExecMainStatus", strconv.Itoa(u.now.Main.Code + u.now.Main.Sig)}}
	return append(append(kv, [2]string{"OOMPolicy", cmp.Or(u.oom, "stop")}, [2]string{"DropInPaths", strings.Join(dropIns(p, u), " ")}), memoryShown(p, u.full(), groupOf(p, u.full()))...)
}

func unitStatus(p *shell.Proc, args []string, st map[string]unitState) int {
	m := p.Deps.Machine
	if len(args) == 0 {
		say(p, "● %s\n    State: running\n    Units: 742 loaded (incl. loaded aliases)\n     Jobs: 0 queued\n   Failed: 0 units\n    Since: %s; %s ago\n  systemd: 255.4-1ubuntu8.12\n   CGroup: /\n           ├─init.scope\n           │ └─1 /sbin/init\n           └─system.slice\n", hostName(p), m.Boot.UTC().Format("Mon 2006-01-02 15:04:05 MST"), sinceText(p.Now().Sub(m.Boot)))
		var on []unit
		for _, x := range world.Services(m, p.Deps.Bus) {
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
			for _, x := range world.Services(m, p.Deps.Bus) {
				if x.PID == n {
					a = x.Name
				}
			}
		}
		if l, ok := loginUnit(p, a); ok {
			put(p, pick(i > 0, "\n", "")+l.status(p))
			continue
		}
		u := findUnit(p, a, st)
		if !u.found {
			warn(p, "Unit %s could not be found.", u.full())
			status = 4
			continue
		}
		if i > 0 {
			put(p, "\n")
		}
		put(p, u.status(p))
		var l []world.LogLine
		for _, x := range journal(p, p.Now().Add(-48*time.Hour), p.Now()) {
			if x.Unit == u.name {
				l = append(l, x)
			}
		}
		if u.active { // of the run before it says nothing
			for i := len(l) - 1; i >= 0; i-- {
				if s := l[i]; s.PID == 1 && (strings.HasSuffix(s.Text, ": Deactivated successfully.") || strings.Contains(s.Text, ": Failed with result '") || strings.HasPrefix(s.Text, "Stopped ")) {
					l = l[i+1:]
					break
				}
			}
		}
		if l = l[max(0, len(l)-10):]; len(l) > 0 && (u.active || u.now.Sub != "" || u.now.Main.PID != 0) {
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
	for _, u := range world.Services(m, p.Deps.Bus) {
		names[u.Name] = true
	}
	for n := range quietOn(p.Deps.Machine) {
		names[n] = true
	}
	if _, up := postMaster(p); up {
		names["postfix"] = true
	}
	for n := range st {
		names[n] = true
	}
	for _, d := range []string{"/etc/systemd/system", "/usr/lib/systemd/system"} {
		l, _ := rootFS(p).ReadDir(d)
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
			s := u.filed()
			if v := o.get("state", ""); v != "" && v != s {
				continue
			}
			rows = append(rows, []string{u.full(), s, pick(s == "static" || s == "generated", "-", "enabled")})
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
		if o.has("failed") && a != "failed" || want != "" && !slices.Contains(strings.Split(want, ","), a) && !slices.Contains(strings.Split(want, ","), s) || want == "" && !o.has("a") && a == "inactive" {
			continue
		}
		n++
		rows = append(rows, []string{pick(a == "failed", "● ", "  ") + u.full(), "loaded", a, s, u.desc})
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
		l, _ := rootFS(p).ReadDir("/etc/init.d")
		for _, x := range l[:min(len(l), 100)] {
			n := x.Name
			if strings.HasPrefix(n, ".") || x.Mode&0o111 == 0 {
				continue
			}
			say(p, " [ %s ]  %s\n", pick(findUnit(p, n, st).active, "+", "-"), n)
		}
		return 0
	}
	verb := append(p.Args, "")[1]
	if !slices.Contains([]string{"start", "stop", "restart", "status", "reload", "force-reload", "try-restart", "force-stop", "--full-restart"}, verb) { // for the script, if there is one
		script := "/etc/init.d/" + path.Base(p.Args[0])
		if i, err := rootFS(p).Stat(script); err != nil || i.Mode&0o111 == 0 {
			warn(p, "%s: unrecognized service", clip(p.Args[0], 200))
			return 4
		}
		q := *p
		q.Dir = "/"
		return q.Bare("PATH="+p.Getenv("PATH"), "TERM="+p.Getenv("TERM"), "LANG="+p.Getenv("LANG")).Exec(ctx, script, p.Args[1:]...)
	}
	q := *p
	q.Name, q.Args = "systemctl", []string{p.Args[1], p.Args[0]}
	if p.Args[1] == "--full-restart" {
		q.Args[0] = "restart"
	}
	return systemctl(ctx, &q)
}
