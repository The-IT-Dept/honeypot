package sys

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// What systemd knows of the memory of a unit is what the kernel has in its control group.

var (
	userSlice    = regexp.MustCompile(`^user-(\d{1,9})\.slice$`)
	sessionScope = regexp.MustCompile(`^session-(\w{1,20})\.scope$`)
)

// groupOf is the control group of a unit, below /sys/fs/cgroup, whether it is there or not.
func groupOf(p *shell.Proc, unit string) string {
	switch {
	case userSlice.MatchString(unit):
		return "user.slice/" + unit
	case sessionScope.MatchString(unit):
		_, at := p.Cgroups()
		for _, g := range at {
			if path.Base(g) == unit {
				return g
			}
		}
		return "user.slice/none/" + unit
	case unit == "system.slice", unit == "user.slice", unit == "init.scope":
		return unit
	}
	return "system.slice/" + unit
}

// counted reads a number that the kernel keeps for a group. It is -1 for none, and for "max".
func counted(p *shell.Proc, group, file string) int64 {
	b, err := rootFS(p).ReadFile("/sys/fs/cgroup/" + group + "/" + file)
	if n, bad := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil && bad == nil {
		return n
	}
	return -1
}

// memory is what systemd knows of the memory of a group, -1 for what is not limited or not known. free is what every
// limit above it leaves too.
func memory(p *shell.Proc, group string) (now, most, free, peak int64) {
	now, most, free, peak = counted(p, group, "memory.current"), counted(p, group, "memory.max"), -1, counted(p, group, "memory.peak")
	for g := group; g != "."; g = path.Dir(g) {
		if n := counted(p, g, "memory.max"); n >= 0 {
			if left := max(0, n-counted(p, g, "memory.current")); free < 0 || left < free {
				free = left
			}
		}
	}
	return now, most, free, peak
}

// amount is how systemd writes an amount of memory.
func inUnits(n int64) string {
	for i := 3; i > 0; i-- {
		if u := int64(1) << (10 * i); n >= u {
			return fmt.Sprintf("%d.%d%c", n/u, n%u*10/u, "BKMG"[i])
		}
	}
	return fmt.Sprintf("%dB", n)
}

// memoryText is the line that systemctl status has for it.
func memoryText(p *shell.Proc, group string) string {
	now, most, free, peak := memory(p, group)
	if now < 0 {
		return ""
	}
	s := "     Memory: " + inUnits(now) + " ("
	if most >= 0 {
		s += "max: " + inUnits(most) + " available: " + inUnits(free) + " "
	}
	return s + "peak: " + inUnits(peak) + ")\n"
}

// memoryShown is what systemctl show has for it.
func memoryShown(p *shell.Proc, unit, group string) [][2]string {
	now, _, free, peak := memory(p, group)
	or := func(n int64, none string) string {
		if n < 0 {
			return none
		}
		return strconv.FormatInt(n, 10)
	}
	most := int64(-1)
	if kb := world.MemoryMax(p.FS.Overlay(), p.Deps.Machine, unit); kb > 0 {
		most = kb << 10
	}
	if now < 0 {
		group = ""
	} else {
		group = "/" + group
	}
	return [][2]string{{"ControlGroup", group}, {"MemoryCurrent", or(now, "[not set]")}, {"MemoryPeak", or(peak, "[not set]")}, {"MemoryAvailable", or(free, "infinity")}, {"MemoryAccounting", "yes"},
		{"MemoryMin", "0"}, {"MemoryLow", "0"}, {"MemoryHigh", "infinity"}, {"MemoryMax", or(most, "infinity")}, {"MemorySwapMax", "infinity"}}
}

// login is a unit that logind made for whoever logged in: the slice of a user, or the scope of a session.
type login struct {
	name, desc, group string
	files             []string
}

func loginUnit(p *shell.Proc, name string) (l login, ok bool) {
	l = login{name: name, group: groupOf(p, name)}
	if m := userSlice.FindStringSubmatch(name); m != nil {
		l.desc = "User Slice of UID " + m[1]
		for _, d := range []string{"/usr/lib/systemd/system/user-.slice.d", "/etc/systemd/system/user-.slice.d", "/etc/systemd/system/" + name + ".d"} {
			files, _ := rootFS(p).ReadDir(d)
			for _, f := range files[:min(len(files), 20)] {
				if strings.HasSuffix(f.Name, ".conf") {
					l.files = append(l.files, d+"/"+f.Name)
				}
			}
		}
	} else if m := sessionScope.FindStringSubmatch(name); m != nil {
		uid := strings.TrimSuffix(strings.TrimPrefix(path.Base(path.Dir(l.group)), "user-"), ".slice")
		l.desc = "Session " + m[1] + " of User " + uid
		if u, ok := userOf(p, uid); ok {
			l.desc = "Session " + m[1] + " of User " + u.Name
		}
	} else {
		return l, false
	}
	return l, counted(p, l.group, "memory.current") >= 0
}

// shown is what systemctl show has for it.
func (l login) shown(p *shell.Proc) [][2]string {
	slice := strings.HasSuffix(l.name, ".slice")
	kv := [][2]string{{"Id", l.name}, {"Names", l.name}, {"Description", l.desc}, {"LoadState", "loaded"}, {"ActiveState", "active"}, {"SubState", pick(slice, "active", "running")}, {"DropInPaths", strings.Join(l.files, " ")}}
	if !slice {
		kv = append(kv, [2]string{"OOMPolicy", "continue"}, [2]string{"Result", "success"})
	}
	return append(kv, memoryShown(p, l.name, l.group)...)
}

// status is what systemctl status says of it.
func (l login) status(p *shell.Proc) string {
	var b strings.Builder
	fmt.Fprintf(&b, "● %s - %s\n     Loaded: loaded%s\n", l.name, l.desc, pick(l.files == nil, " (/run/systemd/transient/"+l.name+"; transient)\n  Transient: yes", ""))
	dir := ""
	for i, f := range l.files {
		switch {
		case path.Dir(f) != dir && i == 0:
			fmt.Fprintf(&b, "    Drop-In: %s\n             └─", path.Dir(f))
		case path.Dir(f) != dir:
			fmt.Fprintf(&b, "\n             %s\n             └─", path.Dir(f))
		default:
			b.WriteString(", ")
		}
		dir = path.Dir(f)
		b.WriteString(path.Base(f))
	}
	if dir != "" {
		b.WriteByte('\n')
	}
	procs, at := p.Cgroups()
	var tree []string
	since := p.Now()
	for i, x := range procs {
		if at[i] == l.group || strings.HasPrefix(at[i], l.group+"/") {
			tree = append(tree, fmt.Sprintf("%d %s", x.PID, clip(x.Args, 160)))
			if x.Start.Before(since) {
				since = x.Start
			}
		}
	}
	fmt.Fprintf(&b, "     Active: active%s since %s; %s ago\n", pick(l.files == nil, " (running)", ""), since.UTC().Format("Mon 2006-01-02 15:04:05 MST"), sinceText(p.Now().Sub(since)))
	if l.files != nil {
		b.WriteString("       Docs: man:user@.service(5)\n")
	}
	limit := ""
	if n := counted(p, l.group, "pids.max"); n > 0 {
		limit = fmt.Sprintf(" (limit: %d)", n)
	}
	fmt.Fprintf(&b, "      Tasks: %d%s\n%s        CPU: %dms\n     CGroup: /%s\n", counted(p, l.group, "pids.current"), limit, memoryText(p, l.group), 20+len(tree)*7, l.group)
	in := "             "
	if l.files != nil && len(tree) > 0 {
		var scope string
		for _, g := range at {
			if strings.HasPrefix(g, l.group+"/") {
				scope = path.Base(g)
			}
		}
		b.WriteString(in + "└─" + scope + "\n")
		in += "  "
	}
	for i, t := range tree {
		b.WriteString(in + pick(i == len(tree)-1, "└─", "├─") + t + "\n")
	}
	return b.String()
}
