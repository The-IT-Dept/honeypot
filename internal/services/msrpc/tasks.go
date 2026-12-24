package msrpc

import (
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/winshell"
)

func init() {
	register(&iface{name: "tsch", uuid: "86d35949-83c9-4044-b424-db363231fd0c", version: 1, pipes: "atsvc", tcp: true, do: scheduler})
	register(&iface{name: "atsvc", uuid: "1ff70682-0a51-30e8-076d-740be8cee98b", version: 1, pipes: "atsvc", do: at})
}

// Errors of the scheduler, which are HRESULTs.
const (
	hrNoFile = 0x80070002
	hrBadXML = 0x8004131a
	hrNotRun = 0x00041303 // the task has not run yet
)

func scheduler(c *call) (*writer, uint32) {
	w, r, sh := &writer{}, c.r, c.Shell()
	if c.level < levelIntegrity && c.a.pipe == "" {
		return nil, faultDenied
	}
	task := func(name string) (t winshell.Task, ok bool) {
		all := sh.Tasks()
		i := slices.IndexFunc(all, func(t winshell.Task) bool { return strings.EqualFold(t.Name, taskPath(name)) })
		if i < 0 {
			return t, false
		}
		return all[i], true
	}
	switch c.op {
	case 0:
		return w.u32(0x10004, 0), 0
	case 1: // register
		name, text := r.ptr(), r.str()
		if name == "" {
			name = fmt.Sprintf("{%s}", strings.ToUpper(c.D.Machine.Seed.UUID("win/task")))
		}
		if len(name) > 260 {
			return w.u32(0, 0, hrBadXML), 0
		}
		line, ok := sh.AddTask(taskPath(name), text)
		if !ok {
			return w.u32(0, 0, hrBadXML), 0
		}
		c.Sess.Tag("lateral-movement")
		c.log("register task "+taskPath(name), map[string]any{"run": line, "xml": text})
		return w.ptr(taskPath(name)).flush().u32(0, 0), 0
	case 2: // read
		t, ok := task(r.str())
		if !ok {
			return w.u32(0, hrNoFile), 0
		}
		return w.ptr(taskXML(t)).flush().u32(0), 0
	case 3, 4: // folders, rights
		return w.u32(0), 0
	case 6, 7: // list folders, list tasks
		in := strings.Trim(r.str(), `\`)
		var names []string
		for _, t := range sh.Tasks() {
			rest := strings.TrimPrefix(t.Name, `\`)
			if in != "" {
				var under bool
				if rest, under = strings.CutPrefix(rest, in+`\`); !under {
					continue
				}
			}
			first, _, deeper := strings.Cut(rest, `\`)
			if deeper == (c.op == 6) && !slices.Contains(names, first) {
				names = append(names, first)
			}
		}
		c.log("list tasks", map[string]any{"folder": `\` + in})
		w.u32(0).n(len(names)).array(len(names), func(i int) { w.ptr(names[i]) }).flush()
		return w.u32(0), 0
	case 8: // what runs
		return w.u32(0, 0, 0), 0
	case 10, 11: // stop
		return w.u32(0), 0
	case 12: // run
		t, ok := task(r.str())
		if !ok {
			return w.raw(make([]byte, 16)).u32(hrNoFile), 0
		}
		c.log("run task "+t.Name, map[string]any{"run": t.Command})
		c.ran(t)
		id := make([]byte, 16)
		_, _ = rand.Read(id)
		return w.raw(id).u32(0), 0
	case 13: // delete
		name := r.str()
		if !sh.DropTask(taskPath(name)) {
			return w.u32(hrNoFile), 0
		}
		c.log("delete task "+taskPath(name), nil)
		return w.u32(0), 0
	case 16: // when it last ran
		t, ok := task(r.str())
		if !ok {
			return w.raw(make([]byte, 16)).u32(0, hrNoFile), 0
		}
		when, has := c.runs[t.Name]
		if !has {
			return w.raw(make([]byte, 16)).u32(hrNotRun, 0), 0
		}
		for _, v := range []int{when.Year(), int(when.Month()), int(when.Weekday()), when.Day(), when.Hour(), when.Minute(), when.Second(), when.Nanosecond() / 1e6} {
			w.u16(uint16(v)) //nolint:gosec // parts of a date
		}
		return w.u32(0, 0), 0
	case 17:
		if _, ok := task(r.str()); !ok {
			return w.u32(0, 0, hrNoFile), 0
		}
		return w.u32(1, 3, 0), 0 // enabled, ready
	}
	return nil, faultOp
}

// taskPath is a task's name with the folder that all are in.
func taskPath(name string) string {
	if strings.HasPrefix(name, `\`) {
		return name
	}
	return `\` + name
}

// ran runs a task's command, while the client goes on.
func (c *call) ran(t winshell.Task) {
	if c.runs == nil || len(c.runs) > 64 {
		c.runs = map[string]time.Time{}
	}
	c.runs[t.Name] = c.Shell().Now()
	c.background(`NT AUTHORITY\SYSTEM`, t.Command, `C:\Windows\System32`)
}

// background runs a command line as somebody, whose output goes nowhere unless the line says where.
func (p *Peer) background(who, line, dir string) {
	sh := p.newShell(who, nil)
	p.Run(func() { sh.Start(p.Ctx, line, dir, nil) })
}

func taskXML(t winshell.Task) string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	cmd, args, _ := strings.Cut(t.Command, " ")
	return `<?xml version="1.0" encoding="UTF-16"?>` + "\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n  <RegistrationInfo>\r\n    <URI>" + esc.Replace(t.Name) +
		"</URI>\r\n  </RegistrationInfo>\r\n  <Principals>\r\n    <Principal id=\"Author\">\r\n      <UserId>" + esc.Replace(t.User) + "</UserId>\r\n    </Principal>\r\n  </Principals>\r\n  <Actions Context=\"Author\">\r\n    <Exec>\r\n      <Command>" +
		esc.Replace(cmd) + "</Command>\r\n      <Arguments>" + esc.Replace(args) + "</Arguments>\r\n    </Exec>\r\n  </Actions>\r\n</Task>"
}

// at is the scheduler's first interface, which Windows has not run jobs for since 8 but still answers.
func at(c *call) (*writer, uint32) {
	w, r := &writer{}, c.r
	r.ptr()
	if c.op != 0 {
		return w.u32(0, 0, 0, 50), 0 // not supported
	}
	r.take(12)
	c.log("schedule job", map[string]any{"run": r.ptr()})
	return w.u32(0, 50), 0
}
