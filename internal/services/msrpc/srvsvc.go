package msrpc

import (
	"path"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/winshell"
)

func init() {
	register(&iface{name: "srvsvc", uuid: "4b324fc8-1670-01d3-1278-5a47bf6ee188", version: 3, pipes: "srvsvc", do: shares})
	register(&iface{name: "wkssvc", uuid: "6bffd098-a112-3610-9833-46c3f87e345a", version: 1, pipes: "wkssvc", do: workstation})
}

// share is one of the machine's.
type share struct {
	name, remark, root string
	kind               uint32
}

var allShares = []share{{"ADMIN$", "Remote Admin", `C:\Windows`, 1 << 31}, {"C$", "Default share", `C:\`, 1 << 31}, {"D$", "Default share", `D:\`, 1 << 31},
	{"Data", "Render projects", `D:\Projects`, 0}, {"IPC$", "Remote IPC", "", 1<<31 | 3}}

// fields are a share's at a level, or false when there is no such level.
func (w *writer) share(s share, level uint32) bool {
	switch level {
	case 0:
		w.ptr(s.name)
	case 1:
		w.ptr(s.name).u32(s.kind).ptr(s.remark)
	case 2, 502:
		w.ptr(s.name).u32(s.kind).ptr(s.remark).u32(0, 0xffffffff, 0).ptr(s.root).u32(0)
		if level == 502 {
			w.u32(0, 0)
		}
	default:
		return false
	}
	return true
}

func shares(c *call) (*writer, uint32) {
	w, r := &writer{}, c.r
	r.ptr() // the server's name, which every call begins with
	switch c.op {
	case 15, 36: // list
		level := r.u32()
		c.log("list shares", map[string]any{"level": level})
		w.u32(level, level)
		if !(&writer{}).share(allShares[0], level) {
			return w.u32(0, 0, 0, errLevel), 0
		}
		w.ref(func() {
			w.n(len(allShares)).array(len(allShares), func(i int) { w.share(allShares[i], level) })
		}).flush()
		return w.n(len(allShares)).u32(0, 0), 0
	case 16: // one
		name := r.str()
		level := r.u32()
		for _, s := range allShares {
			if strings.EqualFold(s.name, name) && (&writer{}).share(s, level) {
				return w.u32(level).ref(func() { w.share(s, level) }).flush().u32(0), 0
			}
		}
		return w.u32(level, 0, 2310), 0 // no such share
	case 21: // the server
		level := r.u32()
		w.u32(level)
		if level != 100 && level != 101 && level != 102 {
			return w.u32(0, errLevel), 0
		}
		w.ref(func() {
			w.u32(500).ptr(c.D.Machine.WinHostname)
			if level > 100 {
				w.u32(10, 0, 0x9003|4).ptr("") // workstation, server, SQL, NT
			}
			if level == 102 {
				w.u32(16777216, 15, 0, 240, 3000, 0).ptr(`c:\`)
			}
		}).flush()
		return w.u32(0), 0
	case 28: // the time
		t := time.Now().UTC()
		up := time.Since(winshell.BootTime(c.D.Machine)).Milliseconds()
		return w.ref(func() {
			w.u32(uint32(t.Unix()), uint32(up)).n(t.Hour()).n(t.Minute()).n(t.Second()).n(t.Nanosecond()/10_000_000).u32(0xffffffff, 310).n(t.Day()).n(int(t.Month())).n(t.Year()).n(int(t.Weekday())) //nolint:gosec // as Windows cuts them
		}).flush().u32(0), 0
	case 8, 9, 12: // connections, open files, sessions: only the caller's
		if c.op != 12 {
			r.ptr()
		} else {
			r.ptr()
			r.ptr()
		}
		level := r.u32()
		w.u32(level, level)
		if c.op == 12 && (level == 0 || level == 10) {
			w.ref(func() {
				w.u32(1).array(1, func(int) {
					w.ptr(`\\` + c.Sess.Src.Addr().String())
					if level == 10 {
						w.ptr(path.Base(strings.ReplaceAll(c.User, `\`, "/"))).n(int(time.Since(c.Sess.Start).Seconds())).u32(0)
					}
				})
			}).flush()
			return w.u32(1, 0, 0), 0
		}
		return w.ref(func() { w.u32(0, 0) }).flush().u32(0, 0, 0), 0
	}
	return nil, faultOp
}

func workstation(c *call) (*writer, uint32) {
	w, r, m := &writer{}, c.r, c.D.Machine
	r.ptr()
	switch c.op {
	case 0:
		level := r.u32()
		if level < 100 || level > 102 {
			return w.u32(level, 0, errLevel), 0
		}
		return w.u32(level).ref(func() {
			w.u32(500).ptr(m.WinHostname).ptr(m.WinDomain).u32(10, 0)
			if level > 100 {
				w.ptr("")
			}
			if level == 102 {
				w.u32(1)
			}
		}).flush().u32(0), 0
	case 2: // who is logged in
		level := r.u32()
		w.u32(level, level)
		if level > 1 {
			return w.u32(0, 0, 0, errLevel), 0
		}
		user := path.Base(strings.ReplaceAll(c.User, `\`, "/"))
		w.ref(func() {
			w.u32(1).array(1, func(int) {
				w.ptr(user)
				if level == 1 {
					w.ptr(m.WinHostname).ptr("").ptr(m.WinHostname)
				}
			})
		}).flush()
		return w.u32(1, 0, 0), 0
	}
	return nil, faultOp
}
