package msrpc

import (
	"encoding/binary"
	"encoding/hex"
	"slices"

	"github.com/the-it-dept/honeypot/internal/winshell"
)

func init() {
	register(&iface{name: "svcctl", uuid: "367abb81-9844-35f1-ad32-98f038001003", version: 2, pipes: `svcctl`, do: services})
}

// Errors of Win32.
const (
	errNoFile      = 2
	errDenied      = 5
	errHandle      = 6
	errParam       = 87
	errSmall       = 122
	errName        = 123
	errLevel       = 124
	errMoreData    = 234
	errNoMore      = 259
	errTimeout     = 1053
	errRunning     = 1056
	errNoService   = 1060
	errNotRunning  = 1062
	errServiceHere = 1073
)

// manager and service are what the handles of the service manager are for.
type (
	manager struct{}
	service string
)

const (
	running = 4
	stopped = 1
)

// status is SERVICE_STATUS.
func status(s winshell.Service) []byte {
	w := &writer{}
	if s.Running {
		return w.u32(0x10, running, 1, 0, 0, 0, 0).b
	}
	return w.u32(0x10, stopped, 0, 1077, 0, 0, 0).b
}

// buffer writes bytes that the client said it has room for, and how many that would take.
func (w *writer) buffer(b []byte, room uint32) (fits bool) {
	need := len(b)
	if fits = uint64(room) >= uint64(need); !fits {
		b = nil
	}
	n := int(min(room, 256<<10))
	w.n(n).raw(b).raw(make([]byte, n-min(n, len(b)))).align(4).n(need)
	return fits
}

func start(v winshell.Service) uint32 {
	if v.Auto {
		return 2
	}
	return 3
}

func services(c *call) (*writer, uint32) {
	w, r := &writer{}, c.r
	h := r.handleIf(c.op != 15 && c.op != 27)
	name, _ := use[service](c.Peer, h)
	svc, known := c.Shell().Service(string(name))
	bad := func(size int) (*writer, uint32) { return w.raw(make([]byte, size)).u32(errHandle), 0 }
	str, ptr := r.str, r.ptr
	if c.op >= 24 && c.op <= 31 {
		str, ptr = r.astr, r.aptr
	}
	switch c.op {
	case 0: // close
		delete(c.handles, h)
		return w.raw(make([]byte, 20)).u32(0), 0
	case 1: // control
		if !known {
			return bad(28)
		}
		what := r.u32()
		c.log("control service "+svc.Name, map[string]any{"control": what})
		if what != 1 {
			return w.raw(status(svc)).u32(0), 0
		}
		if svc.Guarded {
			return w.raw(make([]byte, 28)).u32(errDenied), 0
		}
		if !svc.Running {
			return w.raw(status(svc)).u32(errNotRunning), 0
		}
		c.Shell().StopService(c.Ctx, svc.Name)
		svc.Running = false
		return w.raw(status(svc)).u32(0), 0
	case 2: // delete
		if !known {
			return bad(0)
		}
		if svc.Guarded {
			return w.u32(errDenied), 0
		}
		c.log("delete service "+svc.Name, nil)
		c.Shell().DeleteService(svc.Name)
		return w.u32(0), 0
	case 6: // query status
		if !known {
			return bad(28)
		}
		return w.raw(status(svc)).u32(0), 0
	case 11: // change
		if !known {
			return bad(4)
		}
		r.u32()
		begin := r.u32()
		r.u32()
		if p := r.ptr(); p != "" {
			svc.Path = p
		}
		r.ptr()
		r.optional(4)
		if n := r.u32(); n != 0 {
			r.blob()
		}
		r.u32()
		if u := r.ptr(); u != "" {
			svc.User = u
		}
		if n := r.u32(); n != 0 {
			r.blob()
		}
		r.u32()
		if d := r.ptr(); d != "" {
			svc.Display = d
		}
		if begin != 0xffffffff {
			svc.Auto = begin <= 2
		}
		if svc.Guarded {
			return w.u32(0, errDenied), 0
		}
		c.Shell().ChangeService(svc)
		return w.u32(0, 0), 0
	case 12, 24, 44, 45: // create
		name, display := str(), ptr()
		r.u32()
		r.u32()
		begin := r.u32()
		r.u32()
		run := str()
		if name == "" || len(name) > 256 {
			return w.u32(0).raw(make([]byte, 20)).u32(errName), 0
		}
		if _, is := c.Shell().Service(name); is {
			return w.u32(0).raw(make([]byte, 20)).u32(errServiceHere), 0
		}
		c.Shell().AddService(name, display, run, begin == 2)
		c.Sess.Tag("lateral-movement")
		h := c.open(service(name))
		return w.u32(0).raw(h[:]).u32(0), 0
	case 13: // dependent services
		return w.u32(0, 0, 0, 0), 0
	case 14, 42: // list
		return c.listServices(), 0
	case 15, 27: // open the manager
		c.log("open service manager", nil)
		h := c.open(manager{})
		return w.raw(h[:]).u32(0), 0
	case 16, 28: // open a service
		name := str()
		s, is := c.Shell().Service(name)
		if !is {
			return w.raw(make([]byte, 20)).u32(errNoService), 0
		}
		h := c.open(service(s.Name))
		return w.raw(h[:]).u32(0), 0
	case 17: // configuration
		if !known {
			return bad(36 + 4)
		}
		room := r.u32()
		need := 36
		for _, s := range []string{svc.Path, "", "/", svc.User, svc.Display} {
			need += len(wide(s)) + 2
		}
		if int64(room) < int64(need) {
			return w.raw(make([]byte, 36)).n(need).u32(errSmall), 0
		}
		w.u32(0x10, start(svc), 1).ptr(svc.Path).ptr("").u32(0).ptr("").ptr(svc.User).ptr(svc.Display).flush()
		return w.n(need).u32(0), 0
	case 19, 31: // start
		if !known {
			return bad(0)
		}
		if svc.Running {
			return w.u32(errRunning), 0
		}
		c.log("start service "+svc.Name, nil)
		if c.Shell().StartService(c.Ctx, svc.Name) {
			return w.u32(0), 0
		}
		return w.u32(errTimeout), 0
	case 37: // description, failure actions
		if !known {
			return bad(0)
		}
		c.log("change service "+svc.Name, map[string]any{"stub": hex.EncodeToString(r.b[:min(len(r.b), 512)])})
		return w.u32(0), 0
	case 39:
		if !known {
			return bad(4 + 4)
		}
		r.u32()
		if !w.buffer(make([]byte, 8), r.u32()) {
			return w.u32(errSmall), 0
		}
		return w.u32(0), 0
	case 40:
		if !known {
			return bad(4 + 4)
		}
		r.u32()
		b := (&writer{}).raw(status(svc)).n(svc.PID).u32(0).b
		if !w.buffer(b, r.u32()) {
			return w.u32(errSmall), 0
		}
		return w.u32(0), 0
	}
	return nil, faultOp
}

// listServices puts all of them in one buffer: first a table, then the names it points to.
func (c *call) listServices() *writer {
	r, w := c.r, &writer{}
	full := c.op == 42
	if full {
		r.u32()
	}
	r.u32() // what kind: here they are all of the one that is asked for
	which, room := r.u32(), r.u32()
	c.log("list services", nil)
	list := slices.DeleteFunc(c.Shell().Services(), func(s winshell.Service) bool { return which&1 == 0 && s.Running || which&2 == 0 && !s.Running })
	size := 36
	if full {
		size = 44
	}
	table, names := []byte{}, []byte{}
	put := func(s string) {
		table = binary.LittleEndian.AppendUint32(table, uint32(size*len(list)+len(names))) //nolint:gosec // short
		names = append(append(names, wide(s)...), 0, 0)
	}
	for _, s := range list {
		put(s.Name)
		put(s.Display)
		table = append(table, status(s)...)
		if full {
			table = (&writer{b: table}).n(s.PID).u32(0).b
		}
	}
	n, code := len(list), uint32(0)
	if !w.buffer(append(table, names...), room) {
		n, code = 0, errMoreData
	}
	return w.n(n).u32(0x20000, 0, code) // the place to go on from is the beginning
}
