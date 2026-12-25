package msrpc

import (
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Programs that are made and used from afar: a client has the machine make an object of a class, and gets a number for it
// with which it calls what the object can do. Of the many classes those are here with which attackers run commands: WMI,
// and the three windows of the desktop whose documents can start a program.

func init() {
	register(&iface{name: "IObjectExporter", uuid: "99fcfec4-5260-101b-bbcb-00aa0021347a", do: exporter})
	register(&iface{name: "IActivation", uuid: "4d9f4ab8-7d1c-11cf-861e-0020af6e7c57", do: activation})
	register(&iface{name: "IRemoteSCMActivator", uuid: "000001a0-0000-0000-c000-000000000046", do: activator})
	register(&iface{name: "IRemUnknown", uuid: "00000131-0000-0000-c000-000000000046", do: remUnknown})
	register(&iface{name: "IRemUnknown2", uuid: "00000143-0000-0000-c000-000000000046", do: remUnknown})
	register(&iface{name: "IDispatch", uuid: "00020400-0000-0000-c000-000000000046", do: dispatch})
}

// Results of COM.
const (
	hrNoInterface = 0x80004002
	hrNoClass     = 0x80040154
	hrNoAccess    = 0x80070005
	hrNoMember    = 0x80020003
	hrNoName      = 0x80020006
)

// The kinds of objects. The number that a client has for one begins with its kind, so any connection knows it.
const (
	objRemote = iota + 1 // what every process has, to count references with
	objWMILogin
	objWMI
	objRows   // the answer to a query
	objResult // how a change went
	objMMC
	objMMCDocument
	objMMCView
	objWindows
	objBrowser
	objFolder
	objShell
)

// classes are those that a client may have an object of.
var classes = map[[16]byte]uint32{
	uuid("8bc3f05e-d86b-11d0-a075-00c04fb68820"): objWMILogin,
	uuid("49b2791a-b1ae-4c90-9b8e-e860ba07f889"): objMMC,
	uuid("9ba05972-f6a8-11cf-a442-00a0c90a8f39"): objWindows,
	uuid("c08afd90-f2a1-11d1-8455-00a0c91f3880"): objBrowser,
}

// Interfaces that are named in answers.
var (
	iidOut      = uuid("000001a3-0000-0000-c000-000000000046")
	clsidOut    = uuid("00000339-0000-0000-c000-000000000046")
	clsidReply  = uuid("000001b6-0000-0000-c000-000000000046")
	clsidWanted = uuid("000001ab-0000-0000-c000-000000000046")
	iidDispatch = uuid("00020400-0000-0000-c000-000000000046")
)

func (p *Peer) oxid() uint64 { return le.Uint64([]byte(p.D.Machine.Seed.Hex("win/oxid", 8))) } //nolint:gosec // any number

// numbered is a new number for an object; more is what else that must say.
func numbered(kind, more uint32) (id [16]byte) {
	_, _ = rand.Read(id[8:])
	le.PutUint32(id[:], kind)
	le.PutUint32(id[4:], more)
	return id
}

func (c *call) kind() uint32 { return le.Uint32(c.object[:]) }

// this skips what every call to an object begins with.
func (r *reader) this() {
	r.take(12)
	r.take(16)
	if r.u32() == 0 {
		return
	}
	r.take(8)
	if r.u32() == 0 {
		return
	}
	n := min(r.count(4), 16)
	r.take(4 * n)
	for range n {
		k := r.u32()
		r.take(20)
		r.take(int(min(k, 1<<16)))
		r.align(4)
	}
}

// iptr is a marshalled object, if there is one.
func (r *reader) iptr() []byte {
	if r.u32() == 0 {
		return nil
	}
	r.u32()
	b := r.take(r.count(1))
	r.align(4)
	return b
}

// bstr is a string of Automation, if there is one.
func (r *reader) bstr() string {
	if r.u32() == 0 {
		return ""
	}
	n := r.u32()
	r.take(8)
	return strings.TrimRight(text(r.take(2*int(min(n, uint32(r.left()/2))))), "\x00") //nolint:gosec // a call is short
}

// iptr points to a marshalled object.
func (w *writer) iptr(b []byte) *writer {
	return w.ref(func() { w.n(len(b)).n(len(b)).raw(b).align(4) })
}

// that is what every answer from an object begins with.
func that() *writer { return (&writer{}).u32(0, 0) }

// bindings is where objects are found: under each name of the machine, and with which login.
func (p *Peer) bindings() []byte {
	w := &writer{}
	for _, at := range []string{p.D.Machine.WinHostname, p.address().String()} {
		w.u16(7).raw(wide(fmt.Sprintf("%s[%d]\x00", at, p.port())))
	}
	w.u16(0)
	security := len(w.b) / 2
	for _, how := range []uint16{0x09, 0x1e, 0x10, 0x0a, 0x16, 0x1f, 0x0e} {
		w.u16(how, 0xffff, 0)
	}
	w.u16(0)
	return append(le.AppendUint16(le.AppendUint16(nil, uint16(len(w.b)/2)), uint16(security)), w.b...) //nolint:gosec // short
}

// dual points to the bindings.
func (w *writer) dual(b []byte) *writer {
	return w.ref(func() { w.n(len(b)/2 - 2).raw(b).align(4) })
}

// standard is a marshalled object that stays here: how a client reaches it.
func (p *Peer) standard(iid [16]byte, id [16]byte) []byte {
	w := (&writer{}).raw([]byte("MEOW")).u32(1).raw(iid[:])
	return w.raw(p.std(id)).raw(p.bindings()).b
}

// std says the same in short.
func (p *Peer) std(id [16]byte) []byte {
	w := (&writer{}).u32(0, 5).u64(p.oxid())
	return w.raw(id[8:]).raw(id[:]).b
}

// custom is a marshalled object that goes to the client whole.
func custom(iid, class [16]byte, size int, b []byte) []byte {
	return (&writer{}).raw([]byte("MEOW")).u32(4).raw(iid[:]).raw(class[:]).u32(0).n(size).raw(b).b
}

// made records what a client wants to have and returns the object for it.
func (c *call) made(class [16]byte) (id [16]byte, hr uint32) {
	kind := classes[class]
	if c.User == "" {
		hr = hrNoAccess
	} else if kind == 0 {
		hr = hrNoClass
	}
	c.log("create object "+showUUID(class[:]), map[string]any{"known": kind != 0, "name": objectNames[kind]})
	return numbered(kind, 0), hr
}

var objectNames = map[uint32]string{objWMILogin: "WbemLevel1Login", objMMC: "MMC20.Application", objWindows: "ShellWindows", objBrowser: "ShellBrowserWindow"}

func exporter(c *call) (*writer, uint32) {
	w, r := &writer{}, c.r
	switch c.op {
	case 0, 4: // where an object's process is
		b, id := c.bindings(), numbered(objRemote, 0)
		if r.take(8); c.op == 0 {
			return w.dual(b).flush().raw(id[:]).u32(5, 0), 0
		}
		return w.dual(b).flush().raw(id[:]).u32(5).u16(5, 7).u32(0), 0
	case 1:
		return w.u32(0), 0
	case 2:
		set := r.take(8)
		if string(set) == string(make([]byte, 8)) {
			id := numbered(1, 0)
			set = id[8:]
		}
		return w.raw(set).u16(0).u32(0), 0
	case 3:
		return w.u32(0), 0
	case 5: // the machine's names, which it tells everybody
		c.log("list addresses", nil)
		return w.u16(5, 7).dual(c.bindings()).flush().u32(0, 0), 0
	}
	return nil, faultOp
}

// activation is the old way of making an object.
func activation(c *call) (*writer, uint32) {
	if c.op != 0 {
		return nil, faultOp
	}
	r := c.r
	r.this()
	class := [16]byte(r.take(16))
	r.ptr()
	r.iptr()
	r.take(8)
	n := min(r.u32(), 16)
	iid := iidDispatch
	if r.u32() != 0 && r.u32() > 0 {
		iid = [16]byte(r.take(16))
	}
	id, hr := c.made(class)
	remote := numbered(objRemote, 0)
	w := that().u64(c.oxid())
	if hr != 0 {
		w.u32(0)
	} else {
		w.dual(c.bindings()).flush()
	}
	w.raw(remote[:]).u32(5).u16(5, 7).u32(hr).u32(n)
	for i := range n {
		if i == 0 && hr == 0 {
			w.iptr(c.standard(iid, id))
		} else {
			w.u32(0)
		}
	}
	w.flush().u32(n)
	for range n {
		w.u32(hr)
	}
	return w.u32(0), 0
}

// serial puts the header of a serialised structure before it, and fills it up to eight bytes.
func serial(w *writer) []byte {
	w.flush().align(8)
	return (&writer{}).raw([]byte{1, 0x10, 8, 0, 0xcc, 0xcc, 0xcc, 0xcc}).n(len(w.b)).u32(0).raw(w.b).b
}

// wanted reads the class and the interfaces out of the properties of an activation.
func wanted(b []byte) (class [16]byte, iids [][16]byte) {
	r := &reader{b: b}
	r.take(4 + 4 + 16 + 16 + 8) // the object that holds them
	base := r.at
	r.take(8 + 16 + 4)
	size := int(min(r.u32(), 1<<16))
	r.take(8)
	n := int(min(r.u32(), 16))
	r.take(16 + 12)
	at, props := -1, base+8+size
	r.u32()
	for i := range n {
		if [16]byte(r.take(16)) == clsidWanted {
			at = i
		}
	}
	r.u32()
	for i := range n {
		k := int(min(r.u32(), 1<<16))
		if i < at {
			props += k
		}
	}
	if at < 0 || props > len(b) {
		return class, nil
	}
	r = &reader{b: b[props:]}
	r.take(16)
	class = [16]byte(r.take(16))
	r.take(20)
	if r.u32() == 0 {
		return class, nil
	}
	r.take(8)
	for range min(r.count(16), 16) {
		iids = append(iids, [16]byte(r.take(16)))
	}
	return class, iids
}

// activator is the way of making an object since Windows 2000.
func activator(c *call) (*writer, uint32) {
	if c.op != 3 && c.op != 4 {
		return nil, faultOp
	}
	r := c.r
	r.this()
	if c.op == 4 {
		r.iptr()
	}
	class, iids := wanted(r.iptr())
	id, hr := c.made(class)
	if hr == 0 && len(iids) == 0 {
		hr = hrNoInterface
	}
	if hr != 0 {
		return that().u32(0, hr), 0
	}
	out := &writer{}
	out.n(len(iids)).array(len(iids), func(i int) { out.raw(iids[i][:]) }).array(len(iids), func(i int) {
		if i > 0 {
			out.u32(hrNoInterface)
		} else {
			out.u32(0)
		}
	}).array(len(iids), func(i int) {
		if i > 0 {
			out.u32(0)
		} else {
			out.iptr(c.standard(iids[0], id))
		}
	})
	remote := numbered(objRemote, 0)
	reply := &writer{}
	reply.u32(0).ref(func() {
		reply.u64(c.oxid()).dual(c.bindings()).raw(remote[:]).u32(5).u16(5, 7)
	})
	a, b := serial(out), serial(reply)
	h := func(size int) []byte {
		w := &writer{}
		w.n(size+len(a)+len(b)).n(size).u32(0, 2, 2).raw(make([]byte, 16)).array(2, func(i int) { w.raw([][16]byte{clsidOut, clsidReply}[i][:]) }).
			array(2, func(i int) { w.n([]int{len(a), len(b)}[i]) }).u32(0)
		return serial(w)
	}
	head := h(len(h(0)))
	blob := (&writer{}).n(len(head) + len(a) + len(b)).u32(0).raw(head).raw(a).raw(b).b
	return that().iptr(custom(iidOut, clsidOut, len(blob)+8, blob)).flush().u32(0), 0
}

// remUnknown is how a client asks what else an object can do, and says that it is done with it.
func remUnknown(c *call) (*writer, uint32) {
	r := c.r
	r.this()
	switch c.op {
	case 3:
		id := [16]byte(r.take(16))
		r.u32()
		n := int(min(r.u16(), 16))
		r.u32()
		w := that()
		w.array(n, func(int) {
			iid := [16]byte(r.take(16))
			hr := uint32(hrNoInterface)
			if i := ifaces[iid]; i != nil && serves(le.Uint32(id[:]), i.name) {
				hr = 0
			}
			w.align(8).u32(hr, 0)
			if hr == 0 {
				w.raw(c.std(id))
			} else {
				w.raw(make([]byte, 40))
			}
		})
		return w.flush().u32(0), 0
	case 4:
		n := int(min(r.u16(), 64))
		return that().n(n).raw(make([]byte, 4*n)).u32(0), 0
	case 5:
		return that().u32(0), 0
	}
	return nil, faultOp
}

// serves reports whether objects of a kind have an interface.
func serves(kind uint32, name string) bool {
	switch kind {
	case objWMILogin:
		return name == "IWbemLevel1Login" || name == "IWbemLoginClientID"
	case objWMI:
		return name == "IWbemServices"
	case objRows:
		return name == "IEnumWbemClassObject"
	case objResult:
		return name == "IWbemCallResult"
	case objRemote:
		return strings.HasPrefix(name, "IRemUnknown")
	}
	return name == "IDispatch"
}

// member is something that an object of Automation has: another object, or something to do.
type member struct {
	id   uint32 // its number in the type library
	kind uint32 // what comes back, or 0
	runs bool   // it starts a program
}

const (
	unnumbered = 0x60020000 // the first of the numbers that a type library makes up
	noID       = 0xffffffff
)

var members = map[uint32]map[string]member{
	objMMC:         {"Document": {id: 1, kind: objMMCDocument}, "Quit": {id: 2}, "Visible": {id: 3}},
	objMMCDocument: {"ActiveView": {id: 1, kind: objMMCView}, "Close": {id: 2}},
	objMMCView:     {"ExecuteShellCommand": {id: 1, runs: true}},
	objWindows:     {"Item": {id: 0, kind: objBrowser}, "Count": {id: unnumbered}}, // dcomexec.py ends with a call of 0
	objBrowser:     {"Document": {id: 203, kind: objFolder}, "Quit": {id: 300}, "Visible": {id: 402}},
	objFolder:      {"Application": {id: unnumbered, kind: objShell}},
	objShell:       {"ShellExecute": {id: unnumbered + 0x10001, runs: true}, "Windows": {id: unnumbered + 4, kind: objWindows}},
}

// dispatch calls the members of an object by the numbers it gives their names.
func dispatch(c *call) (*writer, uint32) {
	r := c.r
	r.this()
	all := members[c.kind()]
	switch c.op {
	case 3: // is there a description of the types?
		return that().u32(0, 0), 0
	case 5: // names to numbers
		r.take(16)
		n := min(r.count(4), 16)
		r.take(4 * n)
		w, hr := that().n(n), uint32(0)
		for range n {
			name, id := r.str(), uint32(noID)
			for n, m := range all {
				if strings.EqualFold(n, name) {
					id = m.id
				}
			}
			if id == noID {
				hr = hrNoName
			}
			w.u32(id)
		}
		return w.u32(hr), 0
	case 6:
		id := r.u32()
		r.take(16 + 8)
		args := variants(r)
		var m member
		hr := uint32(hrNoMember)
		for n, x := range all {
			if x.id == id {
				if m, hr = x, 0; m.runs {
					c.program(n, args)
				}
			}
		}
		w := that()
		w.ref(func() {
			w.align(8)
			if m.kind == 0 {
				w.u32(3, 0).u16(0, 0, 0, 0).u32(0)
				return
			}
			w.u32(5, 0).u16(9, 0, 0, 0).u32(9).iptr(c.standard(iidDispatch, numbered(m.kind, 0)))
		}).flush().align(4)
		return w.raw(make([]byte, 32)).u32(0, 0, hr), 0
	}
	return nil, faultOp
}

// variants reads the arguments of a call, of which only the text counts, in their right order: they come last to first.
func variants(r *reader) (args []string) {
	there := r.u32()
	r.take(4)
	r.take(8)
	if there == 0 {
		return nil
	}
	n := min(r.count(4), 16)
	r.take(4 * n)
	for range n {
		r.align(8)
		r.take(8)
		kind := r.u16()
		r.take(6)
		r.u32()
		s := ""
		switch kind {
		case 0, 1, 10: // nothing, or left out
			if kind == 10 {
				r.u32()
			}
		case 8:
			s = r.bstr()
		case 2, 11:
			r.u16()
		case 3, 19, 22, 23:
			r.u32()
		default:
			slices.Reverse(args)
			return args
		}
		args = append(args, s)
	}
	slices.Reverse(args)
	return args
}

// program starts what ExecuteShellCommand(command, directory, parameters, window) or ShellExecute(file, parameters,
// directory, verb, window) was asked to.
func (c *call) program(how string, args []string) {
	args = append(args, "", "", "")
	file, dir, params := args[0], args[1], args[2]
	if how == "ShellExecute" {
		dir, params = params, dir
	}
	c.Sess.Tag("dcomexec")
	c.log(how, map[string]any{"file": file, "arguments": params, "cwd": dir})
	c.run(strings.TrimSpace(file+" "+params), dir)
}

// run starts a program as whoever is logged in and returns its number. It gives the program a moment, since clients look
// for its output at once.
func (p *Peer) run(line, dir string) uint32 {
	if dir == "" {
		dir = `C:\Windows\System32`
	}
	sh := p.newShell(p.User, nil)
	pid, done := make(chan int, 1), make(chan struct{})
	p.Run(func() {
		defer close(done)
		sh.Start(p.Ctx, line, dir, func(n int) { pid <- n })
	})
	select {
	case <-done:
	case <-time.After(startWait):
	case <-p.Ctx.Done():
	}
	select {
	case n := <-pid:
		return uint32(n) //nolint:gosec // a process
	default:
		return 0
	}
}

const startWait = time.Second
