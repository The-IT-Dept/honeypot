package msrpc

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

type rig struct {
	t    testing.TB
	a    *Assoc
	p    *Peer
	log  *event.Memory
	stop func()
	id   uint32
	seal *ntlm.Sealer

	object bool // the call that is being sent is to one
}

// open is a client on a pipe, as a user who has logged in to it, or over TCP as nobody.
func open(t testing.TB, pipe, user string) *rig {
	d, log, stop := testkit.Deps()
	p := &Peer{D: d, Sess: svc.NewSession(d.Bus, "msrpc", netip.MustParseAddrPort("198.51.100.7:40000"), 135), Ctx: context.Background(), User: user, Run: func(f func()) { go f() }}
	return &rig{t: t, a: Open(p, pipe), p: p, log: log, stop: stop}
}

func (r *rig) packet(kind byte, body, sec, token []byte) {
	r.t.Helper()
	r.id++
	b := append([]byte{5, 0, kind, first | last, 0x10, 0, 0, 0}, make([]byte, 8)...)
	b = append(append(append(b, body...), sec...), token...)
	le.PutUint16(b[8:], uint16(len(b)))
	le.PutUint16(b[10:], uint16(len(token)))
	le.PutUint32(b[12:], r.id)
	at := 24
	if kind == pduRequest && r.object {
		b[3], at = b[3]|object, 40
	}
	if sec != nil && kind == pduRequest {
		signed := b[:len(b)-len(token)]
		copy(b[len(b)-len(token):], r.seal.Seal(signed, signed[at:len(signed)-8]))
	}
	// In two parts, as a network may bring it.
	if !r.a.Write(b[:9]) || !r.a.Write(b[9:]) {
		r.t.Fatal("it is not taken for a call")
	}
}

// bind asks for an interface by name, and logs in when there is a user.
func (r *rig) bind(name string, who *ntlm.Client) {
	r.t.Helper()
	var i *iface
	var id [16]byte
	for k, v := range ifaces {
		if v.name == name {
			i, id = v, k
		}
	}
	if i == nil {
		r.t.Fatalf("no interface %s", name)
	}
	w := (&writer{}).u16(5840, 5840).u32(0).u8(1, 0, 0, 0).u16(0).u8(1, 0).raw(id[:]).u32(uint32(i.version)).raw(ndr).u32(2)
	var sec, token []byte
	if who != nil {
		sec, token = []byte{10, levelPrivacy, 0, 0, 1, 0, 0, 0}, who.Hello()
	}
	r.packet(pduBind, w.b, sec, token)
	b := r.a.Read(1 << 16)
	if len(b) < 20 || b[2] != pduBind+1 || !bytes.Contains(b, append([]byte{0, 0, 0, 0}, ndr...)) {
		r.t.Fatalf("bind %s: % x", name, b)
	}
	if who != nil {
		r.packet(pduAuth3, []byte{0, 0, 0, 0}, sec, who.Answer(b))
		r.seal = who.Sealer()
	}
}

// call sends one and returns its answer, or the fault.
func (r *rig) call(op uint16, object []byte, w *writer) (*reader, uint32) {
	r.t.Helper()
	stub := w.flush().b
	body := (&writer{}).n(len(stub)).u16(0, op).raw(object).raw(stub)
	var sec, token []byte
	if r.seal != nil {
		pad := (16 - len(stub)%16) % 16
		body.raw(make([]byte, pad))
		sec, token = []byte{10, levelPrivacy, byte(pad), 0, 1, 0, 0, 0}, make([]byte, 16)
	}
	r.object = object != nil
	r.packet(pduRequest, body.b, sec, token)
	var out []byte
	for {
		b := r.a.Read(1 << 16)
		if len(b) < 24 {
			r.t.Fatalf("no answer to call %d", op)
		}
		if b[2] == pduFault {
			return nil, le.Uint32(b[24:])
		}
		part := b[24:]
		if r.seal != nil {
			signed, sig := b[:len(b)-16], b[len(b)-16:]
			if !r.seal.Open(signed, signed[24:len(signed)-8], sig) {
				r.t.Fatal("the answer is not sealed right")
			}
			part = signed[24 : len(signed)-8]
			part = part[:len(part)-int(signed[len(signed)-8+2])]
		}
		out = append(out, part...)
		if b[3]&last != 0 {
			return &reader{b: out}, 0
		}
	}
}

func (r *rig) must(op uint16, object []byte, w *writer) *reader {
	r.t.Helper()
	a, fault := r.call(op, object, w)
	if fault != 0 {
		r.t.Fatalf("call %d: fault %#x", op, fault)
	}
	return a
}

func (r *rig) commands() (out []string) {
	r.stop()
	for _, e := range r.log.Events() {
		if e.Kind == event.Command {
			out = append(out, e.Command)
		}
	}
	return out
}

// code is the last word of an answer: how it went.
func (r *reader) code() uint32 { return le.Uint32(r.b[len(r.b)-4:]) }

func TestAccountsAreListed(t *testing.T) {
	r := open(t, "samr", "Administrator")
	defer r.stop()
	r.bind("samr", nil)
	h := r.must(64, nil, (&writer{}).ptr("x").flush().u32(0x02000000, 1, 1, 3, 0))
	h.take(16)
	server := h.handle()
	a := r.must(6, nil, (&writer{}).raw(server[:]).u32(0, 1<<16))
	if s := text(a.b); !strings.Contains(s, r.p.D.Machine.WinHostname) || a.code() != 0 {
		t.Errorf("domains: % x", a.b)
	}
	h = r.must(7, nil, (&writer{}).raw(server[:]).u32(0x02000000).sid(winshell.MachineSID(r.p.D.Machine)))
	dom := h.handle()
	a = r.must(13, nil, (&writer{}).raw(dom[:]).u32(0, 0x10, 1<<16))
	if s := string(a.b); !strings.Contains(s, string(wide("Administrator"))) || !strings.Contains(s, string(wide("Guest"))) {
		t.Errorf("users: %q", s)
	}
	if _, fault := r.call(13, nil, (&writer{}).raw(make([]byte, 20)).u32(0, 0x10, 1<<16)); fault == 0 {
		t.Error("a handle that nobody gave out works")
	}
}

func TestTasksRun(t *testing.T) {
	r := open(t, "atsvc", "Administrator")
	r.bind("tsch", nil)
	xml := `<?xml version="1.0" encoding="UTF-16"?><Task><Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals><Actions><Exec><Command>cmd.exe</Command><Arguments>/C whoami &gt; %windir%\Temp\zz.tmp 2&gt;&amp;1</Arguments></Exec></Actions></Task>`
	if a := r.must(1, nil, (&writer{}).ptr(`\zz`).flush().str(xml).align(4).u32(6, 0, 0, 0, 0)); a.code() != 0 {
		t.Fatalf("register: %#x", a.code())
	}
	if a := r.must(12, nil, (&writer{}).str(`\zz`).align(4).u32(0, 0, 0, 0, 0)); a.code() != 0 {
		t.Fatalf("run: %#x", a.code())
	}
	v := winshell.NewView(r.p.D, r.p.Sess.Src.Addr())
	var b []byte
	for range 200 {
		if b, _ = v.Read(`C:\Windows\Temp\zz.tmp`); len(b) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if string(b) != "nt authority\\system\r\n" {
		t.Errorf("the output: %q", b)
	}
	if a := r.must(13, nil, (&writer{}).str(`\zz`).align(4).u32(0)); a.code() != 0 {
		t.Errorf("delete: %#x", a.code())
	}
	if c := r.commands(); !slices.Contains(c, `run task \zz`) {
		t.Errorf("recorded %q", c)
	}
}

func TestTheRegistryIsTheShells(t *testing.T) {
	r := open(t, "winreg", "Administrator")
	defer r.stop()
	r.bind("winreg", nil)
	h := r.must(2, nil, (&writer{}).u32(0, 0x02000000)).handle()
	k := r.must(15, nil, (&writer{}).raw(h[:]).zstr(`SOFTWARE\Microsoft\Windows\CurrentVersion\Run`).flush().u32(0, 0x02000000)).handle()
	if a := r.must(22, nil, (&writer{}).raw(k[:]).zstr("zz").flush().u32(1).n(10).raw(wide("a.exe")[:10]).align(4).u32(10)); a.code() != 0 {
		t.Errorf("set: %#x", a.code())
	}
	key, _ := r.p.Shell().Registry(`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`)
	if !slices.ContainsFunc(key.Values, func(v winshell.RegValue) bool { return v.Name == "zz" }) {
		t.Errorf("not there: %+v", key.Values)
	}
}

// How wmiexec works, over TCP with everything sealed: log in to WMI, have a process made, and ask for a list.
func TestWMIRunsAProcess(t *testing.T) {
	r := open(t, "", "")
	who := &ntlm.Client{User: "administrator", Domain: "", Pass: "Password1"}
	this := func() *writer { return (&writer{}).u16(5, 7).u32(0, 0).raw(make([]byte, 16)).u32(0) }
	bstr := func(w *writer, s string) *writer {
		return w.u32(1).n(len(s)).n(2 * len(s)).n(len(s)).raw(wide(s)).align(4)
	}
	r.bind("IWbemLevel1Login", who)
	login := numbered(objWMILogin, 0)
	a := r.must(6, login[:], this().ptr(`//./root/cimv2`).flush().u32(0, 0, 0))
	at := bytes.Index(a.b, []byte("MEOW"))
	if a.code() != 0 || at < 0 {
		t.Fatalf("login to WMI: %#x", a.code())
	}
	services := a.b[at+24+24+8-8 : at+24+24+8+8]
	if le.Uint32(services) != objWMI {
		t.Fatalf("the number of the object: % x", services)
	}

	r.bind("IWbemServices", nil)
	in := &class{name: "__PARAMETERS", fields: []field{{name: "CommandLine", kind: cimString, val: `cmd.exe /Q /c echo wmi> C:\Windows\Temp\w.txt`}, {name: "CurrentDirectory", kind: cimString, val: `C:\`}, {name: "ProcessStartupInformation", kind: cimObject}}}
	raw := (&call{Peer: r.p}).give(2, "KALI", `ROOT\CIMV2`, in.instance())
	w := bstr(bstr(this(), "Win32_Process"), "Create").u32(0, 0)
	w.u32(1).n(len(raw)).n(len(raw)).raw(raw).align(4).u32(0, 0)
	if a = r.must(24, services, w); a.code() != 0 || !bytes.Contains(a.b, []byte("ReturnValue")) {
		t.Fatalf("Create: %#x % x", a.code(), a.b[:min(len(a.b), 64)])
	}
	b, _ := winshell.NewView(r.p.D, r.p.Sess.Src.Addr()).Read(`C:\Windows\Temp\w.txt`)
	if string(b) != "wmi\r\n" {
		t.Errorf("the process wrote %q", b)
	}
	if a = r.must(20, services, bstr(bstr(this(), "WQL"), "select Name from Win32_OperatingSystem").u32(0, 0)); a.code() != 0 {
		t.Errorf("query: %#x", a.code())
	}
	if c := r.commands(); !slices.ContainsFunc(c, func(s string) bool { return s == "wmi call Win32_Process.Create" }) {
		t.Errorf("recorded %q", c)
	}
	var logins int
	for _, e := range r.log.Events() {
		if h, _ := e.Data["netntlmv2"].(string); e.Kind == event.Login && e.Password == "Password1" && strings.HasPrefix(h, "administrator::") {
			logins++
		}
	}
	if logins != 1 {
		t.Errorf("%d logins with their hash", logins)
	}
}

// What is written for a client can be read as what a client writes.
func TestInstancesReadBack(t *testing.T) {
	k := &class{name: "CommandLineEventConsumer", fields: []field{{name: "CommandLineTemplate", kind: cimString, val: "calc.exe é"}, {name: "KillTimeout", kind: cimUint32, val: uint64(7)}, {name: "Name", kind: cimString, key: true, val: "x"}, {name: "WindowTitle", kind: cimString}}}
	b := (&call{}).give(2, "H", `ROOT\SUBSCRIPTION`, k.instance())
	name, vals, ok := readInstance(b)
	if !ok || name != k.name || vals["CommandLineTemplate"] != "calc.exe é" || vals["KillTimeout"] != "7" || vals["Name"] != "x" || vals["WindowTitle"] != "" {
		t.Errorf("%v %q %q", ok, name, vals)
	}
}

func FuzzInstance(f *testing.F) {
	k := &class{name: "A", fields: []field{{name: "B", kind: cimString, val: "c"}, {name: "D", kind: cimUint64, val: uint64(1)}}}
	f.Add((&call{}).give(2, "H", "N", k.instance()))
	f.Fuzz(func(_ *testing.T, b []byte) { readInstance(b) })
}

// FuzzCalls binds each interface and calls it, with a login already made.
func FuzzCalls(f *testing.F) {
	names := []string{}
	for _, i := range ifaces {
		names = append(names, i.name)
	}
	slices.Sort(names)
	for i := range names {
		f.Add(byte(i), uint16(6), (&writer{}).u16(5, 7).raw(make([]byte, 28)).ptr("//./root/cimv2").flush().u32(1, 2, 3).b, uint32(3))
	}
	r := open(f, "", "")
	f.Cleanup(r.stop)
	r.p.Run = func(func()) {} // nothing is run
	r.p.User = "Administrator"
	h := r.p.open(regKey("HKEY_LOCAL_MACHINE"))
	f.Add(byte(slices.Index(names, "winreg")), uint16(15), (&writer{}).raw(h[:]).zstr("SAM").flush().b, uint32(0))
	f.Fuzz(func(_ *testing.T, which byte, op uint16, stub []byte, kind uint32) {
		for _, i := range ifaces {
			if i.name == names[int(which)%len(names)] && len(stub) < 1<<16 {
				id := numbered(kind%16, kind>>4)
				for _, op := range []uint16{op % 70, op} {
					i.do(&call{Peer: r.p, a: r.a, op: op, object: id, r: &reader{b: slices.Clone(stub)}, level: levelPrivacy})
				}
			}
		}
	})
}

func FuzzPackets(f *testing.F) {
	f.Add([]byte{5, 0, 11, 3, 16, 0, 0, 0, 72, 0, 0, 0, 1, 0, 0, 0, 0xd0, 22, 0xd0, 22, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0})
	f.Add([]byte{5, 0, 0, 3, 16, 0, 0, 0, 48, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 6, 0, 0, 1, 0, 0, 0})
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(_ *testing.T, b []byte) {
		a := Open(&Peer{D: d, Sess: svc.NewSession(d.Bus, "msrpc", netip.MustParseAddrPort("198.51.100.7:1"), 135), Ctx: context.Background(), Run: func(func()) {}}, "")
		a.Write(b)
		for len(a.Read(1<<16)) > 0 {
		}
	})
}

// dcomexec.py knows no Quit of ShellWindows and calls member 0 in its place, which is Item. An error there and it hangs.
func TestTheDefaultMember(t *testing.T) {
	r := open(t, "", "")
	this := func() *writer { return (&writer{}).u16(5, 7).u32(0, 0).raw(make([]byte, 16)).u32(0) }
	r.bind("IDispatch", &ntlm.Client{User: "administrator", Domain: "", Pass: "Password1"})
	windows := numbered(objWindows, 0)
	a := r.must(5, windows[:], this().raw(make([]byte, 16)).n(1).ptr("Item").flush().u32(1, 0x409))
	if id := le.Uint32(a.b[len(a.b)-8:]); a.code() != 0 || id != 0 {
		t.Errorf("Item is number %#x, %#x", id, a.code())
	}
	for id, there := range map[uint32]bool{0: true, 0x7777: false} {
		a = r.must(6, windows[:], this().u32(id).raw(make([]byte, 16)).u32(0x409, 1).u32(0, 0, 0, 0).u32(0, 0, 0))
		if (a.code() == 0) != there || bytes.Contains(a.b, []byte("MEOW")) != there {
			t.Errorf("member %#x: %#x", id, a.code())
		}
	}
}
