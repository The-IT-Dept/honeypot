package msrpc

import (
	"math/rand/v2"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/winshell"
)

func init() {
	register(&iface{name: "IWbemLevel1Login", uuid: "f309ad18-d86a-11d0-a075-00c04fb68820", do: wmiLogin})
	register(&iface{name: "IWbemLoginClientID", uuid: "d4781cd6-e5d3-44df-ad94-930efe48a887", do: func(c *call) (*writer, uint32) { return that().u32(0), 0 }})
	register(&iface{name: "IWbemServices", uuid: "9556dc99-828c-11cf-a37e-00aa003240c7", do: wmi})
	register(&iface{name: "IWbemCallResult", uuid: "44aca675-e8fc-11d0-a07c-00c04fb68820", do: func(c *call) (*writer, uint32) {
		if c.op != 6 { // only how the call ended is asked for
			return that().u32(0, wbemNotSupported), 0
		}
		return that().u32(0, 0), 0
	}})
	register(&iface{name: "IEnumWbemClassObject", uuid: "027947e1-d731-11ce-a357-000000000001", do: rows})
}

// Answers of WMI.
const (
	wbemFalse        = 1 // there are no more
	wbemNotFound     = 0x80041002
	wbemNoSpace      = 0x8004100e // of names
	wbemNoClass      = 0x80041010
	wbemNotSupported = 0x8004100c
	wbemBadMethod    = 0x8004102e
	wbemBadQuery     = 0x80041017
)

var (
	iidServices = uuid("9556dc99-828c-11cf-a37e-00aa003240c7")
	iidResult   = uuid("44aca675-e8fc-11d0-a07c-00c04fb68820")
	iidRows     = uuid("027947e1-d731-11ce-a357-000000000001")
	iidObject   = uuid("dc12a681-737f-11cf-884d-00aa004b2e24")
	clsidObject = uuid("4590f812-1d3a-11d0-891f-00aa004b2e24")
)

// spaces are the names under which WMI keeps its classes. An object for one has its place in here in its number.
var spaces = []string{`ROOT\CIMV2`, `ROOT\SUBSCRIPTION`, `ROOT`, `ROOT\DEFAULT`, `ROOT\SECURITYCENTER2`, `ROOT\MICROSOFT\WINDOWS\DEFENDER`, `ROOT\STANDARDCIMV2`}

func space(path string) int {
	path = strings.ReplaceAll(strings.ToUpper(path), "/", `\`)
	if rest, remote := strings.CutPrefix(path, `\\`); remote {
		_, path, _ = strings.Cut(rest, `\`)
	}
	return slices.Index(spaces, strings.Trim(path, `\`))
}

func wmiLogin(c *call) (*writer, uint32) {
	r := c.r
	r.this()
	if c.op == 3 {
		return that().u32(0, 0), 0
	}
	if c.op != 6 {
		return nil, faultOp
	}
	path := r.ptr()
	c.log("wmi connect "+path, nil)
	at := space(path)
	if at < 0 {
		return that().u32(0, wbemNoSpace), 0
	}
	c.Sess.Tag("wmi")
	return that().iptr(c.standard(iidServices, numbered(objWMI, uint32(at)))).flush().u32(0), 0 //nolint:gosec // short
}

// known are the classes that are described: what the shell can list, and those with which something is made to run at
// every event of some kind, for good.
func (c *call) class(name string) *class {
	str := func(names ...string) (f []field) {
		for _, n := range names {
			f = append(f, field{name: n, kind: cimString})
		}
		return f
	}
	id := field{name: "CreatorSID", kind: cimUint8 | cimArray}
	key := func(name string, kind uint32) field { return field{name: name, kind: kind, key: true} }
	number := func(name string) field { return field{name: name, kind: cimUint32} }
	flag := func(name string) field { return field{name: name, kind: cimBool} }
	consumer := append([]field{id}, append(str("MachineName"), number("MaximumQueueSize"), key("Name", cimString))...)
	for _, k := range []*class{
		{name: "__EventFilter", fields: append([]field{id}, append(str("EventAccess", "EventNamespace"), append([]field{key("Name", cimString)}, str("Query", "QueryLanguage")...)...)...)},
		{name: "__FilterToConsumerBinding", fields: []field{key("Consumer", cimRef), id, {name: "DeliverSynchronously", kind: cimBool}, number("DeliveryQoS"), key("Filter", cimRef), flag("MaintainSecurityContext"), flag("SlowDownProviders")}},
		{name: "__IntervalTimerInstruction", fields: []field{number("IntervalBetweenEvents"), flag("SkipIfPassed"), key("TimerId", cimString)}},
		{name: "ActiveScriptEventConsumer", fields: append(slices.Clone(consumer), append([]field{number("KillTimeout")}, str("ScriptFileName", "ScriptingEngine", "ScriptText")...)...)},
		{name: "CommandLineEventConsumer", fields: append(slices.Clone(consumer), append(str("CommandLineTemplate", "DesktopName", "ExecutablePath", "WindowTitle", "WorkingDirectory"),
			flag("CreateNewConsole"), flag("CreateNewProcessGroup"), flag("CreateSeparateWowVdm"), flag("CreateSharedWowVdm"), flag("ForceOffFeedback"), flag("ForceOnFeedback"), number("KillTimeout"), field{name: "Priority", kind: cimSint32},
			flag("RunInteractively"), number("ShowWindowCommand"), flag("UseDefaultErrorMode"))...)},
		{name: "Win32_ProcessStartup", fields: append([]field{number("CreateFlags"), {name: "EnvironmentVariables", kind: cimString | cimArray}}, append(str("Title", "WinstationDesktop"), number("ShowWindow"))...)},
	} {
		if strings.EqualFold(k.name, name) {
			return k
		}
	}
	if strings.ContainsAny(name, " \t\r\n") {
		return nil
	}
	canon, list, _ := c.Shell().WMI(name)
	if canon == "" {
		return nil
	}
	k := &class{name: canon}
	if len(list) > 0 {
		if k = row(&list[0]); canon == "Win32_Process" {
			k.methods = []method{
				{"Create", append(str("CommandLine", "CurrentDirectory"), field{name: "ProcessStartupInformation", kind: cimObject}), []field{number("ProcessId"), number("ReturnValue")}},
				{"Terminate", []field{number("Reason")}, []field{number("ReturnValue")}},
			}
		}
	}
	return k
}

// give is an object that the client gets whole.
func (c *call) give(flags byte, host, space string, body []byte) []byte {
	b := unit(append(append([]byte{flags | 4}, decoration(host, space)...), body...))
	return custom(iidObject, clsidObject, len(b), b)
}

// wmi is a space of names, and what can be done there.
func wmi(c *call) (*writer, uint32) {
	r := c.r
	r.this()
	at := le.Uint32(c.object[4:])
	if c.kind() != objWMI || at >= uint32(len(spaces)) {
		return nil, faultDenied
	}
	in := spaces[at]
	host := c.D.Machine.WinHostname
	// pointer is what a client gives a place for: a pointer to one, if it wants an answer there.
	pointer := func(w *writer, b []byte) *writer {
		if b == nil {
			return w.u32(0)
		}
		return w.ref(func() { w.iptr(b).flush() }).flush()
	}
	// changed answers a change, with an object that says how it ended if the client wants one.
	changed := func() (*writer, uint32) {
		r.u32()
		r.iptr()
		if r.u32() == 0 {
			return that().u32(0, 0), 0
		}
		return pointer(that(), c.standard(iidResult, numbered(objResult, 0))).u32(0), 0
	}
	switch c.op {
	case 3: // a space below this one
		path := r.bstr()
		c.log("wmi connect "+path, nil)
		n := space(in + `\` + path)
		if n < 0 {
			return that().u32(0, 0, wbemNoSpace), 0
		}
		return pointer(that(), c.standard(iidServices, numbered(objWMI, uint32(n)))).u32(0, 0), 0 //nolint:gosec // short
	case 6: // a class, or one instance
		path := r.bstr()
		c.log("wmi get "+path, map[string]any{"namespace": in})
		name, which, one := strings.Cut(path[strings.LastIndexByte(before(path, '='), ':')+1:], ".")
		if one {
			_, list, _ := c.Shell().WMI("select * from " + name + " where " + which)
			if len(list) == 0 {
				return that().u32(0, 0, wbemNotFound), 0
			}
			return pointer(that(), c.give(2, host, in, row(&list[0]).instance())).u32(0, 0), 0
		}
		k := c.class(name)
		if k == nil {
			return that().u32(0, 0, wbemNotFound), 0
		}
		return pointer(that(), c.give(1, host, in, k.kind())).u32(0, 0), 0
	case 8, 14: // keep a class, or an instance
		raw := r.iptr()
		name, vals, ok := readInstance(raw)
		data := map[string]any{"namespace": in, "values": vals}
		if !ok {
			data["raw"] = raw[:min(len(raw), 4096)]
		}
		if at == 1 {
			c.Sess.Tag("persistence")
		}
		c.log("wmi put "+name, data)
		return changed()
	case 10, 16: // remove one
		c.log("wmi delete "+r.bstr(), map[string]any{"namespace": in})
		return changed()
	case 18, 20, 22: // all of a class, or those that a query wants
		q := r.bstr()
		if c.op != 18 {
			q = r.bstr()
		}
		c.log("wmi query "+q, map[string]any{"namespace": in})
		name, list, ok := c.Shell().WMI(q)
		hr := uint32(0)
		switch {
		case c.op == 22:
			hr = wbemNotSupported
		case !ok:
			hr = wbemBadQuery
		case name == "":
			hr = wbemNoClass
		}
		if hr != 0 {
			return that().u32(0, hr), 0
		}
		id := numbered(objRows, rand.Uint32()) //nolint:gosec // it need not be secret
		c.put(rowsOf(id), &answer{in, list})
		return that().iptr(c.standard(iidRows, id)).flush().u32(0), 0
	case 24:
		path, what := r.bstr(), r.bstr()
		r.u32()
		r.iptr()
		raw := r.iptr()
		_, vals, _ := readInstance(raw)
		c.log("wmi call "+path+"."+what, map[string]any{"values": vals})
		name, which, one := strings.Cut(path, ".")
		k := &class{name: "__PARAMETERS"}
		switch {
		case !strings.EqualFold(name, "Win32_Process"):
			return that().u32(0, 0, wbemBadMethod), 0
		case strings.EqualFold(what, "Create"):
			c.Sess.Tag("wmiexec")
			k.fields = []field{{name: "ProcessId", kind: cimUint32, val: uint64(c.run(vals["CommandLine"], vals["CurrentDirectory"]))}, {name: "ReturnValue", kind: cimUint32, val: uint64(0)}}
		case strings.EqualFold(what, "Terminate") && one:
			result := uint64(2) // access denied
			if _, pid, _ := strings.Cut(which, "="); c.Shell().Kill(int(number(strings.Trim(pid, `"`)))) {
				result = 0
			}
			k.fields = []field{{name: "ReturnValue", kind: cimUint32, val: result}}
		default:
			return that().u32(0, 0, wbemBadMethod), 0
		}
		return pointer(that(), c.give(2, host, in, k.instance())).u32(0, 0), 0
	}
	return nil, faultOp
}

func before(s string, c byte) string {
	if i := strings.IndexByte(s, c); i >= 0 {
		return s[:i]
	}
	return s
}

// answer is what a query found that the client has not fetched.
type answer struct {
	space string
	list  []winshell.Instance
}

func rowsOf(id [16]byte) (h handle) { copy(h[4:], id[:]); return h }

// rows gives out the answer to a query.
func rows(c *call) (*writer, uint32) {
	r := c.r
	r.this()
	a, ok := use[*answer](c.Peer, rowsOf(c.object))
	if !ok {
		return nil, faultDenied
	}
	switch c.op {
	case 3:
		return that().u32(0), 0
	case 4:
		r.u32()
		most := min(r.u32(), 256)
		n := int(min(uint32(len(a.list)), most)) //nolint:gosec // short
		w := that().u32(most, 0).n(n)
		for i := range n {
			w.iptr(c.give(2, c.D.Machine.WinHostname, a.space, row(&a.list[i]).instance()))
		}
		a.list = a.list[n:]
		w.flush().n(n)
		if n < int(most) {
			return w.u32(wbemFalse), 0
		}
		return w.u32(0), 0
	}
	return that().u32(wbemNotSupported), 0
}
