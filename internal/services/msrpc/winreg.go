package msrpc

import (
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

func init() {
	register(&iface{name: "winreg", uuid: "338cd001-2244-31f1-aaaa-900038001003", version: 1, pipes: "winreg", do: registry})
}

// regKey is an open key, by its full name.
type regKey string

func registry(c *call) (*writer, uint32) {
	w, r, sh := &writer{}, c.r, c.Shell()
	if hive := map[uint16]string{0: "HKEY_CLASSES_ROOT", 1: "HKEY_CURRENT_USER", 2: "HKEY_LOCAL_MACHINE", 3: "HKEY_PERFORMANCE_DATA", 4: "HKEY_USERS", 27: "HKEY_CURRENT_CONFIG"}[c.op]; hive != "" {
		c.log("open registry "+hive, nil)
		h := c.open(regKey(hive))
		return w.raw(h[:]).u32(0), 0
	}
	h := r.handle()
	at, ok := use[regKey](c.Peer, h)
	key := string(at)
	if !ok {
		return nil, 0x1c00001a
	}
	k, there := sh.Registry(key)
	below := func(name string) string {
		if name = strings.Trim(name, `\`); name == "" {
			return key
		}
		return key + `\` + name
	}
	when := ntlm.FileTime(winshell.Installed(c.D.Machine).AddDate(0, 0, len(key)%40))
	stamp := func() { w.u32(uint32(when), uint32(when>>32)) } //nolint:gosec // its halves
	switch c.op {
	case 5: // close
		delete(c.handles, h)
		return w.raw(make([]byte, 20)).u32(0), 0
	case 6: // create
		name := below(r.ustr())
		_, was := sh.Registry(name)
		if !was {
			if !sh.SetRegistry(name, nil) {
				return w.raw(make([]byte, 20)).u32(0, errDenied), 0
			}
		}
		h := c.open(regKey(name))
		made := uint32(1)
		if was {
			made = 2
		}
		return w.raw(h[:]).ref(func() { w.u32(made) }).flush().u32(0), 0
	case 7: // delete a key
		if !sh.DropRegistry(below(r.ustr()), nil) {
			return w.u32(errNoFile), 0
		}
		return w.u32(0), 0
	case 8: // delete a value
		name := r.ustr()
		if !slices.ContainsFunc(k.Values, func(v winshell.RegValue) bool { return strings.EqualFold(v.Name, name) }) {
			return w.u32(errNoFile), 0
		}
		sh.DropRegistry(key, &name)
		return w.u32(0), 0
	case 9: // the keys below
		i := int(r.u32())
		if i >= len(k.Keys) {
			return w.zstr("").flush().u32(0, 0, errNoMore), 0
		}
		w.zstr(k.Keys[i]).flush().ref(func() { w.ustr("") }).flush().ref(stamp).flush()
		return w.u32(0), 0
	case 10: // the values
		i := int(r.u32())
		if i >= len(k.Values) {
			return w.zstr("").flush().u32(0, 0, 0, 0, errNoMore), 0
		}
		r.u16()
		r.u16()
		if r.u32() != 0 {
			r.u32()
			r.u32()
			r.take(2 * r.count(2))
		}
		r.optional(4)
		room := r.data()
		return c.value(w.zstr(k.Values[i].Name).flush(), k.Values[i], room), 0
	case 11: // flush
		return w.u32(0), 0
	case 12: // who may do what
		return w.u32(0, 0, 0).u32(errDenied), 0
	case 15: // open
		name := below(r.ustr())
		if _, ok := sh.Registry(name); !ok {
			return w.raw(make([]byte, 20)).u32(errNoFile), 0
		}
		h := c.open(regKey(name))
		return w.raw(h[:]).u32(0), 0
	case 16: // how much there is
		sub, name, data := 0, 0, 0
		for _, s := range k.Keys {
			sub = max(sub, 2*len(s))
		}
		for _, v := range k.Values {
			name, data = max(name, 2*len(v.Name)), max(data, len(v.Data))
		}
		if !there {
			return w.ustr("").flush().raw(make([]byte, 36)).u32(errNoFile), 0
		}
		w.zstr(k.Class).flush().n(len(k.Keys)).n(sub).n(2 * len(k.Class)).n(len(k.Values)).n(name).n(data).u32(164)
		stamp()
		return w.u32(0), 0
	case 17: // a value
		name := r.ustr()
		r.optional(4)
		room := r.data()
		i := slices.IndexFunc(k.Values, func(v winshell.RegValue) bool { return strings.EqualFold(v.Name, name) })
		if i < 0 {
			return w.u32(0, 0, 0, 0, errNoFile), 0
		}
		return c.value(w, k.Values[i], room), 0
	case 20, 31: // save to a file on the machine
		file := r.ustr()
		c.log("save registry "+key, map[string]any{"file": file})
		path := file
		if len(file) < 2 || file[1] != ':' && file[:2] != `\\` {
			path = `C:\Windows\System32\` + file
		}
		if !sh.SaveRegistry(key, path) {
			return w.u32(errDenied), 0
		}
		return w.u32(0), 0
	case 22: // set a value
		name := r.ustr()
		kind := r.u32()
		if !sh.SetRegistry(key, &winshell.RegValue{Name: name, Kind: kind, Data: r.blob()}) {
			return w.u32(errDenied), 0
		}
		return w.u32(0), 0
	case 26:
		return w.u32(6, 0), 0
	}
	return nil, faultOp
}

// data skips a buffer that is given only for its room, and returns that.
func (r *reader) data() uint32 {
	if r.u32() != 0 {
		n := r.u32()
		r.u32()
		r.take(min(int(r.u32()), int(n)))
	}
	if r.u32() == 0 {
		return 0
	}
	return r.u32()
}

// value writes one with its type and its size, or only the size if there is no room.
func (c *call) value(w *writer, v winshell.RegValue, room uint32) *writer {
	n := len(v.Data)
	w.ref(func() { w.u32(v.Kind) }).flush()
	code := uint32(0)
	if fits := uint64(n) <= uint64(room); fits {
		w.ref(func() { w.n(int(min(room, 64<<10))).u32(0).n(n).raw(v.Data).align(4) }).flush()
	} else {
		w.u32(0)
		if code = errMoreData; room == 0 {
			code = 0
		}
	}
	return w.ref(func() { w.n(n) }).flush().ref(func() { w.n(n) }).flush().u32(code)
}
