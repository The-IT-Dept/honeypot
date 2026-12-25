package x11

import (
	"context"
	"slices"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// Errors.
const (
	badRequest, badValue, badWindow, badAtom, badMatch, badDrawable, badAlloc, badName, badLength = 1, 2, 3, 5, 8, 9, 11, 15, 16
)

// extensions are in the order of their numbers, with the version that each says it is. Few do more than say so.
var extensions = []struct {
	name         string
	event, error byte
	major, minor uint32
	short        bool // the version is two bytes and two bytes
}{
	{"Generic Event Extension", 0, 0, 1, 0, true}, {"SHAPE", 64, 0, 1, 1, true}, {"MIT-SHM", 65, 128, 1, 2, true}, {"XInputExtension", 66, 129, 2, 4, true}, {"XTEST", 0, 0, 2, 2, true}, {"BIG-REQUESTS", 0, 0, 0, 0, false},
	{"SYNC", 83, 134, 3, 1, true}, {"XKEYBOARD", 85, 137, 1, 0, true}, {"XC-MISC", 0, 0, 1, 1, true}, {"SECURITY", 86, 138, 1, 0, true}, {"XFIXES", 87, 140, 6, 0, false}, {"RENDER", 0, 142, 0, 11, false}, {"RANDR", 89, 147, 1, 6, false},
	{"XINERAMA", 0, 0, 1, 1, true}, {"Composite", 0, 0, 0, 4, false}, {"DAMAGE", 91, 152, 1, 1, false}, {"MIT-SCREEN-SAVER", 92, 0, 1, 1, true}, {"DOUBLE-BUFFER", 0, 153, 1, 0, true}, {"RECORD", 0, 154, 1, 13, true},
	{"Present", 0, 0, 1, 4, false}, {"X-Resource", 0, 0, 1, 2, true}, {"XVideo", 93, 155, 2, 2, true}, {"GLX", 95, 158, 1, 4, false},
}

const (
	firstExtension          = 128
	xtest, bigRequests, xkb = firstExtension + 4, firstExtension + 5, firstExtension + 7
)

// reply sends one. b is what comes after its length.
func (x *client) reply(arg byte, b []byte) {
	for len(b) < 24 {
		b = append(b, 0)
	}
	b = append(b, make([]byte, pad(len(b))-len(b))...)
	x.send(append(x.pack(byte(1), arg, x.seq, uint32((len(b)-24)/4)), b...))
}

func (x *client) send(b []byte) {
	if x.bad == nil {
		_, x.bad = x.c.Write(b)
	}
}

func (x *client) fail(code byte, value uint32, op, minor byte) {
	x.send(x.pack(byte(0), code, x.seq, value, uint16(minor), op, 21))
}

// once records what kind of thing the client does, the first time.
func (x *client) once(kind, what string) {
	if !x.seen[kind] {
		x.seen[kind] = true
		wire.Command(x.c.Sess, what)
	}
}

// where is a drawable's place on the display and its size, without its border.
func (x *client) where(id uint32) (r [4]int, ok bool) {
	switch id {
	case root:
		return [4]int{0, 0, wide, high}, true
	case outer, inner:
		return [4]int{1, 1, termW, termH}, true
	}
	o, ok := x.own[id]
	return [4]int{int(int16(o[0])), int(int16(o[1])), int(o[2]), int(o[3])}, ok
}

// do answers a request. Those that only draw have no answer, and nothing to show for it.
func (x *client) do(ctx context.Context, op, arg byte, b []byte) {
	if op >= firstExtension {
		x.extended(ctx, op, arg, b)
		return
	}
	full := slices.Clone(b)
	b = append(b, make([]byte, 32)...) // so that a short one can be read
	id := x.order.Uint32(b)
	u16 := func(at int) int { return int(x.order.Uint16(b[at:])) }
	u32 := func(at int) uint32 { return x.order.Uint32(b[at:]) }
	k := x.desk
	k.mu.Lock()
	locked := true
	unlock := func() {
		if locked {
			locked = false
			k.mu.Unlock()
		}
	}
	defer unlock()
	at, known := x.where(id)
	switch op { // those about a window
	case 3, 15, 21:
		if !known {
			x.fail(badWindow, id, op, 0)
			return
		}
	case 14, 73:
		if !known {
			x.fail(badDrawable, id, op, 0)
			return
		}
	}
	switch op {
	case 1: // CreateWindow
		if len(x.own) < 256 {
			x.own[id] = [4]uint16{uint16(u16(8)), uint16(u16(10)), uint16(u16(12)), uint16(u16(14))}
		}
		x.once("window", "CreateWindow")
	case 4: // DestroyWindow
		delete(x.own, id)
	case 3: // GetWindowAttributes
		x.reply(0, x.pack(visual, uint16(1), byte(0), byte(1), uint32(0xffffffff), uint32(0), false, true, byte(2), false, colours, uint32(0), uint32(0), uint16(0), 2))
	case 14: // GetGeometry
		edge := uint16(0)
		switch id { // it says where the corner of the border is in the window that this one is in
		case outer:
			at[0], at[1], edge = 0, 0, 1
		case inner:
			at[0], at[1] = 0, 0
		}
		x.reply(24, x.pack(root, uint16(at[0]), uint16(at[1]), uint16(at[2]), uint16(at[3]), edge))
	case 15: // QueryTree
		parent := map[uint32]uint32{root: 0, inner: outer}
		of, ok := parent[id]
		if !ok {
			of = root
		}
		child := map[uint32]uint32{root: outer, outer: inner}[id]
		if child == 0 {
			x.reply(0, x.pack(root, of, uint16(0)))
		} else {
			x.reply(0, x.pack(root, of, uint16(1), 14, child))
		}
		x.once("tree", "QueryTree")
	case 16: // InternAtom
		name := string(b[4:][:min(u16(0), max(0, len(full)-4), 256)])
		a := uint32(0)
		if arg == 0 || slices.Contains(predefined, name) || slices.Contains(k.atoms, name) {
			if a = k.atom(name); a == 0 {
				x.fail(badAlloc, 0, op, 0)
				return
			}
		}
		x.reply(0, x.pack(a))
	case 17: // GetAtomName
		name, ok := k.name(id)
		if !ok {
			x.fail(badAtom, id, op, 0)
			return
		}
		x.reply(0, x.pack(uint16(len(name)), 22, name))
	case 18: // ChangeProperty
		x.property(id, u32(4), u32(8), b[12], int(u32(16)), full[min(len(full), 20):])
	case 19: // DeleteProperty
		x.drop(prop{id, u32(4)})
	case 20: // GetProperty
		v, ok := k.props[prop{id, u32(4)}]
		if kind := u32(8); !ok || kind != 0 && kind != v.kind {
			n := uint32(0)
			if ok {
				n = uint32(len(v.b))
			}
			x.reply(v.format, x.pack(v.kind, n))
			return
		}
		from := min(int(min(u32(12), 1<<20))*4, len(v.b))
		part := v.b[from:][:min(len(v.b)-from, int(min(u32(16), 1<<20))*4)]
		x.reply(v.format, x.pack(v.kind, uint32(len(v.b)-from-len(part)), uint32(len(part)/int(v.format/8)), 12, string(x.turn(part, v.format))))
	case 21: // ListProperties
		var all []uint32
		for p := range k.props {
			if p.window == id {
				all = append(all, p.atom)
			}
		}
		slices.Sort(all)
		b := x.pack(uint16(len(all)), 22)
		for _, a := range all {
			b = append(b, x.pack(a)...)
		}
		x.reply(0, b)
	case 25: // SendEvent, which some type with
		if e := b[8:40]; e[0]&0x7f == 2 {
			state := x.order.Uint16(e[28:])
			unlock()
			x.press(ctx, e[1], state&1 != 0, state&4 != 0, state&8 != 0)
		}
	case 26, 31: // GrabPointer, GrabKeyboard
		x.reply(0, nil)
	case 23, 39: // GetSelectionOwner, GetMotionEvents
		x.reply(0, nil)
	case 38: // QueryPointer
		x.reply(1, x.pack(root, uint32(0), uint16(wide/2), uint16(high/2), uint16(wide/2), uint16(high/2), uint16(0)))
	case 40: // TranslateCoordinates
		to, ok := x.where(u32(4))
		if !known || !ok {
			x.fail(badWindow, id, op, 0)
			return
		}
		left, top := at[0]+int(int16(u16(8))), at[1]+int(int16(u16(10)))
		child := uint32(0)
		if u32(4) == root && left <= termW && top <= termH {
			child = outer
		}
		x.reply(1, x.pack(child, uint16(left-to[0]), uint16(top-to[1])))
	case 43: // GetInputFocus
		x.reply(1, x.pack(outer))
	case 44: // QueryKeymap
		x.once("keymap", "QueryKeymap")
		x.reply(0, x.pack(x.held[:]))
	case 47: // QueryFont
		x.fail(7, id, op, 0)
	case 48: // QueryTextExtents
		x.fail(7, id, op, 0)
	case 49, 50: // ListFonts and with what is known about them: there are none
		x.reply(0, nil)
	case 52: // GetFontPath
		x.reply(0, x.pack(uint16(1), 22, "\x09built-ins"))
	case 73: // GetImage
		unlock()
		edge := 0
		if id == outer {
			edge = 1
		}
		x.image(arg, at, edge, int(int16(u16(4))), int(int16(u16(6))), u16(8), u16(10))
	case 83: // ListInstalledColormaps
		x.reply(0, x.pack(uint16(1), 22, colours))
	case 84: // AllocColor
		r, g, l := u16(4), u16(6), u16(8)
		x.reply(0, x.pack(uint16(r), uint16(g), uint16(l), 2, uint32(r>>8<<16|g>>8<<8|l>>8)))
	case 85, 92: // AllocNamedColor, LookupColor
		x.fail(badName, 0, op, 0)
	case 86, 87: // AllocColorCells, AllocColorPlanes
		x.fail(badAlloc, 0, op, 0)
	case 91: // QueryColors
		n := min((len(full)-4)/4, 4096)
		out := x.pack(uint16(max(n, 0)), 22)
		for i := range max(n, 0) {
			p := u32(4 + i*4)
			out = append(out, x.pack(uint16(p>>16&255*257), uint16(p>>8&255*257), uint16(p&255*257), 2)...)
		}
		x.reply(0, out)
	case 97: // QueryBestSize
		x.reply(0, x.pack(uint16(u16(4)), uint16(u16(6))))
	case 98: // QueryExtension
		name := string(b[4:][:min(u16(0), max(0, len(full)-4), 256)])
		for i, e := range extensions {
			if e.name == name {
				x.reply(0, x.pack(true, byte(firstExtension+i), e.event, e.error))
				return
			}
		}
		x.reply(0, nil)
	case 99: // ListExtensions
		out := x.pack(24)
		for _, e := range extensions {
			out = append(append(out, byte(len(e.name))), e.name...)
		}
		x.reply(byte(len(extensions)), out)
	case 100: // ChangeKeyboardMapping
		first, each := int(b[0]), int(b[1])
		for i := range int(arg) {
			if o := 4 + i*each*4; each > 0 && first+i < 256 && o+each*4 <= len(full) {
				two := [2]uint32{u32(o), u32(o)}
				if each > 1 {
					two[1] = u32(o + 4)
				}
				x.keys[byte(first+i)] = two
			}
		}
	case 101: // GetKeyboardMapping
		first, n := int(b[0]), int(b[1])
		if first < 8 || first+n > 256 {
			x.fail(badValue, uint32(n), op, 0)
			return
		}
		out := x.pack(24)
		for i := range n {
			s := x.syms(byte(first + i))
			out = append(out, x.pack(s[0], s[1], s[0], s[1], 12)...)
		}
		x.reply(7, out)
	case 103: // GetKeyboardControl
		x.reply(1, x.pack(uint32(0), byte(0), byte(50), uint16(400), uint16(100), 2, slices.Repeat([]byte{255}, 32)))
	case 106: // GetPointerControl
		x.reply(0, x.pack(uint16(2), uint16(1), uint16(4)))
	case 108: // GetScreenSaver
		x.reply(0, x.pack(uint16(600), uint16(600), true, true))
	case 110: // ListHosts: nobody is asked who they are
		x.reply(0, nil)
	case 116, 118: // SetPointerMapping, SetModifierMapping
		x.reply(0, nil)
	case 117: // GetPointerMapping
		x.reply(10, x.pack(24, "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a"))
	case 119: // GetModifierMapping
		out := x.pack(24)
		for _, two := range modifiers {
			out = append(out, two[:]...)
		}
		x.reply(2, out)
	case 0, 120, 121, 122, 123, 124, 125, 126:
		x.fail(badRequest, 0, op, 0)
	}
}

// property keeps one that a client sets.
func (x *client) property(window, atom, kind uint32, format byte, n int, b []byte) {
	if format != 8 && format != 16 && format != 32 || n < 0 || n > len(b) || n*int(format/8) > len(b) {
		x.fail(badValue, uint32(format), 18, 0)
		return
	}
	k, p := x.desk, prop{window, atom}
	b = b[:n*int(format/8)]
	if name, _ := k.name(atom); format == 8 && n > 0 {
		x.once("property "+name, "ChangeProperty "+name)
		wire.Keep(x.d, x.c.Sess, string(b), "a property of the display")
	}
	x.drop(p)
	if len(k.props) < maxProps && k.q.Add(len(b)+32) {
		k.props[p] = value{kind, format, slices.Clone(x.turn(b, format))}
	}
}

func (x *client) drop(p prop) {
	if v, ok := x.desk.props[p]; ok {
		x.desk.q.Add(-len(v.b) - 32)
		delete(x.desk.props, p)
	}
}

// turn makes numbers of the client's into ours, and the other way round.
func (x *client) turn(b []byte, format byte) []byte {
	if x.c == nil || x.order.Uint16([]byte{1, 0}) == 1 || format == 8 {
		return b
	}
	b = slices.Clone(b)
	for i := 0; i+int(format/8) <= len(b); i += int(format / 8) {
		slices.Reverse(b[i:][:format/8])
	}
	return b
}

// image is a picture of the display.
func (x *client) image(format byte, at [4]int, edge, left, top, w, h int) {
	if format != 2 || w == 0 || h == 0 || left < -edge || top < -edge || left+w > at[2]+edge || top+h > at[3]+edge {
		x.fail(badMatch, 0, 73, 0)
		return
	}
	x.once("image", "GetImage")
	x.send(x.pack(byte(1), byte(24), x.seq, uint32(w*h), visual, 20))
	row := make([]byte, w*4)
	for y := top; y < top+h && x.bad == nil; y++ {
		x.desk.mu.Lock()
		for i := range w {
			p := x.desk.pixel(at[0]+left+i, at[1]+y)
			row[i*4], row[i*4+1], row[i*4+2] = byte(p), byte(p>>8), byte(p>>16)
		}
		x.desk.mu.Unlock()
		x.send(row)
	}
}

func (x *client) extended(ctx context.Context, op, minor byte, b []byte) {
	n := int(op) - firstExtension
	switch {
	case n >= len(extensions):
		x.fail(badRequest, 0, op, minor)
	case op == bigRequests:
		x.reply(0, x.pack(uint32(longest/4-1)))
	case op == xtest && minor == 0:
		x.reply(2, x.pack(uint16(2)))
	case op == xtest && minor == 1: // CompareCursor
		x.reply(1, nil)
	case op == xtest && minor == 2: // FakeInput
		if len(b) >= 2 && (b[0] == 2 || b[0] == 3) {
			x.key(ctx, b[1], b[0] == 2)
		}
	case op == xtest: // GrabControl
	case op == xkb:
		x.keyboard(minor)
	case minor == 0:
		e := extensions[n]
		if e.short {
			x.reply(0, x.pack(uint16(e.major), uint16(e.minor)))
		} else {
			x.reply(0, x.pack(e.major, e.minor))
		}
	default:
		x.fail(badRequest, 0, op, minor)
	}
}

// keyboard is the extension that nearly every client asks about the keys.
func (x *client) keyboard(minor byte) {
	switch minor {
	case 0: // UseExtension
		x.reply(1, x.pack(uint16(1), uint16(0)))
	case 1, 3, 5, 7, 9, 11, 14, 16, 18, 20, 25: // those that set something
	case 4: // GetState
		x.reply(3, nil)
	case 8: // GetMap
		x.reply(3, x.keymap())
	default:
		x.fail(badRequest, 0, xkb, minor)
	}
}
