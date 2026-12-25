package x11

import (
	"context"
	"path"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// The keys of an American keyboard by their codes: what each is alone, and with Shift.
var keyboard = func() (k [256][2]uint32) {
	row := func(first int, alone, shifted string) {
		for i := range alone {
			k[first+i] = [2]uint32{uint32(alone[i]), uint32(shifted[i])}
		}
	}
	row(10, "1234567890-=", "!@#$%^&*()_+")
	row(24, "qwertyuiop[]", "QWERTYUIOP{}")
	row(38, "asdfghjkl;'`", "ASDFGHJKL:\"~")
	row(51, "\\zxcvbnm,./", "|ZXCVBNM<>?")
	row(65, " ", " ")
	for code, sym := range map[int]uint32{9: escape, 22: backspace, 23: tab, 36: enter, 37: 0xffe3, 50: 0xffe1, 62: 0xffe2, 64: 0xffe9, 66: capsLock, 77: 0xff7f, 78: 0xff14, 95: 0xffc8, 96: 0xffc9, 104: 0xff8d,
		105: 0xffe4, 107: 0xff61, 108: 0xffea, 109: lineFeed, 110: home, 111: up, 112: 0xff55, 113: left, 114: right, 115: end, 116: down, 117: 0xff56, 118: 0xff63, 119: remove, 127: 0xff13, 133: 0xffeb, 134: 0xffec, 135: 0xff67} {
		k[code] = [2]uint32{sym, sym}
	}
	for i := range 10 { // F1 and its neighbours
		k[67+i] = [2]uint32{0xffbe + uint32(i), 0xffbe + uint32(i)}
	}
	for i, c := range "789-456+1230." { // the pad of digits
		away := []uint32{home, up, 0xff55, 0, left, 0xff9d, right, 0, end, down, 0xff56, 0xff63, remove}[i]
		if away == 0 {
			away = 0xff80 | uint32(c)
		}
		k[79+i] = [2]uint32{away, 0xff80 | uint32(c)}
	}
	k[63], k[106] = [2]uint32{0xffaa, 0xffaa}, [2]uint32{0xffaf, 0xffaf}
	return k
}()

const (
	escape, backspace, tab, enter = 0xff1b, 0xff08, 0xff09, 0xff0d
	lineFeed                      = 0xff0a
	home, left, up, right, down   = 0xff50, 0xff51, 0xff52, 0xff53, 0xff54
	end, remove, capsLock         = 0xff57, 0xffff, 0xffe5
	f2                            = 0xffbf
)

// modifiers are the keys that make up Shift, Lock, Control and Mod1 to Mod5, at most two of each.
var modifiers = [8][2]byte{{50, 62}, {66}, {37, 105}, {64, 108}, {77}, {}, {133, 134}, {}}

func (x *client) syms(code byte) [2]uint32 {
	if s, ok := x.keys[code]; ok {
		return s
	}
	return keyboard[code]
}

func (x *client) down(codes [2]byte) bool {
	for _, c := range codes {
		if c != 0 && x.held[c/8]>>(c%8)&1 != 0 {
			return true
		}
	}
	return false
}

// key is one pressed or let go.
func (x *client) key(ctx context.Context, code byte, pressed bool) {
	if !pressed {
		x.held[code/8] &^= 1 << (code % 8)
		return
	}
	x.held[code/8] |= 1 << (code % 8)
	shift := x.down(modifiers[0])
	x.press(ctx, code, shift, x.down(modifiers[2]), x.down(modifiers[3]))
}

// press is what a key does with the modifiers that are held.
func (x *client) press(ctx context.Context, code byte, shift, control, alt bool) {
	x.once("keys", "XTEST FakeInput")
	two := x.syms(code)
	sym := two[0]
	if sym == capsLock {
		x.caps = !x.caps
	}
	letter := sym >= 'a' && sym <= 'z'
	if shift != (x.caps && letter) {
		sym = two[1]
	}
	if alt && sym == f2 { // a window manager's box for the name of a program
		x.desk.mu.Lock()
		x.desk.ask, x.desk.line = true, ""
		x.desk.mu.Unlock()
		return
	}
	s := ""
	switch {
	case sym >= ' ' && sym <= '~':
		s = string(rune(sym))
	case sym >= 0xffaa && sym <= 0xffb9: // the pad of digits
		s = string(rune(sym & 0x7f))
	default:
		s = map[uint32]string{enter: "\r", 0xff8d: "\r", lineFeed: "\r", backspace: "\x7f", tab: "\t", escape: "\x1b", home: "\x1b[H", end: "\x1b[F", up: "\x1b[A", down: "\x1b[B", right: "\x1b[C", left: "\x1b[D", remove: "\x1b[3~"}[sym]
	}
	run, boxed := x.box(s)
	switch {
	case boxed && run != "":
		x.terminal(ctx).in.add(run + "\r")
	case s == "" || boxed:
	case control && len(s) == 1:
		x.terminal(ctx).in.add(string(rune(s[0] & 0x1f)))
	case alt:
		x.terminal(ctx).in.add("\x1b" + s)
	default:
		x.terminal(ctx).in.add(s)
	}
}

// box types into the box for the name of a program, if it is there, and returns what is to be run.
func (x *client) box(s string) (run string, ok bool) {
	k := x.desk
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case !k.ask:
		return "", false
	case s == "": // Shift and its like, which come before every capital
	case s == "\x7f":
		k.line = k.line[:max(0, len(k.line)-1)]
	case s == "\x1b":
		k.ask = false
	case s == "\r":
		k.ask = false
		line := strings.TrimSpace(k.line)
		wire.Command(x.c.Sess, line, "via", "Alt+F2")
		name, _, _ := strings.Cut(line, " ")
		if n := path.Base(name); n != "." && n != "konsole" && !strings.Contains(n, "term") { // the terminal that is there does
			run = line
		}
	case s[0] >= ' ' && len(k.line) < 4096:
		k.line += s
	}
	return run, true
}

// keymap is the answer to XkbGetMap: the kinds of keys, what they are, and which are modifiers.
func (x *client) keymap() []byte {
	const oneLevel, twoLevel, alphabetic, keypad = 0, 1, 2, 3
	entry := func(mods, level byte) []byte { return x.pack(true, mods, level, mods, 4) }
	types := x.pack(byte(0), byte(0), 2, byte(1), byte(0), 2,
		byte(1), byte(1), 2, byte(2), byte(1), 2, entry(1, 1),
		byte(3), byte(3), 2, byte(2), byte(2), 2, entry(1, 1), entry(2, 1),
		byte(17), byte(17), 2, byte(2), byte(2), 2, entry(1, 1), entry(16, 1))
	var syms []byte
	total := 0
	for code := 8; code < 256; code++ {
		s := x.syms(byte(code))
		kind, n := byte(twoLevel), 2
		switch {
		case s[0] == 0:
			n = 0
		case s[0] == s[1]:
			kind, n = oneLevel, 1
		case s[0] >= 'a' && s[0] <= 'z':
			kind = alphabetic
		case s[1] >= 0xffaa && s[1] <= 0xffb9:
			kind = keypad
		}
		syms = append(syms, x.pack(kind, 3, n > 0, byte(n), uint16(n))...)
		for _, v := range s[:n] {
			syms = append(syms, x.pack(v)...)
		}
		total += n
	}
	var mods []byte
	for i, two := range modifiers {
		for _, c := range two {
			if c != 0 {
				mods = append(mods, c, 1<<i)
			}
		}
	}
	n := byte(len(mods) / 2)
	const parts = 7 // which of them are here
	h := x.pack(2, byte(8), byte(255), uint16(parts), byte(0), byte(4), byte(4), byte(8), uint16(total), byte(248), byte(0), uint16(0), byte(0), 3, 3, byte(8), byte(248), n, 3, 1, uint16(0))
	return append(append(append(h, types...), syms...), x.pack(string(mods))...)
}
