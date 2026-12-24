package msrpc

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/winshell"
)

// How WMI writes classes and instances, MS-WMIO.

// The types of properties.
const (
	cimSint32   = 3
	cimString   = 8
	cimBool     = 11
	cimObject   = 13
	cimUint8    = 17
	cimUint32   = 19
	cimUint64   = 21
	cimDatetime = 101
	cimRef      = 102
	cimArray    = 0x2000
	inherited   = 0x4000

	noRef = 0xffffffff
)

var cimNames = map[uint32]string{cimSint32: "sint32", cimString: "string", cimBool: "boolean", cimObject: "object", cimUint8: "uint8", cimUint32: "uint32", cimUint64: "uint64", cimDatetime: "datetime", cimRef: "ref"}

// field is a property: of a class, or with its value of an instance.
type field struct {
	name string
	kind uint32
	key  bool
	val  any // string, uint64, bool, []string, or nil
}

// class is a kind of thing.
type class struct {
	name    string
	fields  []field
	methods []method
}

type method struct {
	name    string
	in, out []field
}

// heap is where a part keeps its text, and everything else without a size of its own.
type heap struct{ b []byte }

func (h *heap) add(b []byte) uint32 {
	h.b = append(h.b, b...)
	return uint32(len(h.b) - len(b)) //nolint:gosec // short
}

func (h *heap) str(s string) uint32 { return h.add(encoded(s)) }

func (h *heap) done() []byte { return append(le.AppendUint32(nil, uint32(len(h.b))|1<<31), h.b...) } //nolint:gosec // as above

// encoded is a string: one byte a character if that will do.
func encoded(s string) []byte {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return append(append([]byte{1}, wide(s)...), 0, 0)
		}
	}
	return append(append([]byte{0}, s...), 0)
}

func width(kind uint32) int {
	switch {
	case kind&cimArray != 0:
		return 4
	case kind == cimBool:
		return 2
	case kind == cimUint8:
		return 1
	case kind == cimUint64:
		return 8
	}
	return 4
}

// table is the values of some properties, after two bits for each that say whether it has one.
func table(fields []field, h *heap) []byte {
	bits := make([]byte, (len(fields)+3)/4)
	var b []byte
	for i, f := range fields {
		if f.val == nil {
			bits[i/4] |= 1 << (2 * (i % 4))
		}
		switch v := f.val.(type) {
		case nil:
			fill := byte(0)
			if width(f.kind) == 4 && f.kind != cimUint32 && f.kind != cimSint32 {
				fill = 0xff
			}
			b = append(b, strings.Repeat(string([]byte{fill}), width(f.kind))...)
		case string:
			b = le.AppendUint32(b, h.str(v))
		case bool:
			b = append(b, map[bool][]byte{true: {0xff, 0xff}, false: {0, 0}}[v]...)
		case []string:
			list, at := le.AppendUint32(nil, uint32(len(v))), len(h.b)+4+4*len(v) //nolint:gosec // short
			var text []byte
			for _, s := range v {
				list = le.AppendUint32(list, uint32(at+len(text))) //nolint:gosec // short
				text = append(text, encoded(s)...)
			}
			b = le.AppendUint32(b, h.add(append(list, text...)))
		case uint64:
			b = append(b, le.AppendUint64(nil, v)[:width(f.kind)]...)
		}
	}
	return append(bits, b...)
}

// sized puts a length that counts itself before b.
func sized(b []byte) []byte { return append(le.AppendUint32(nil, uint32(len(b)+4)), b...) } //nolint:gosec // short

// part is the description of a class without its methods.
func (c *class) part() []byte {
	h := &heap{}
	name := uint32(noRef)
	if c.name != "" {
		name = h.str(c.name)
	}
	order := make([]int, len(c.fields))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		return strings.Compare(strings.ToLower(c.fields[a].name), strings.ToLower(c.fields[b].name))
	})
	empty := slices.Clone(c.fields)
	at := make([]int, len(c.fields))
	for i, n := 0, 0; i < len(empty); i++ {
		empty[i].val = nil
		at[i] = n
		n += width(empty[i].kind)
	}
	values := table(empty, h)
	look := le.AppendUint32(nil, uint32(len(c.fields))) //nolint:gosec // short
	for _, i := range order {
		f := c.fields[i]
		look = le.AppendUint32(look, h.str(f.name))
		quals := append(le.AppendUint32(nil, 1<<31|10), 0, cimString, 0, 0, 0) // CIMTYPE
		quals = le.AppendUint32(quals, h.str(cimNames[f.kind&^cimArray]))
		if f.key {
			quals = append(append(le.AppendUint32(quals, 1<<31|1), 0x20, cimBool, 0, 0, 0), 0xff, 0xff)
		}
		info := le.AppendUint32(le.AppendUint16(le.AppendUint32(nil, f.kind), uint16(i)), uint32(at[i])) //nolint:gosec // short
		look = le.AppendUint32(look, h.add(append(le.AppendUint32(info, 0), sized(quals)...)))
	}
	b := append(le.AppendUint32([]byte{0}, name), le.AppendUint32(nil, uint32(len(values)))...) //nolint:gosec // short
	b = append(b, sized(nil)...)                                                                // it derives from nothing that is told
	b = append(b, sized(nil)...)
	return sized(append(append(append(b, look...), values...), h.done()...))
}

// kind is the whole of a class: that from which it derives, of which nothing is said, and itself.
func (c *class) kind() []byte {
	none := (&class{}).part()
	b := append(slices.Clone(none), (&class{}).calls()...)
	return append(append(b, c.part()...), c.calls()...)
}

// calls are the methods of a class.
func (c *class) calls() []byte {
	h := &heap{}
	list := le.AppendUint32(nil, uint32(len(c.methods))) //nolint:gosec // short
	for _, m := range c.methods {
		sign := func(f []field) uint32 {
			b := append([]byte{1}, (&class{name: "__PARAMETERS", fields: f}).kind()...)
			return h.add(append(le.AppendUint32(nil, uint32(len(b))), b...)) //nolint:gosec // short
		}
		list = le.AppendUint32(list, h.str(m.name))
		list = le.AppendUint32(append(list, 0, 0, 0, 0), 0)
		list = le.AppendUint32(list, h.add(sized(nil)))
		list = le.AppendUint32(le.AppendUint32(list, sign(m.in)), sign(m.out))
	}
	return sized(append(list, h.done()...))
}

// unit wraps an object.
func unit(b []byte) []byte {
	return append(le.AppendUint32(le.AppendUint32(nil, 0x12345678), uint32(len(b))), b...) //nolint:gosec // a listing
}

// instance is a thing of a class, whose fields have their values.
func (c *class) instance() []byte {
	h := &heap{}
	name := h.str(c.name)
	values := table(c.fields, h)
	b := append(append(le.AppendUint32([]byte{0}, name), values...), append(sized(nil), 1)...)
	return append(c.part(), sized(append(b, h.done()...))...)
}

// decoration says where an object is from.
func decoration(host, space string) []byte { return append(encoded(host), encoded(space)...) }

// row turns one of the shell's instances into one that can be written.
func row(x *winshell.Instance) *class {
	c := &class{name: x.Class}
	key := keys[x.Class]
	for i, n := range x.Names {
		f := field{name: n, kind: cimString, key: n == key || key == "" && n == "Name"}
		switch v := x.Vals[i].(type) {
		case string:
			f.val = v
		case bool:
			f.kind, f.val = cimBool, v
		case int64:
			if f.kind, f.val = cimUint32, uint64(max(v, 0)); wideFields[n] { //nolint:gosec // just made so
				f.kind = cimUint64
			}
		case time.Time:
			f.kind, f.val = cimDatetime, winshell.WMITime(v)
		case []any:
			l := make([]string, 0, len(v))
			for _, s := range v {
				l = append(l, fmt.Sprint(s))
			}
			f.kind, f.val = cimString|cimArray, l
		}
		c.fields = append(c.fields, f)
	}
	return c
}

// keys are the properties by which the instances of some classes are told apart. Of the others it is the name.
var keys = map[string]string{"Win32_Process": "Handle", "Win32_LogicalDisk": "DeviceID", "Win32_Processor": "DeviceID", "Win32_VideoController": "DeviceID", "Win32_DiskDrive": "DeviceID", "Win32_ShadowCopy": "ID",
	"Win32_NetworkAdapterConfiguration": "Index", "Win32_QuickFixEngineering": "HotFixID", "Win32_StartupCommand": "Caption", "Win32_BaseBoard": "Version"}

// wideFields are the numbers of 64 bits.
var wideFields = map[string]bool{"FreePhysicalMemory": true, "TotalVisibleMemorySize": true, "TotalPhysicalMemory": true, "FreeSpace": true, "Size": true, "Capacity": true, "VirtualSize": true, "WorkingSetSize": true}

// scan reads what a client sends.
type scan struct {
	b   []byte
	bad bool
}

func (s *scan) take(n int) []byte {
	if n < 0 || n > len(s.b) {
		s.bad, s.b = true, nil
		return nil
	}
	b := s.b[:n]
	s.b = s.b[n:]
	return b
}

func (s *scan) u32() uint32 {
	if b := s.take(4); b != nil {
		return le.Uint32(b)
	}
	return 0
}

// sized is what comes after a length that counts itself.
func (s *scan) sized() *scan { return &scan{b: s.take(int(min(s.u32(), 1<<30)) - 4)} }

// from is the text at a place in a heap.
func from(h []byte, at uint32) string {
	if uint64(at) >= uint64(len(h)) {
		return ""
	}
	h = h[at:]
	if h[0] == 0 {
		s, _, _ := strings.Cut(string(h[1:]), "\x00")
		return strings.ToValidUTF8(s, "\uFFFD")
	}
	s, _, _ := strings.Cut(text(h[1:min(len(h), 1<<20)]), "\x00")
	return s
}

func (s *scan) heap() []byte { return s.take(int(s.u32() &^ (1 << 31))) }

// readInstance takes a marshalled instance apart: the name of its class, and the text of its values.
func readInstance(b []byte) (name string, vals map[string]string, ok bool) {
	s := &scan{b: b}
	s.take(4 + 4 + 16 + 16 + 4 + 4)
	if s.u32() != 0x12345678 {
		return "", nil, false
	}
	s.u32()
	flags := s.take(1)
	if s.bad || flags[0]&2 == 0 {
		return "", nil, false
	}
	if flags[0]&4 != 0 {
		for range 2 {
			n := len(encoded(from(s.b, 0)))
			s.take(n)
		}
	}
	kind := s.sized()
	kind.take(1)
	nameAt := kind.u32()
	size := kind.u32()
	kind.sized()
	kind.sized()
	n := int(kind.u32())
	if n > 1024 {
		return "", nil, false
	}
	look := kind.take(8 * n)
	kind.take(int(min(size, 1<<20)))
	h := kind.heap()
	name = from(h, nameAt)

	in := s.sized()
	in.take(1 + 4)
	table := in.take(int(min(size, 1<<20)))
	in.sized()
	in.take(1)
	text := in.heap()
	bits := (n + 3) / 4
	if kind.bad || in.bad || s.bad || len(table) < bits {
		return name, nil, false
	}
	vals = map[string]string{}
	for ; len(look) > 0; look = look[8:] {
		what := from(h, le.Uint32(look))
		at := le.Uint32(look[4:])
		if uint64(at)+10 > uint64(len(h)) {
			continue
		}
		kind := le.Uint32(h[at:]) &^ inherited
		order, off := int(le.Uint16(h[at+4:])), bits+int(min(le.Uint32(h[at+6:]), 1<<20))
		w := width(kind)
		if order >= n || off+w > len(table) || table[order/4]>>(2*(order%4))&1 != 0 {
			continue
		}
		v := le.Uint64(append(slices.Clone(table[off:off+w]), make([]byte, 8)...))
		switch kind {
		case cimString, cimDatetime, cimRef:
			vals[what] = from(text, uint32(v)) //nolint:gosec // four bytes of it
		case cimObject:
		default:
			if kind&cimArray == 0 {
				vals[what] = fmt.Sprint(v)
			}
		}
	}
	return name, vals, true
}
