package pl

import (
	"context"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// Host is what a program needs besides its process.
type Host struct {
	Ctx     context.Context
	Sh      *shell.Proc
	Now     func() time.Time
	Up      func() time.Duration
	Release string            // of the kernel
	Version string            // of the kernel, as uname -v has it
	Code    func(src string)  // is told of code made at run time
	Unknown func(what string) // is told of what this package cannot do
	// Fetch is asked for the answer to a web request, and with no method is only told of an address.
	Fetch func(ctx context.Context, method, url string, head map[string]string, body []byte) unix.Answer
	Seed  uint64
	CPUs  int
}

// A value is nil for undef, a string of bytes, an int64, a uint64 too large for one, a float64, or a reference: *arr,
// *hash, *code, *glob, sref or *regex. A globVal is a glob that is not referred to but is the value. On the stack a *cell
// stands for the variable itself, so that who gets it can change it; a cell never holds one.
type (
	cell struct {
		v any
		x *extra
		mark
		fresh bool // made for a closure before the program came to its my
		init  bool // a state variable that has its value
	}
	// extra is what few variables have.
	extra struct {
		m   *magic
		pkg string // blessed into
		pos int    // where the last m//g ended, one more than that, or 0
		ro  bool
	}
	arr struct {
		l    []*cell
		pkg  string
		iter int // where each is
		mark
		fresh bool
	}
	hash struct {
		m    map[string]int32 // where in ents
		ents []entry
		live int
		iter int
		pkg  string
		mark
		fresh bool
		sig   bool // %SIG
	}
	entry struct {
		k string
		c *cell // nil once deleted
	}
	code struct {
		name, pkg string
		p         *proto
		caps      []any
		native    func(in *Interp, a []any, want byte) any
		value     any // of a constant
		constant  bool
		bless     string
		forward   bool // declared, not defined
		mark
	}
	glob struct {
		pkg, name string
		sv        *cell
		av        *arr
		hv        *hash
		cv        *code
		io        *file
		bless     string
		mark
	}
	globVal struct{ g *glob }
	sref    struct{ c *cell }
	// mark is how often a walk through all values has come by, and the number that the address of a value is made of.
	mark  struct{ at, id uint32 }
	regex struct {
		mark
		p     *prog
		src   string // with its flags, (?^i:...)
		bless string
	}
	lst []any // what a function gives when that is a list
)

func newHash() *hash { return &hash{m: map[string]int32{}} }

func (h *hash) find(k string) *cell {
	if i, ok := h.m[k]; ok {
		return h.ents[i].c
	}
	return nil
}

func (h *hash) put(k string, c *cell) {
	if i, ok := h.m[k]; ok {
		h.ents[i].c = c
		return
	}
	h.m[k] = int32(len(h.ents)) //nolint:gosec // memory ends long before
	h.ents = append(h.ents, entry{k, c})
	h.live++
}

func (h *hash) del(k string) *cell {
	i, ok := h.m[k]
	if !ok {
		return nil
	}
	c := h.ents[i].c
	h.ents[i] = entry{}
	delete(h.m, k)
	if h.live--; h.live == 0 {
		h.ents, h.iter = nil, 0
	} else if len(h.ents) > 32 && h.live < len(h.ents)/2 && h.iter == 0 {
		l := h.ents[:0:0]
		for _, e := range h.ents {
			if e.c != nil {
				h.m[e.k] = int32(len(l)) //nolint:gosec // as above
				l = append(l, e)
			}
		}
		h.ents = l
	}
	return c
}

func (h *hash) clear() {
	clear(h.m)
	h.ents, h.live, h.iter = nil, 0, 0
}

// next moves the iterator on; it is nil at the end, where it begins anew.
func (h *hash) next() *entry {
	for h.iter < len(h.ents) {
		e := &h.ents[h.iter]
		if h.iter++; e.c != nil {
			return e
		}
	}
	h.iter = 0
	return nil
}

func (g *glob) full() string { return g.pkg + "::" + g.name }

// scalar is the variable of that kind that a glob has.
func (g *glob) scalar() *cell {
	if g.sv == nil {
		g.sv = &cell{}
	}
	return g.sv
}

func (g *glob) array() *arr {
	if g.av == nil {
		g.av = &arr{}
	}
	return g.av
}

func (g *glob) hash() *hash {
	if g.hv == nil {
		g.hv = newHash()
	}
	return g.hv
}

// blessed is the package of what a reference leads to, or "".
func blessed(v any) string {
	switch v := v.(type) {
	case *arr:
		return v.pkg
	case *hash:
		return v.pkg
	case *code:
		return v.bless
	case *glob:
		return v.bless
	case *regex:
		return v.bless
	case sref:
		if v.c.x != nil {
			return v.c.x.pkg
		}
	}
	return ""
}

// kind is what ref says of something that is not blessed.
func kind(v any) string {
	switch v := v.(type) {
	case *arr:
		return "ARRAY"
	case *hash:
		return "HASH"
	case *code:
		return "CODE"
	case *glob:
		return "GLOB"
	case *regex:
		return "Regexp"
	case sref:
		switch v.c.v.(type) {
		case *arr, *hash, *code, *glob, sref, *regex:
			return "REF"
		}
		return "SCALAR"
	}
	return ""
}

func isRef(v any) bool { return kind(v) != "" }

func boolean(b bool) any {
	if b {
		return int64(1)
	}
	return ""
}

// plain is what a cell on the stack holds, or v itself.
func (in *Interp) plain(v any) any {
	if c, ok := v.(*cell); ok {
		return in.get(c)
	}
	return v
}

func (in *Interp) truth(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case string:
		return v != "" && v != "0"
	case int64:
		return v != 0
	case float64:
		return v != 0
	case errnum:
		return v != 0
	case *cell:
		return in.truth(in.get(v))
	case uint64, globVal:
		return true
	}
	if len(in.over) > 0 {
		if r, ok := in.overload(v, "bool", `""`, "0+"); ok {
			return in.truth(r)
		}
	}
	return true
}

func (in *Interp) str(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	case int64:
		return strconv.FormatInt(v, 10)
	case uint64:
		return strconv.FormatUint(v, 10)
	case float64:
		return fmtNum(v)
	case *cell:
		return in.str(in.get(v))
	case globVal:
		return "*" + v.g.full()
	case errnum:
		return v.text()
	}
	if len(in.over) > 0 {
		if r, ok := in.overload(v, `""`, "0+", "bool"); ok {
			if isRef(r) && r == v {
				return in.address(v)
			}
			return in.str(r)
		}
	}
	if r, ok := v.(*regex); ok && (r.bless == "" || r.bless == "Regexp") {
		return r.src
	}
	return in.address(v)
}

// address is how a reference looks as text. The same one always looks the same, and no two alike.
func (in *Interp) address(v any) string {
	s := kind(v) + "(0x" + strconv.FormatUint(in.place(v), 16) + ")"
	if b := blessed(v); b != "" {
		return b + "=" + s
	}
	return s
}

func (in *Interp) place(v any) uint64 {
	var m *mark
	switch v := v.(type) {
	case *arr:
		m = &v.mark
	case *hash:
		m = &v.mark
	case *code:
		m = &v.mark
	case *glob:
		m = &v.mark
	case *regex:
		m = &v.mark
	case sref:
		m = &v.c.mark
	default:
		return 0
	}
	if m.id == 0 {
		in.placed++
		m.id = in.placed
	}
	return 0x55d0c0de1000 + in.Seed%4096*4096 + uint64(m.id)*24
}

func fmtNum(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "Inf"
	case math.IsInf(f, -1):
		return "-Inf"
	case math.IsNaN(f):
		return "NaN"
	case f == 0:
		return "0"
	case f == math.Trunc(f) && math.Abs(f) < 1e15:
		return strconv.FormatInt(int64(f), 10)
	}
	return strconv.FormatFloat(f, 'g', 15, 64)
}

// num is v as a number: an int64, a uint64 or a float64.
func (in *Interp) num(v any) any {
	switch v := v.(type) {
	case nil:
		return int64(0)
	case int64, float64, uint64:
		return v
	case string:
		n, _ := parseNum(v)
		return n
	case *cell:
		return in.num(in.get(v))
	case errnum:
		return int64(v)
	case globVal:
		return int64(0)
	}
	if len(in.over) > 0 {
		if r, ok := in.overload(v, "0+", `""`, "bool"); ok {
			if isRef(r) && r == v {
				return int64(in.place(v)) //nolint:gosec // it is small
			}
			return in.num(r)
		}
	}
	return int64(in.place(v)) //nolint:gosec // it is small
}

// parseNum reads the number a text begins with. all says whether there was nothing else.
func parseNum(s string) (n any, all bool) {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] >= '\t' && s[i] <= '\r') {
		i++
	}
	from := i
	if i < len(s) && (s[i] == '-' || s[i] == '+') {
		i++
	}
	digits := i
	for i < len(s) && digit(s[i]) {
		i++
	}
	end, float := i, false
	if i < len(s) && s[i] == '.' {
		j := i + 1
		for j < len(s) && digit(s[j]) {
			j++
		}
		if j > i+1 || i > digits {
			end, float = j, true
		}
	}
	if end == digits {
		r := s[digits:min(len(s), digits+3)]
		sign := 1
		if digits > from && s[from] == '-' {
			sign = -1
		}
		if len(r) == 3 && r[0]|0x20 == 'i' && r[1]|0x20 == 'n' && r[2]|0x20 == 'f' {
			return math.Inf(sign), true
		}
		if len(r) == 3 && r[0]|0x20 == 'n' && r[1]|0x20 == 'a' && r[2]|0x20 == 'n' {
			return math.NaN(), true
		}
		return int64(0), false
	}
	if end < len(s) && s[end]|0x20 == 'e' {
		j := end + 1
		if j < len(s) && (s[j] == '-' || s[j] == '+') {
			j++
		}
		k := j
		for k < len(s) && digit(s[k]) {
			k++
		}
		if k > j {
			end, float = k, true
		}
	}
	rest := strings.TrimLeft(s[end:], " \t\n\r\f\v")
	t := s[from:end]
	if !float {
		if i, err := strconv.ParseInt(t, 10, 64); err == nil {
			return i, rest == ""
		}
		if u, err := strconv.ParseUint(strings.TrimPrefix(t, "+"), 10, 64); err == nil {
			return u, rest == ""
		}
	}
	f, _ := strconv.ParseFloat(t[:min(len(t), 4096)], 64)
	return f, rest == ""
}

func (in *Interp) float(v any) float64 {
	switch n := in.num(v).(type) {
	case int64:
		return float64(n)
	case uint64:
		return float64(n)
	case float64:
		return n
	}
	return 0
}

// int is v as a whole number, cut off towards zero.
func (in *Interp) int(v any) int64 {
	switch n := in.num(v).(type) {
	case int64:
		return n
	case uint64:
		return math.MaxInt64
	case float64:
		switch {
		case n != n:
			return 0
		case n >= math.MaxInt64:
			return math.MaxInt64
		case n <= math.MinInt64:
			return math.MinInt64
		}
		return int64(n)
	}
	return 0
}

// bits is v as the operators that work on bits take it.
func (in *Interp) bits(v any) uint64 {
	switch n := in.num(v).(type) {
	case int64:
		return uint64(n) //nolint:gosec // as Perl does
	case uint64:
		return n
	case float64:
		switch {
		case n != n:
			return 0
		case n < 0:
			return uint64(in.int(n)) //nolint:gosec // as Perl does
		case n >= math.MaxUint64:
			return math.MaxUint64
		}
		return uint64(n)
	}
	return 0
}

func unsigned(u uint64) any {
	if u > math.MaxInt64 {
		return u
	}
	return int64(u)
}

// whole is f, as an integer if it is one that Perl prints as such.
func whole(f float64) any {
	if f == math.Trunc(f) && math.Abs(f) < 1e15 {
		return int64(f)
	}
	return f
}
