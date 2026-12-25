package pl

import (
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

// A process that a program forked runs beside it. Two that write to one Go map end the honeypot, and no recover helps, so
// each field that refers to something has to be copied by twin, or be named here with why it need not be.
func TestTwinSharesNothing(t *testing.T) {
	same := map[string]string{
		"os":     "split puts its own in",
		"told":   "split puts its own in",
		"reach":  "split puts its own in",
		"caught": "rearm puts its own in, and a channel may be shared",
		"last":   "a pattern does not change",
		"m":      "what a match found is not changed, only replaced",
	}
	g := &glob{pkg: "main", name: "x", sv: &cell{v: "a"}}
	in := &Interp{
		os: &unix.Proc{}, globs: map[string]*glob{"main::x": g}, units: map[*fnState][]any{{}: {&cell{}}}, f: &frame{}, frames: []*frame{{}},
		stack: []any{&cell{}}, marks: []int{0}, undo: []undo{{}}, m: &found{}, flips: []int64{0}, consts: []*cell{{}}, protos: map[string]string{}, imports: map[string]bool{},
		over: map[string]map[string]any{}, ends: []*code{{}}, inits: []*code{{}}, cache: map[string]*prog{}, mach: &machine{}, last: &prog{}, at: g, bang: g, stdout: g, argv: g,
		sig: newHash(), caught: make(chan struct{}), out: g, read: g, dirty: map[*file]bool{{}: true}, files: map[*file]bool{{}: true}, inPlace: &inPlace{}, begun: map[int][]string{},
		alarm: &alarm{}, calls: map[string]bool{}, told: &sync.Mutex{}, hosts: map[string]string{}, globbing: map[int][]any{}, reach: &atomic.Pointer[unix.Proc]{},
	}
	x, y := reflect.ValueOf(in).Elem(), reflect.ValueOf(in.twin()).Elem()
	for i := range x.NumField() {
		f, name := x.Field(i), x.Type().Field(i).Name
		switch f.Kind() {
		case reflect.Map, reflect.Slice, reflect.Pointer, reflect.Chan:
		default:
			continue
		}
		if f.IsNil() {
			t.Errorf("give %s something in this test", name)
		} else if y.Field(i).Pointer() == f.Pointer() && same[name] == "" {
			t.Errorf("both have the same %s", name)
		}
	}
	r := &regex{bless: "Regexp"}
	a := &arr{l: []*cell{{v: r}, {v: sref{&cell{}}}, {v: &strbuf{}}}}
	c := &copier{seen: map[any]any{}}
	b := c.arr(a)
	c.rest()
	for i := range a.l {
		if a.l[i] == b.l[i] || a.l[i].v == b.l[i].v {
			t.Errorf("both have the same %T", a.l[i].v)
		}
	}
}

// What a text sees of the variables around it, at any depth.
func TestSlotsOfAReadTextStay(t *testing.T) {
	file := &fnState{once: true, closed: true}
	text := &fnState{once: true, outer: file, closed: true}
	inner := &fnState{once: true, outer: text}
	inner.slot(&decl{name: "$x", fn: file})
	if len(text.caps)+len(text.pad)+len(text.has) != 0 {
		t.Error("an eval within a text that runs changed what other processes run too")
	}
	if len(inner.caps) != 1 || inner.caps[0].unit != file {
		t.Errorf("%+v", inner.caps)
	}
}
