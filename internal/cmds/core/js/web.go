package js

import (
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// web makes what node has of the things that browsers have, and the console.
func (in *Interp) web() {
	g := in.global
	in.consoles()
	timer := func(name string, every bool) m {
		return m{name, 1, func(_ any, a []any) any {
			f := arg(a, 0)
			in.callback(f)
			d := 1.0
			if arg(a, 1) != nil {
				d = in.num(a[1])
			}
			if !(d >= 1 && d < 1<<31) {
				d = 1
			}
			return in.timer(f, slices.Clone(a[min(2, len(a)):]), time.Duration(d*float64(time.Millisecond)), every)
		}}
	}
	stop := func(name string) m {
		return m{name, 1, func(_ any, a []any) any {
			in.timers = slices.DeleteFunc(in.timers, func(t *timer2) bool {
				return any(t.o) == arg(a, 0) || kind(arg(a, 0)) == "number" && float64(t.id) == arg(a, 0) || kind(arg(a, 0)) == "string" && strconv.Itoa(t.id) == arg(a, 0)
			})
			return nil
		}}
	}
	in.methods(g, "",
		timer("setTimeout", false), timer("setInterval", true), stop("clearTimeout"), stop("clearInterval"),
		m{"setImmediate", 1, func(_ any, a []any) any {
			f := in.fnArg(arg(a, 0))
			o := in.object()
			o.proto = in.p.immediate
			o.put(k("_onImmediate"), f, fHid)
			in.charge(96)
			in.soon = append(in.soon, job{f: f, a: slices.Clone(a[1:]), o: o, around: in.around})
			return o
		}},
		m{"clearImmediate", 1, func(_ any, a []any) any {
			in.soon = slices.DeleteFunc(in.soon, func(j job) bool { return j.o != nil && any(j.o) == arg(a, 0) })
			return nil
		}},
		m{"queueMicrotask", 1, func(_ any, a []any) any { in.later(job{f: in.callback(arg(a, 0)), own: true}); return nil }},
		m{"structuredClone", 1, func(_ any, a []any) any { return in.clone(arg(a, 0), map[*Object]*Object{}) }},
	)
	in.p.timeout, in.p.immediate = in.proto(in.p.object, "Object"), in.proto(in.p.object, "Object")
	for name, p := range map[string]*Object{"Timeout": in.p.timeout, "Immediate": in.p.immediate} {
		p.put(kConstructor, in.func_(name, 0, nil), fHid)
		in.p.all = append(in.p.all, p)
	}
	free := func(yes bool) func(any, []any) any {
		return func(this any, _ []any) any {
			for _, t := range in.timers {
				if any(t.o) == this {
					t.free = yes
				}
			}
			return this
		}
	}
	in.methods(in.p.timeout, "Timeout", m{"ref", 0, free(false)}, m{"unref", 0, free(true)},
		m{"hasRef", 0, func(this any, _ []any) any {
			return slices.ContainsFunc(in.timers, func(t *timer2) bool { return any(t.o) == this && !t.free })
		}},
		m{"refresh", 0, func(this any, _ []any) any { return this }},
		m{"close", 0, func(this any, _ []any) any { return in.call(in.get(g, k("clearTimeout")), nil, this) }})
	in.p.timeout.put(key{y: in.p.toPrimitive}, in.func_("", 0, func(this any, _ []any) any {
		for _, t := range in.timers {
			if any(t.o) == this {
				return float64(t.id)
			}
		}
		return math.NaN()
	}), fHid)
	perf := in.object()
	perf.put(key{y: in.p.tag}, "Performance", fConf)
	in.methods(perf, "Performance",
		m{"now", 0, func(any, []any) any { return float64(in.clock().Microseconds())/1000 + 25 }},
		m{"mark", 1, func(any, []any) any { return nil }}, m{"measure", 1, func(any, []any) any { return nil }})
	perf.put(k("timeOrigin"), float64(in.began.UnixMilli())-25, fAll)
	g.put(k("performance"), perf, fHid)
	in.urls()
	// The rest is in files of the language itself, which are read when somebody asks for it.
	for name, from := range map[string]string{
		"fetch": "http", "Headers": "http", "Request": "http", "Response": "http", "FormData": "http", "Blob": "http", "URLSearchParams": "url",
		"AbortController": "events", "AbortSignal": "events", "Event": "events", "EventTarget": "events", "CustomEvent": "events", "DOMException": "events",
		"ReadableStream": "stream", "WebAssembly": "", "crypto": "crypto", "navigator": "", "WebSocket": "http",
	} {
		in.lazy(g, name, func() any {
			switch name {
			case "crypto":
				return in.get(in.require("crypto"), k("webcrypto"))
			case "navigator":
				o := in.object()
				o.put(k("hardwareConcurrency"), in.get(in.call(in.get(in.inner(), k("cpus")), nil), k("length")), fAll)
				o.put(k("userAgent"), "Node.js/"+in.major(), fAll)
				return o
			case "WebAssembly":
				in.unknown("WebAssembly")
				return in.object()
			}
			return in.get(in.require(from), k(name))
		})
	}
}

func (in *Interp) major() string {
	s, _, _ := strings.Cut(strings.TrimPrefix(in.Node, "v"), ".")
	return s
}

// lazy is a property that is made when it is asked for.
func (in *Interp) lazy(o *Object, name string, f func() any) {
	key := k(name)
	in.access(o, key, in.func_("get "+name, 0, func(any, []any) any {
		v := f()
		o.put(key, v, fHid)
		return v
	}), 'g', fConf)
	in.access(o, key, in.func_("set "+name, 1, func(_ any, a []any) any {
		o.put(key, arg(a, 0), fAll)
		return nil
	}), 's', fConf)
}

type timer2 = timer

func (in *Interp) timer(f any, a []any, d time.Duration, every bool) *Object {
	if len(in.timers) > 100_000 {
		panic(outOfMemory{})
	}
	in.charge(400 + 16*len(a))
	in.order++
	o := in.object()
	o.proto = in.p.timeout
	ms := float64(d.Milliseconds())
	o.put(k("_idleTimeout"), ms, fAll)
	o.put(k("_onTimeout"), f, fAll)
	if o.put(k("_repeat"), null, fAll); every {
		o.put(k("_repeat"), ms, fAll)
	}
	o.put(k("_destroyed"), false, fAll)
	t := &timer{job: job{f: f, a: a, around: in.around}, o: o, at: in.clock() + d, n: in.order, id: in.order}
	if every {
		t.every = d
	}
	in.timers = append(in.timers, t)
	return o
}

func (in *Interp) clone(v any, seen map[*Object]*Object) any {
	o, ok := v.(*Object)
	if !ok {
		if _, ok := v.(*Symbol); ok {
			panic(in.dataError(plain(v)))
		}
		return v
	}
	if c := seen[o]; c != nil {
		return c
	}
	in.deep()
	in.charge(200)
	c := &Object{class: o.class, proto: in.p.object}
	seen[o] = c
	in.hold(c)
	switch x := o.in.(type) {
	case nil:
		if o.isArray() {
			c.proto = in.p.array
			for _, e := range o.arr {
				in.append(c, in.clone(e, seen))
			}
		}
		if o.class == "Error" {
			c.proto = in.p.err
			for _, s := range []string{"stack", "message", "name"} {
				c.put(k(s), in.get(o, k(s)), fHid)
			}
		}
	case *date:
		c.proto, c.in = in.p.date, &date{x.ms}
	case *table:
		t := &table{}
		c.proto, c.in = o.proto, t
		for _, e := range x.l {
			if !e.gone {
				in.put(t, in.clone(e.k, seen), in.clone(e.v, seen))
			}
		}
	case *regex:
		c = in.newRegex(x.src, x.flags)
	case *view:
		in.charge(len(x.bytes()))
		w := *x
		w.buf, w.off, w.of = &abuf{b: slices.Clone(x.bytes())}, 0, nil
		c.in = &w
		if c.proto = in.p.dataView; w.kind >= 0 {
			c.proto = in.p.views[w.kind]
		}
	case *abuf:
		in.charge(len(x.b))
		c.proto, c.in = in.p.arrayBuffer, &abuf{b: slices.Clone(x.b)}
	case string, float64, bool:
		c.proto, c.in = o.proto, x
	default:
		s := "#<" + in.className(o) + ">"
		if in.function(o) != nil {
			s = in.sourceOf(in.function(o))
		}
		panic(in.dataError(s))
	}
	if o.in == nil {
		for _, q := range in.keys(o, false, false) {
			if _, ok := index(q.s); ok && o.isArray() {
				continue
			}
			in.charge(80)
			c.put(q, in.clone(in.get(o, q), seen), fAll)
		}
	}
	in.release(1)
	in.nest--
	return c
}

func (in *Interp) dataError(s string) thrown {
	return in.dom(s+" could not be cloned.", "DataCloneError")
}

// dom is an error of the kind that browsers have.
func (in *Interp) dom(msg, name string) thrown {
	e := in.construct(in.get(in.require("events"), k("DOMException")).(*Object), []any{msg, name}, in.get(in.require("events"), k("DOMException")).(*Object))
	return thrown{e}
}

func (in *Interp) consoles() {
	c := in.object()
	c.put(key{y: in.p.tag}, "console", fConf)
	in.global.put(k("console"), c, fHid)
	ind := ""
	print1 := func(fd int, s string) {
		if ind != "" {
			in.sized(len(s) + (strings.Count(s, "\n")+1)*len(ind))
			s = ind + strings.ReplaceAll(s, "\n", "\n"+ind)
		}
		in.print(fd, s+"\n")
	}
	log := func(fd int) func(any, []any) any {
		return func(_ any, a []any) any {
			print1(fd, in.format(a, in.colorful(fd)))
			return nil
		}
	}
	counts, times := map[string]int{}, map[string]time.Duration{}
	label := func(a []any) string {
		if arg(a, 0) == nil {
			return "default"
		}
		return in.str(a[0])
	}
	elapsed := func(d time.Duration) string {
		ms := float64(d.Microseconds()) / 1000
		switch {
		case ms >= 60_000:
			return strconv.Itoa(int(ms)/60_000) + ":" + strconv.FormatFloat(math.Mod(ms, 60_000)/1000, 'f', 3, 64) + " (m:ss.mmm)"
		case ms >= 1000:
			return strconv.FormatFloat(ms/1000, 'f', 3, 64) + "s"
		}
		return number(math.Round(ms*1000)/1000) + "ms"
	}
	end := func(drop bool) func(any, []any) any {
		return func(_ any, a []any) any {
			l := label(a)
			t, ok := times[l]
			if !ok {
				in.print(2, "(node:"+strconv.Itoa(in.Sh.PID)+") Warning: No such label '"+l+"' for console.timeEnd()\n(Use `node --trace-warnings ...` to show where the warning was created)\n")
				return nil
			}
			s := l + ": " + elapsed(in.clock()-t+20*time.Microsecond)
			if len(a) > 1 && !drop {
				s += " " + in.format(append([]any{""}, a[1:]...), false)[1:]
			}
			if print1(1, s); drop {
				in.fixed -= int64(len(l) + 32)
				delete(times, l)
			}
			return nil
		}
	}
	group := func(_ any, a []any) any {
		if len(a) > 0 {
			print1(1, in.format(a, in.colorful(1)))
		}
		if len(ind) < 1000 {
			ind += "  "
		}
		return nil
	}
	in.methods(c, "console",
		m{"log", 0, log(1)}, m{"warn", 0, log(2)}, m{"error", 0, log(2)}, m{"info", 0, log(1)}, m{"debug", 0, log(1)},
		m{"trace", 0, func(_ any, a []any) any {
			s := in.format(a, false)
			if s != "" {
				s = ": " + s
			}
			print1(2, "Trace"+s+in.placed(in.trace(10, in.nats[len(in.nats)-1].o), in.object()))
			return nil
		}},
		m{"dir", 0, func(_ any, a []any) any {
			x := in.inspector()
			x.colors = in.colorful(1)
			x.custom = false
			x.options(arg(a, 1))
			print1(1, x.value(arg(a, 0), 0, false))
			return nil
		}},
		m{"assert", 0, func(_ any, a []any) any {
			if truth(arg(a, 0)) {
				return nil
			}
			s := "Assertion failed"
			if len(a) > 1 {
				if t, ok := a[1].(string); ok {
					s += ": " + in.format(append([]any{t}, a[2:]...), false)
				} else {
					s += " " + in.format(a[1:], false)
				}
			}
			print1(2, s)
			return nil
		}},
		m{"count", 0, func(_ any, a []any) any {
			l := label(a)
			if in.charge(len(l) + 32); counts[l] == 0 {
				in.fixed += int64(len(l) + 32)
			}
			counts[l]++
			print1(1, l+": "+strconv.Itoa(counts[l]))
			return nil
		}},
		m{"countReset", 0, func(_ any, a []any) any {
			if l := label(a); counts[l] > 0 {
				in.fixed -= int64(len(l) + 32)
				delete(counts, l)
			}
			return nil
		}},
		m{"group", 0, group}, m{"groupCollapsed", 0, group},
		m{"groupEnd", 0, func(any, []any) any { ind = ind[:max(0, len(ind)-2)]; return nil }},
		m{"time", 0, func(_ any, a []any) any {
			l := label(a)
			in.charge(len(l) + 32)
			if _, ok := times[l]; !ok {
				in.fixed += int64(len(l) + 32)
			}
			times[l] = in.clock()
			return nil
		}},
		m{"timeEnd", 0, end(true)}, m{"timeLog", 0, end(false)},
		m{"table", 1, func(_ any, a []any) any {
			if o, ok := arg(a, 0).(*Object); ok {
				print1(1, in.table(o, arg(a, 1)))
			} else {
				log(1)(nil, a)
			}
			return nil
		}},
		m{"clear", 0, func(any, []any) any {
			if in.os.Isatty(1) {
				in.print(1, "\x1b[1;1H\x1b[0J")
			}
			return nil
		}},
	)
}

// table is what console.table draws.
func (in *Interp) table(o *Object, only any) string {
	show := func(v any) string {
		x := in.inspector()
		x.depth, x.most, x.width = 0, 3, 1<<30
		if q, ok := v.(*Object); ok && in.function(q) == nil {
			x.depth = -1
			if q.isArray() || len(q.props) > 0 {
				x.depth = 0
			}
		}
		return x.value(v, 0, false)
	}
	var heads []string
	var rows []map[string]string
	heads = append(heads, "(index)")
	values := false
	put := func(row map[string]string, h, v string) {
		if !slices.Contains(heads, h) && h != "Values" {
			if len(heads) > 1000 {
				return
			}
			heads = append(heads, h)
		}
		in.charge(len(h) + len(v) + 48)
		row[h] = v
	}
	for _, q := range in.keys(o, false, false) {
		row := map[string]string{"(index)": q.s}
		if v, ok := in.get(o, q).(*Object); ok && in.function(v) == nil {
			for _, c := range in.keys(v, false, false) {
				if l, ok := only.(*Object); ok && !slices.ContainsFunc(l.arr, func(x any) bool { return x == c.s }) {
					continue
				}
				put(row, c.s, show(in.get(v, c)))
			}
		} else {
			values = true
			row["Values"] = show(in.get(o, q))
		}
		rows = append(rows, row)
	}
	if values {
		heads = append(heads, "Values")
	}
	size := make([]int, len(heads))
	for i, h := range heads {
		size[i] = utf8.RuneCountInString(h) + 2
		for _, r := range rows {
			size[i] = max(size[i], utf8.RuneCountInString(r[h])+2)
		}
	}
	old := in.major() < "20"
	b := in.build()
	rule := func(l, m, r string) {
		_, _ = b.WriteString(l)
		for i, n := range size {
			if i > 0 {
				_, _ = b.WriteString(m)
			}
			b.Repeat("─", n)
		}
		_, _ = b.WriteString(r)
	}
	line := func(f func(i int) string) {
		_, _ = b.WriteString("\n│")
		for i, n := range size {
			if i > 0 {
				_, _ = b.WriteString("│")
			}
			s := f(i)
			left := 1
			if pad := n - len([]rune(s)); old {
				left = pad / 2
			}
			_, _ = b.WriteString(spaces(left) + s + spaces(n-len([]rune(s))-left))
		}
		_, _ = b.WriteString("│")
	}
	rule("┌", "┬", "┐")
	line(func(i int) string { return heads[i] })
	_ = b.WriteByte('\n')
	rule("├", "┼", "┤")
	for _, r := range rows {
		line(func(i int) string { return r[heads[i]] })
	}
	_ = b.WriteByte('\n')
	rule("└", "┴", "┘")
	return in.built(b)
}

// location is a URL in its parts.
type location struct {
	scheme, user, pass, host, port, path, query, frag string // with their marks for query and frag
	slashes                                           bool
}

var schemes = map[string]string{"http": "80", "https": "443", "ws": "80", "wss": "443", "ftp": "21", "file": ""}

func (l *location) weigh(w *weigher) {
	w.n += 160 + int64(len(l.scheme)+len(l.port)+len(l.path)+len(l.query)+len(l.frag)+len(l.host)+len(l.user)+len(l.pass))
}

func (l *location) hostname() string { return l.host }

func (l *location) hostPort() string {
	if l.port == "" {
		return l.host
	}
	return l.host + ":" + l.port
}

func (l *location) String() string {
	s := l.scheme + ":"
	if l.slashes {
		s += "//"
		if l.user != "" || l.pass != "" {
			if s += l.user; l.pass != "" {
				s += ":" + l.pass
			}
			s += "@"
		}
	}
	return s + l.hostPort() + l.path + l.query + l.frag
}

func (l *location) origin() string {
	if _, ok := schemes[l.scheme]; !ok || l.scheme == "file" {
		return "null"
	}
	return l.scheme + "://" + l.hostPort()
}

func escapeURL(s, also string) string {
	var b []byte
	for i := range len(s) {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || strings.IndexByte(also, c) >= 0 {
			b = append(b, '%', "0123456789ABCDEF"[c>>4], "0123456789ABCDEF"[c&15])
		} else {
			b = append(b, c)
		}
	}
	return string(b)
}

// apart has l hold nothing of the text that it was read from but its parts.
func (in *Interp) apart(l *location) {
	for _, p := range []*string{&l.scheme, &l.user, &l.pass, &l.host, &l.port, &l.path, &l.query, &l.frag} {
		in.charge(16 + len(*p))
		*p = strings.Clone(*p)
	}
}

// parseURL reads a URL, which may stand in relation to another.
func (in *Interp) parseURL(s string, base *location) *location {
	in.sized(3 * len(s))
	in.charge(40 * (strings.Count(s, "/") + strings.Count(s, "\\") + strings.Count(s, "."))) // the parts of its path and of its host
	s = strings.Trim(s, "\x00\x01\x02\x03\x04\x05\x06\x07\b\t\n\v\f\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	s = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
	l := &location{}
	rest := s
	if i := strings.IndexByte(s, ':'); i > 0 && digit(s[0]) >= 10 && digit(s[0]) < 36 && strings.Trim(strings.ToLower(s[:i]), "abcdefghijklmnopqrstuvwxyz0123456789+-.") == "" {
		l.scheme, rest = strings.ToLower(s[:i]), s[i+1:]
	} else if base == nil {
		return nil
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		l.frag, rest = "#"+escapeURL(rest[i+1:], "\"<>`"), rest[:i]
		if l.frag == "#" {
			l.frag = ""
		}
	}
	query := false
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		query = true
		l.query, rest = "?"+escapeURL(rest[i+1:], "\"<>'"), rest[:i]
		if l.query == "?" {
			l.query = ""
		}
	}
	_, special := schemes[l.scheme]
	if l.scheme == "" {
		_, special = schemes[base.scheme]
	}
	if special {
		rest = strings.ReplaceAll(rest, "\\", "/")
	}
	relative := l.scheme == "" || base != nil && l.scheme == base.scheme && special && !strings.HasPrefix(rest, "/")
	switch {
	case strings.HasPrefix(rest, "//") || special && l.scheme != "" && !relative:
		if l.scheme == "" {
			l.scheme = base.scheme
		}
		l.slashes = true
		rest = strings.TrimLeft(rest, "/")
		if l.scheme == "file" {
			l.path = "/" + rest
			if strings.HasPrefix(s, "file://") && !strings.HasPrefix(s, "file:///") {
				l.host, l.path, _ = strings.Cut(rest, "/")
				l.path = "/" + l.path
			}
			break
		}
		at := strings.IndexByte(rest, '/')
		if at < 0 {
			at = len(rest)
		}
		host := rest[:at]
		l.path = rest[at:]
		if i := strings.LastIndexByte(host, '@'); i >= 0 {
			l.user, l.pass, _ = strings.Cut(host[:i], ":")
			l.user, l.pass = escapeURL(l.user, "\"#<>?`{}/:;=@[\\]^|"), escapeURL(l.pass, "\"#<>?`{}/:;=@[\\]^|")
			host = host[i+1:]
		}
		if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.HasSuffix(host, "]") {
			l.port = host[i+1:]
			if n, err := strconv.ParseUint(l.port, 10, 16); err == nil {
				l.port = strconv.FormatUint(n, 10)
			} else if l.port != "" {
				return nil
			}
			host = host[:i]
		}
		if l.port == schemes[l.scheme] {
			l.port = ""
		}
		if l.host = host; special {
			var ok bool
			if l.host, ok = hostOf(host); !ok {
				return nil
			}
		}
	case !relative:
		l.path = escapeURL(rest, "\"<>`")
		return l
	default:
		if base == nil {
			return nil
		}
		b := *base
		l.scheme, l.user, l.pass, l.host, l.port, l.slashes = b.scheme, b.user, b.pass, b.host, b.port, b.slashes
		switch {
		case rest == "":
			if l.path = b.path; !query {
				l.query = b.query
			}
		case rest[0] == '/':
			l.path = rest
		default:
			l.path = b.path[:strings.LastIndexByte(b.path, '/')+1] + rest
		}
	}
	l.path = dots(escapeURL(l.path, "\"#<>?`{}^"), special)
	return l
}

func dots(p string, special bool) string {
	if p == "" {
		if special {
			return "/"
		}
		return ""
	}
	var out []string
	l := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, s := range l {
		switch t := strings.ReplaceAll(strings.ToLower(s), "%2e", "."); t {
		case ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, s)
			continue
		}
		if i == len(l)-1 {
			out = append(out, "")
		}
	}
	return "/" + strings.Join(out, "/")
}

func hostOf(h string) (string, bool) {
	if h == "" {
		return "", false
	}
	if h[0] == '[' {
		a, err := netip.ParseAddr(strings.Trim(h, "[]"))
		return "[" + a.String() + "]", err == nil && a.Is6()
	}
	if strings.Contains(h, "%") {
		return h, false
	}
	if !isASCII(h) {
		if len(h) > 1024 { // it takes a long time for a long one, and there is none
			return "", false
		}
		x, err := idna.Lookup.ToASCII(h)
		if err != nil {
			return "", false
		}
		h = x
	}
	h = strings.ToLower(h)
	if strings.ContainsAny(h, " #/<>?@[\\]^|:") {
		return "", false
	}
	// A name that ends in a number is an address, in one of its old forms.
	parts := strings.Split(strings.TrimSuffix(h, "."), ".")
	last := parts[len(parts)-1]
	if last == "" || strings.Trim(last, "0123456789") != "" && !strings.HasPrefix(last, "0x") {
		return h, true
	}
	if len(parts) > 4 {
		return "", false
	}
	var v uint64
	for i, s := range parts {
		base := 10
		if strings.HasPrefix(s, "0x") {
			s, base = s[2:], 16
		} else if len(s) > 1 && s[0] == '0' {
			base = 8
		}
		n, err := strconv.ParseUint(s, base, 32)
		if err != nil {
			return "", false
		}
		if i == len(parts)-1 {
			if n >= 1<<(8*(5-len(parts))) {
				return "", false
			}
			v |= n
		} else if n > 255 {
			return "", false
		} else {
			v |= n << (8 * (3 - i))
		}
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String(), true
}

func (in *Interp) urls() {
	proto := in.proto(in.p.object, "Object")
	self := func(this any) *location {
		if o, ok := this.(*Object); ok {
			if l, ok := o.in.(*location); ok {
				return l
			}
		}
		panic(in.typeError("Value of \"this\" must be of type URL"))
	}
	read := func(a []any) *location {
		var base *location
		if arg(a, 1) != nil {
			if base = in.parseURL(in.str(a[1]), nil); base == nil {
				return nil
			}
		}
		return in.parseURL(in.str(arg(a, 0)), base)
	}
	c := in.class("URL", 1, proto, func(a []any, _ *Object) any {
		if len(a) == 0 {
			panic(in.coded(in.p.typeError, "ERR_MISSING_ARGS", "The \"url\" argument must be specified"))
		}
		l := read(a)
		if l == nil {
			e := in.coded(in.p.typeError, "ERR_INVALID_URL", "Invalid URL")
			o := e.v.(*Object)
			if s, ok := in.get(o, k("stack")).(string); ok {
				if in.major() != "18" {
					o.put(k("stack"), strings.Replace(s, " [ERR_INVALID_URL]", "", 1), fHid)
				}
			}
			if o.put(k("input"), in.str(a[0]), fAll); arg(a, 1) != nil {
				o.put(k("base"), in.str(a[1]), fAll)
			}
			panic(e)
		}
		in.apart(l)
		o := in.object()
		o.proto, o.in = proto, l
		return o
	}, nil)
	in.methods(c, "Function", m{"canParse", 1, func(_ any, a []any) any { return read(a) != nil }})
	part := func(name string, get func(l *location) string, set func(l *location, s string)) {
		in.access(proto, k(name), in.func_("get "+name, 0, func(this any, _ []any) any { return get(self(this)) }), 'g', fEnum|fConf)
		if set != nil {
			in.access(proto, k(name), in.func_("set "+name, 1, func(this any, a []any) any {
				s := in.str(arg(a, 0))
				in.sized(3 * len(s))
				set(self(this), s)
				in.apart(self(this))
				return nil
			}), 's', fEnum|fConf)
		}
	}
	mark := func(s, m string) string {
		if s = strings.TrimPrefix(s, m); s == "" {
			return ""
		}
		return m + escapeURL(s, "\"<>'")
	}
	part("href", (*location).String, func(l *location, s string) {
		x := in.parseURL(s, nil)
		if x == nil {
			panic(in.coded(in.p.typeError, "ERR_INVALID_URL", "Invalid URL"))
		}
		*l = *x
	})
	part("origin", (*location).origin, nil)
	part("protocol", func(l *location) string { return l.scheme + ":" }, func(l *location, s string) { l.scheme, _, _ = strings.Cut(s, ":") })
	part("username", func(l *location) string { return l.user }, func(l *location, s string) { l.user = escapeURL(s, "/:@?#") })
	part("password", func(l *location) string { return l.pass }, func(l *location, s string) { l.pass = escapeURL(s, "/:@?#") })
	part("host", (*location).hostPort, func(l *location, s string) { l.host, l.port, _ = strings.Cut(s, ":") })
	part("hostname", (*location).hostname, func(l *location, s string) {
		if h, ok := hostOf(s); ok {
			l.host = h
		}
	})
	part("port", func(l *location) string { return l.port }, func(l *location, s string) {
		if l.port = s; s == schemes[l.scheme] {
			l.port = ""
		}
	})
	part("pathname", func(l *location) string { return l.path }, func(l *location, s string) {
		if !strings.HasPrefix(s, "/") {
			s = "/" + s
		}
		l.path = dots(escapeURL(s, "\"#<>?`{}"), true)
	})
	part("search", func(l *location) string { return l.query }, func(l *location, s string) { l.query = mark(s, "?") })
	in.access(proto, k("searchParams"), in.func_("get searchParams", 0, func(this any, _ []any) any {
		q := key{s: "params", y: private}
		if v := in.get(this, q); v != nil {
			return v
		}
		c := in.get(in.global, k("URLSearchParams")).(*Object)
		v := in.construct(c, []any{self(this).query, this}, c)
		this.(*Object).put(q, v, fHid)
		return v
	}), 'g', fEnum|fConf)
	part("hash", func(l *location) string { return l.frag }, func(l *location, s string) { l.frag = mark(s, "#") })
	text := func(this any, _ []any) any { return self(this).String() }
	in.methods(proto, "URL", m{"toString", 0, text}, m{"toJSON", 0, text})
	proto.put(key{y: in.p.custom}, in.func_("[nodejs.util.inspect.custom]", 2, func(this any, a []any) any {
		if d, ok := arg(a, 0).(float64); ok && d < 0 {
			return this
		}
		// An object of a class of the same name with the parts as they are.
		o := in.object()
		o.proto = &Object{class: "Object"}
		o.proto.put(kConstructor, in.func_("URL", 0, nil), fHid)
		for _, s := range []string{"href", "origin", "protocol", "username", "password", "host", "hostname", "port", "pathname", "search", "searchParams", "hash"} {
			o.put(k(s), in.get(this, k(s)), fAll)
		}
		return o
	}), fHid)
}
