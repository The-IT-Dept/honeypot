package js

import (
	_ "embed"
	"strconv"
	"strings"
	"sync"
)

// places are where the functions of node itself are, for a trace. Those of this package are elsewhere.
var places = map[string]string{
	"process.exit": "process.exit node:internal/process/per_thread:193:13",
}

// snippets are the lines that node shows of itself for errors that it throws later than it makes them.
var snippets = map[string]string{
	"node:events:497": "      throw er; // Unhandled 'error' event\n      ^", "node:events:508": "    throw err; // Unhandled 'error' event\n    ^",
	"node:internal/modules/package_json_reader:314": "  throw new ERR_MODULE_NOT_FOUND(packageName, fileURLToPath(base), null);\n        ^",
	"node:internal/modules/esm/resolve:274":         "    throw new ERR_MODULE_NOT_FOUND(\n          ^",
	"node:internal/modules/cjs/loader:1386":         "  throw err;\n  ^",
	"node:internal/modules/cjs/loader:1137":         "  throw err;\n  ^",
	"node:internal/errors:496":                      "    ErrorCaptureStackTrace(err);\n    ^",
	"node:events:495":                               "      throw er; // Unhandled 'error' event\n      ^", "node:events:506": "    throw err; // Unhandled 'error' event\n    ^",
}

// placesText says for functions of node's own modules, and for each code of an error that comes out of them, what a trace
// has of node above the place in the program, in 22.21.1 and in 18.19.1; and which lines of its own node shows when nobody
// catches it. The first part is those lines, the second the functions with the numbers of their lines.
//
//go:embed places.txt
var placesText string

type inside struct {
	frames [2]string // with ";" between them
	shown  [2]int    // -1 if none
}

type insides struct {
	of    map[string]inside // by the function and the code, with a tab between
	any   map[string]inside // by the function alone, for codes that are not listed
	shown [][2]string       // place and lines
	by    map[string]int    // the same by the frames
}

var nodeInside = sync.OnceValue(func() *insides {
	t := &insides{of: map[string]inside{}, any: map[string]inside{}, by: map[string]int{}}
	number := func(s string) int {
		n, err := strconv.Atoi(s)
		if err != nil {
			return -1
		}
		return n
	}
	for l := range strings.Lines(placesText) {
		f := strings.Split(strings.TrimSuffix(l, "\n"), "\t")
		if len(f) == 2 {
			t.shown = append(t.shown, [2]string{f[0], strings.ReplaceAll(f[1], `\n`, "\n")})
		}
		if len(f) != 6 {
			continue
		}
		x := inside{[2]string{f[2], f[3]}, [2]int{number(f[4]), number(f[5])}}
		t.of[f[0]+"\t"+f[1]] = x
		if _, ok := t.any[f[0]]; !ok || f[1] == "" {
			t.any[f[0]] = x
		}
		for i := range 2 {
			if x.shown[i] >= 0 {
				t.by[x.frames[i]] = x.shown[i]
				t.by[alone(x.frames[i])] = x.shown[i]
			}
		}
	}
	return t
})

// in18 are the places of frames in 18.19.1, by those of 22.21.1; "" is one that is not there.
var in18 = map[string]string{
	"emitErrorNT (node:internal/streams/destroy:170:8)":                           "emitErrorNT (node:internal/streams/destroy:151:8)",
	"emitErrorCloseNT (node:internal/streams/destroy:129:3)":                      "emitErrorCloseNT (node:internal/streams/destroy:116:3)",
	"process.processTicksAndRejections (node:internal/process/task_queues:90:21)": "process.processTicksAndRejections (node:internal/process/task_queues:82:21)",
	"process.processTicksAndRejections (node:internal/process/task_queues:105:5)": "process.processTicksAndRejections (node:internal/process/task_queues:95:5)",
	"emitErrorEvent (node:_http_client:107:11)":                                   "", "genericNodeError (node:internal/errors:983:15)": "", "wrappedFn (node:internal/errors:537:14)": "",
	"Socket.socketErrorListener (node:_http_client:574:5)": "Socket.socketErrorListener (node:_http_client:501:9)",
	"Socket.emit (node:events:519:28)":                     "Socket.emit (node:events:517:28)", "Socket.emit (node:events:531:35)": "Socket.emit (node:events:529:35)",
	"ChildProcess.emit (node:events:519:28)": "ChildProcess.emit (node:events:517:28)", "TLSSocket.emit (node:events:519:28)": "TLSSocket.emit (node:events:517:28)",
	"emitErrorNT (node:net:1976:8)":                                    "emitErrorNT (node:net:1844:8)",
	"ChildProcess._handle.onexit (node:internal/child_process:291:12)": "ChildProcess._handle.onexit (node:internal/child_process:290:12)",
	"ChildProcess._handle.onexit (node:internal/child_process:285:19)": "ChildProcess._handle.onexit (node:internal/child_process:284:19)",
	"onErrorNT (node:internal/child_process:483:16)":                   "onErrorNT (node:internal/child_process:477:16)",
	"ChildProcess.exithandler (node:child_process:417:12)":             "ChildProcess.exithandler (node:child_process:422:12)",
	"maybeClose (node:internal/child_process:1101:16)":                 "maybeClose (node:internal/child_process:1098:16)",
	"Socket.<anonymous> (node:internal/child_process:456:11)":          "Socket.<anonymous> (node:internal/child_process:450:11)",
	"Pipe.<anonymous> (node:net:346:12)":                               "Pipe.<anonymous> (node:net:350:12)",
	"TLSSocket.onConnectSecure (node:_tls_wrap:1679:34)":               "TLSSocket.onConnectSecure (node:_tls_wrap:1659:34)",
	"TLSSocket._finishInit (node:_tls_wrap:1078:8)":                    "TLSSocket._finishInit (node:_tls_wrap:1070:8)",
	"ssl.onhandshakedone (node:_tls_wrap:864:12)":                      "ssl.onhandshakedone (node:_tls_wrap:856:12)",
	"Socket.socketOnEnd (node:_http_client:542:25)":                    "connResetException (node:internal/errors:720:14)\n    at Socket.socketOnEnd (node:_http_client:525:23)",
	"endReadableNT (node:internal/streams/readable:1698:12)":           "endReadableNT (node:internal/streams/readable:1400:12)",
	"Zlib.zlibOnError [as onerror] (node:zlib:190:17)":                 "Zlib.zlibOnError [as onerror] (node:zlib:189:17)",
	"processChunkSync (node:zlib:429:12)":                              "processChunkSync (node:zlib:457:12)", "zlibBufferSync (node:zlib:179:12)": "zlibBufferSync (node:zlib:178:12)",
	"makeNetworkError (node:internal/deps/undici/undici:9467:35)":        "makeNetworkError (node:internal/deps/undici/undici:5002:35)",
	"mainFetch (node:internal/deps/undici/undici:10693:20)":              "mainFetch (node:internal/deps/undici/undici:9708:20)",
	"fetching (node:internal/deps/undici/undici:10679:7)":                "fetching (node:internal/deps/undici/undici:9694:7)",
	"fetch (node:internal/deps/undici/undici:10548:20)":                  "fetch (node:internal/deps/undici/undici:9558:20)",
	"fetch (node:internal/deps/undici/undici:14898:10)":                  "Object.fetch (node:internal/deps/undici/undici:11729:18)",
	"fetch (node:internal/bootstrap/web/exposed-window-or-worker:75:12)": "fetch (node:internal/process/pre_execution:281:25)",
	"node:internal/deps/undici/undici:14900:13":                          "Object.fetch (node:internal/deps/undici/undici:11731:11)",
}

// alone are frames whose last, the function that the program called, was called without the module that it is of.
func alone(frames string) string {
	i := strings.LastIndexByte(frames, ';') + 1
	return frames[:i] + strings.TrimPrefix(frames[i:], "Object.")
}

// aged is a trace of 22 with the places that this version of node has.
func (in *Interp) aged(s string) string {
	if in.major() != "18" || len(s) > 1<<14 { // a program may have written it
		return s
	}
	l := strings.Split(s, "\n")
	out := l[:0]
	for _, s := range l {
		at, ok := strings.CutPrefix(strings.TrimLeft(s, " "), "at ")
		if !ok {
			out = append(out, s)
			continue
		}
		switch old, ok := in18[at]; {
		case !ok:
			out = append(out, s)
		case old != "":
			out = append(out, "    at "+old)
		}
	}
	return strings.Join(out, "\n")
}

// marker stands in a trace for a function of ours, until it is known which code the error gets.
const marker = "\n    at \x00"

// over calls f with what node has on the stack below it, in 22 and in 18, in place of what we have.
func (in *Interp) over(young, old string, f, this any, a []any) any {
	fr, nats, below := in.f, in.nats, in.below
	defer func() { in.f, in.nats, in.below = fr, nats, below }()
	if in.major() == "18" {
		young = old
	}
	in.f, in.nats, in.below = nil, nil, strings.Split(young, ";")
	return in.call(f, this, a...)
}

// markOf is the marker of a function of lib that the program called.
func (in *Interp) markOf(f *frame) string {
	if f.sc == nil {
		return ""
	}
	name := f.c.name
	if name == "" && f.lex != nil && f.lex.fn != nil { // one of many that were made in a loop
		name = f.lex.fn.in.(*fn).name
	}
	n := strings.TrimPrefix(f.c.src.file, prelude+"/") + "/" + name
	if f.c.name == "readFileSync" && in.major() != "18" && len(f.sc.v) > 1 {
		how := f.sc.v[1]
		if o, ok := how.(*Object); ok {
			how = in.get(o, k("encoding"))
		}
		if s, _ := how.(string); s == "utf8" || s == "utf-8" {
			n += " utf8"
		}
	}
	if _, ok := nodeInside().any[n]; !ok {
		return ""
	}
	if strings.HasPrefix(n, "events/") {
		if o, ok := f.this.(*Object); ok {
			if n += "\x01" + in.className(o); f.c.name == "emit" {
				if l, _ := in.get(o, k("_events")).(*Object); l != nil {
					if l, _ := in.get(l, in.key(f.sc.v[0])).(*Object); l != nil && len(l.arr) > 1 {
						n += "\x01"
					}
				}
			}
		}
	}
	if nullish(f.this) { // it was taken out of its module, and is called by its name alone
		n += "\x02"
	}
	return "\x00" + n
}

// placed puts what node has of its own in the place of the markers.
func (in *Interp) placed(s string, o *Object) string {
	if !strings.Contains(s, marker) {
		return s
	}
	code := ""
	if i := o.find(k("code")); i >= 0 {
		code, _ = o.props[i].v.(string)
	}
	v := 0
	if in.major() == "18" {
		v = 1
	}
	b := in.build()
	for i, l := range strings.Split(s, "\n    at ") {
		name, ok := strings.CutPrefix(l, "\x00")
		if !ok {
			if i > 0 {
				b.WriteString("\n    at ")
			}
			b.WriteString(l)
			continue
		}
		name, plain, native := strings.Cut(name, "\t") // of a function that is not in lib, with how it shows else
		name, bare := strings.CutSuffix(name, "\x02")
		name, class, _ := strings.Cut(name, "\x01")
		class, many := strings.CutSuffix(class, "\x01")
		x, ok := nodeInside().of[name+"\t"+code]
		if !ok && !native {
			x, ok = nodeInside().any[name]
		}
		if ok && x.frames[v] != "" {
			if plain = x.frames[v]; bare {
				plain = alone(plain)
			}
			plain = strings.ReplaceAll(plain, ";", "\n    at ")
			if class != "" {
				plain = strings.Replace(plain, "EventEmitter.", class+".", 1)
			}
			if many {
				plain = strings.NewReplacer("events:519:", "events:531:", "events:517:", "events:529:").Replace(plain)
			}
		}
		if plain != "" {
			b.WriteString("\n    at " + plain)
		}
	}
	l := strings.Split(b.String(), "\n    at ")
	return strings.Join(l[:min(len(l), max(10, in.traces)+1)], "\n    at ")
}

// shownOf is what node shows of its own source for an error with this trace, or nil.
func (in *Interp) shownOf(stack string) *source {
	_, st, _ := strings.Cut(stack, "\n    at ")
	l := strings.SplitN(st, "\n    at ", 20)
	n := 0
	for n < len(l) && strings.Contains(l[n], "node:") {
		n++
	}
	for ; n > 0; n-- {
		if i, ok := nodeInside().by[strings.Join(l[:n], ";")]; ok {
			x := nodeInside().shown[i]
			return &source{file: x[0], text: x[1], raw: true}
		}
	}
	return nil
}

// snippet is a source that shows lines of node's own.
func (in *Interp) snippet(at string) *source {
	s, ok := snippets[at]
	if !ok {
		return nil
	}
	if later := map[string]string{"node:events:508": "node:events:510", "node:events:506": "node:events:508"}[at]; later != "" {
		at = later // it is thrown two lines below where it is made
	}
	return &source{file: at, text: s, raw: true}
}
