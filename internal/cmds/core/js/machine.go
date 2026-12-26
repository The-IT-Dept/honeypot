package js

import (
	"cmp"
	"math"
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

// versions are those of the parts of node, as process.versions has them.
var versions = map[string]string{
	"22": "acorn 8.15.0 ada 2.9.2 amaro 1.1.4 ares 1.34.5 brotli 1.1.0 cjs_module_lexer 2.1.0 cldr 47.0 icu 77.1 llhttp 9.3.0 modules 127 napi 10 nbytes 0.1.1 ncrypto 0.0.1 nghttp2 1.64.0 openssl 3.5.4 simdjson 3.13.0 simdutf 6.4.2 sqlite 3.50.4 tz 2025b undici 6.22.0 unicode 16.0 uv 1.51.0 uvwasi 0.0.23 v8 12.4.254.21-node.33 zlib 1.3.1-470d3a2 zstd 1.5.7",
	"18": "acorn 8.10.0 ada 2.7.2 ares 1.27.0 base64 0.5.1 brotli 1.1.0 cjs_module_lexer 1.2.2 cldr 44.0 icu 74.2 llhttp 6.1.0 modules 108 napi 9 nghttp2 1.59.0 openssl 3.0.13 simdutf 3.2.18 tz 2024a undici 5.26.4 unicode 15.1 uv 1.48.0 uvwasi 0.0.19 v8 10.2.154.26-node.28 zlib 1.3",
}

const execPath = "/usr/bin/node"

// process makes the object of that name.
func (in *Interp) process() {
	o := in.object()
	in.proc = o
	in.p.all = append(in.p.all, o)
	proto := in.proto(in.p.object, "Object")
	proto.put(kConstructor, in.func_("process", 0, nil), fHid)
	o.proto = proto
	o.put(key{y: in.p.tag}, "process", fConf)
	in.global.put(k("process"), o, fHid)
	pick := func(k string) string { return versions[k] }
	list := in.object()
	list.put(k("node"), strings.TrimPrefix(in.Node, "v"), fEnum)
	f := strings.Fields(cmp.Or(pick(in.major()), pick("22")))
	for i := 0; i+1 < len(f); i += 2 {
		list.put(k(f[i]), f[i+1], fEnum)
	}
	o.put(k("version"), in.Node, fEnum)
	o.put(k("versions"), list, fEnum)
	o.put(k("arch"), "x64", fEnum)
	o.put(k("platform"), "linux", fEnum)
	rel := in.object()
	rel.put(k("name"), "node", fAll)
	rel.put(k("lts"), map[string]string{"18": "Hydrogen", "20": "Iron", "22": "Jod", "24": "Krypton"}[in.major()], fAll)
	url := "https://nodejs.org/download/release/" + in.Node + "/node-" + in.Node
	rel.put(k("sourceUrl"), url+".tar.gz", fAll)
	rel.put(k("headersUrl"), url+"-headers.tar.gz", fAll)
	o.put(k("release"), rel, fEnum)
	argv := in.array([]any{execPath})
	if in.script != "[eval]" && in.script != "[stdin]" {
		in.append(argv, in.script)
	}
	for _, a := range in.argv {
		in.append(argv, a)
	}
	o.put(k("argv"), argv, fAll)
	o.put(k("execArgv"), in.strings(in.Flags), fAll)
	env := in.object()
	in.env = env
	for _, s := range in.Sh.Environ() {
		if n, v, ok := strings.Cut(s, "="); ok {
			in.charge(len(s) + 64)
			env.put(k(n), clean(v), fAll)
		}
	}
	o.put(k("env"), env, fAll)
	o.put(k("title"), "node", fAll)
	o.put(k("pid"), float64(in.Sh.PID), fEnum)
	o.put(k("ppid"), float64(in.os.Parent()), fEnum)
	o.put(k("execPath"), execPath, fAll)
	o.put(k("argv0"), "node", fAll)
	o.put(k("debugPort"), 9229.0, fAll)
	o.put(k("exitCode"), nil, fAll)
	feat := in.object()
	have := "inspector -debug uv ipv6 tls_alpn tls_sni tls_ocsp tls"
	if in.major() != "18" {
		have += " -openssl_is_boringssl"
	}
	for _, s := range strings.Fields(have) {
		s, no := strings.CutPrefix(s, "-")
		feat.put(k(s), !no, fEnum)
	}
	late := map[string]any{"cached_builtins": true}
	if in.major() != "18" {
		late["require_module"], late["typescript"] = true, "strip"
		if in.minor() < 18 {
			late["typescript"] = false
		}
	}
	for _, s := range []string{"cached_builtins", "require_module", "typescript"} {
		if v, ok := late[s]; ok {
			in.access(feat, k(s), in.func_("get", 0, func(any, []any) any { return v }), 'g', fEnum|fConf)
		}
	}
	o.put(k("features"), feat, fAll)
	id := func(n func() int) func(any, []any) any {
		return func(any, []any) any { return float64(n()) }
	}
	u := in.Sh.User
	memory := func() *Object {
		m := in.object()
		used := float64(3_600_000 + in.used)
		m.put(k("rss"), 46_000_000+float64(in.used), fAll)
		m.put(k("heapTotal"), float64((int64(used)+2_000_000)>>18<<18), fAll)
		m.put(k("heapUsed"), used, fAll)
		m.put(k("external"), 1_282_175.0, fAll)
		m.put(k("arrayBuffers"), 10_515.0, fAll)
		return m
	}
	in.methods(o, "process",
		m{"cwd", 0, func(any, []any) any { return in.os.Getcwd() }},
		m{"chdir", 1, func(_ any, a []any) any {
			s := in.str(arg(a, 0))
			if err := in.os.Chdir(s); err != nil {
				e := in.errno(err, "chdir", in.os.Getcwd(), s)
				panic(e)
			}
			return nil
		}},
		m{"exit", 1, func(_ any, a []any) any {
			if arg(a, 0) != nil {
				o.put(k("exitCode"), a[0], fAll)
			}
			in.leave(in.status())
			panic(exits{in.status()})
		}},
		m{"reallyExit", 1, func(_ any, a []any) any { panic(exits{in.int(arg(a, 0), 0) & 255}) }},
		m{"abort", 0, func(any, []any) any {
			in.flush()
			in.print(2, "Aborted (core dumped)\n")
			panic(exits{134})
		}},
		m{"kill", 2, func(_ any, a []any) any {
			if n := in.num(arg(a, 0)); n != float64(int32(max(min(n, 1<<31-1), -1<<31))) { // it says no before it asks the kernel
				panic(in.argType(`"pid"`, "of type number", arg(a, 0)))
			}
			sig := in.signalOf(arg(a, 1))
			in.flush()
			if err := in.os.Kill(in.int(arg(a, 0), 0), sig); err != nil {
				code, _ := nameOf(unix.Number(err))
				e := in.newError(in.p.err, "kill "+code)
				e.put(k("errno"), float64(-unix.Number(err)), fAll)
				e.put(k("code"), code, fAll)
				e.put(k("syscall"), "kill", fAll)
				panic(thrown{e})
			}
			return true
		}},
		m{"nextTick", 1, func(_ any, a []any) any {
			f := in.callback(arg(a, 0))
			if len(in.ticksNext) > maxJobs {
				panic(outOfMemory{})
			}
			in.charge(80 + 16*len(a))
			in.ticksNext = append(in.ticksNext, job{f: f, a: append([]any{}, a[1:]...), around: in.around})
			return nil
		}},
		m{"uptime", 0, func(any, []any) any { return float64(in.clock().Microseconds())/1e6 + 0.03 }},
		m{"memoryUsage", 0, func(any, []any) any { return memory() }},
		m{"cpuUsage", 1, func(any, []any) any {
			c := in.object()
			c.put(k("user"), float64(24_000+in.clock().Microseconds()/3), fAll)
			c.put(k("system"), float64(9_000+in.clock().Microseconds()/40), fAll)
			return c
		}},
		m{"resourceUsage", 0, func(any, []any) any {
			c := in.object()
			c.put(k("userCPUTime"), float64(24_000+in.clock().Microseconds()/3), fAll)
			c.put(k("systemCPUTime"), 9_000.0, fAll)
			c.put(k("maxRSS"), 46_592.0, fAll)
			return c
		}},
		m{"constrainedMemory", 0, func(any, []any) any { return float64(in.meminfo("MemTotal:")) }},
		m{"availableMemory", 0, func(any, []any) any { return float64(in.meminfo("MemAvailable:")) }},
		m{"hrtime", 1, func(_ any, a []any) any {
			t := in.Up()
			s, n := int64(t/time.Second), int64(t%time.Second)
			l, ok := arg(a, 0).(*Object)
			if arg(a, 0) != nil && (!ok || !l.isArray()) {
				panic(in.argType(`"time"`, "an instance of Array", a[0]))
			}
			if ok && l.isArray() && len(l.arr) == 2 {
				if s, n = s-int64(in.num(l.arr[0])), n-int64(in.num(l.arr[1])); n < 0 {
					s, n = s-1, n+1e9
				}
			}
			return in.array([]any{float64(s), float64(n)})
		}},
		m{"umask", 1, func(_ any, a []any) any {
			was := in.os.Umask(0)
			in.os.Umask(was)
			if v := arg(a, 0); v != nil {
				n := in.int(v, 0)
				if s, ok := v.(string); ok {
					x, err := strconv.ParseInt(s, 8, 32)
					if err != nil {
						panic(in.coded(in.p.typeError, "ERR_INVALID_ARG_VALUE", "The argument 'mask' must be a 32-bit unsigned integer or an octal string. Received "+in.inspect(v, 0)))
					}
					n = int(x)
				}
				in.os.Umask(unix.FileMode(int64(n & 0o777)))
			}
			return float64(unix.ModeBits(was) & 0o777)
		}},
		m{"getuid", 0, id(func() int { return u.UID })}, m{"geteuid", 0, id(func() int { return u.UID })},
		m{"getgid", 0, id(func() int { return u.GID })}, m{"getegid", 0, id(func() int { return u.GID })},
		m{"getgroups", 0, func(any, []any) any { return in.array([]any{float64(u.GID)}) }},
		m{"setuid", 1, func(_ any, a []any) any {
			if err := in.os.SetUser(in.int(arg(a, 0), -1), -1); err != nil {
				panic(in.errno(err, "setuid", "", ""))
			}
			return nil
		}},
		m{"setgid", 1, func(any, []any) any { return nil }},
		m{"emitWarning", 1, func(_ any, a []any) any {
			class, msg := "Warning", ""
			if e, ok := arg(a, 0).(*Object); kind(arg(a, 0)) != "string" && (!ok || e.class != "Error") {
				panic(in.argType(`"warning"`, "of type string or an instance of Error", arg(a, 0)))
			}
			if e, ok := arg(a, 0).(*Object); ok && e.class == "Error" {
				class, msg = in.str(in.get(e, k("name"))), in.str(in.get(e, k("message")))
			} else {
				msg = in.str(arg(a, 0))
			}
			if s, ok := arg(a, 1).(string); ok {
				class = s
			} else if t, ok := arg(a, 1).(*Object); ok && in.get(t, k("type")) != nil {
				class = in.str(in.get(t, k("type")))
			}
			in.warn(class, msg)
			return nil
		}},
		m{"binding", 1, func(_ any, a []any) any {
			panic(in.coded(in.p.err, "ERR_INVALID_MODULE", "No such binding: "+in.str(arg(a, 0))))
		}},
		m{"getBuiltinModule", 1, func(_ any, a []any) any {
			s := in.str(arg(a, 0))
			if n := strings.TrimPrefix(s, "node:"); in.known(n, n != s) {
				return in.require(n)
			}
			return nil
		}},
		m{"dlopen", 2, func(_ any, a []any) any {
			s := in.str(arg(a, 1))
			in.unknown("addon " + path.Base(s))
			panic(in.coded(in.p.err, "ERR_DLOPEN_FAILED", s+": cannot open shared object file: No such file or directory"))
		}},
		m{"loadEnvFile", 1, func(_ any, a []any) any {
			f := ".env"
			if arg(a, 0) != nil {
				f = in.str(a[0])
			}
			b, err := in.os.FS().ReadFile(in.os.Path(f))
			if err != nil {
				panic(in.errno(err, "open", f, ""))
			}
			in.sized(len(b))
			vars, _ := in.call(in.get(in.require("util"), k("parseEnv")), nil, clean(string(b))).(*Object)
			if vars != nil {
				for _, p := range vars.props {
					if env.find(p.k) < 0 {
						in.set(env, p.k, p.v)
					}
				}
			}
			return nil
		}},
	)
	hr := in.get(o, k("hrtime")).(*Object)
	in.methods(hr, "", m{"bigint", 0, func(any, []any) any { x, _ := in.bigOf(strconv.FormatInt(int64(in.Up()), 10)); return x }})
	mem := in.get(o, k("memoryUsage")).(*Object)
	in.methods(mem, "", m{"rss", 0, func(any, []any) any { return in.get(memory(), k("rss")) }})
	for i := range o.props { // people list them
		if o.props[i].k.y == nil {
			o.props[i].f |= fEnum
		}
	}
	// What an EventEmitter has comes with the first use of it.
	for _, s := range strings.Fields("on once off emit addListener removeListener removeAllListeners prependListener prependOnceListener listeners listenerCount eventNames setMaxListeners getMaxListeners rawListeners") {
		in.methods(proto, "", m{s, 2, func(this any, a []any) any {
			ee := in.require("events").(*Object)
			if proto.proto == in.p.object {
				up := in.get(ee, k("prototype")).(*Object)
				for _, s := range proto.props {
					if s.k != kConstructor {
						defer proto.drop1(s.k)
					}
				}
				proto.proto = up
			}
			return in.call(in.get(proto.proto, k(s)), this, a...)
		}})
	}
	for i, s := range []string{"stdin", "stdout", "stderr"} {
		in.lazy(o, s, func() any { return in.call(in.get(in.require("tty"), k("_std")), nil, float64(i)) })
	}
	in.lazy(o, "config", func() any {
		c, _ := in.parseJSON(`{"target_defaults":{"cflags":[],"default_configuration":"Release","defines":[],"include_dirs":[],"libraries":[]},"variables":{"host_arch":"x64","napi_build_version":"10","node_builtin_shareable_builtins":[],"node_install_npm":true,"node_prefix":"/usr","node_shared":false,"node_shared_openssl":false,"node_use_openssl":true,"openssl_is_fips":false,"target_arch":"x64","v8_enable_i18n_support":1}}`, "").(*Object)
		return c
	})
	in.lazy(o, "report", func() any { return in.object() })
	in.lazy(o, "mainModule", in.mainValue)
	in.lazy(o, "assert", func() any { return in.require("assert") })
}

// meminfo is a number of /proc/meminfo, in bytes.
func (in *Interp) meminfo(name string) int64 {
	b, _ := in.os.FS().ReadFile("/proc/meminfo")
	for l := range strings.Lines(string(b)) {
		if f := strings.Fields(l); len(f) > 1 && f[0] == name {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			return n << 10
		}
	}
	return 0
}

// machine is what the modules os, vm and sqlite have from this package.
func (in *Interp) machine(o *Object) {
	in.methods(o, "-",
		m{"hostname", 0, func(any, []any) any { return in.Hostname }},
		m{"release", 0, func(any, []any) any { return in.Release }},
		m{"osVersion", 0, func(any, []any) any { return in.Version }},
		m{"osUptime", 0, func(any, []any) any { return float64(int64(in.Up()/(10*time.Millisecond))) / 100 }},
		m{"mem", 0, func(any, []any) any {
			return in.array([]any{float64(in.meminfo("MemTotal:")), float64(in.meminfo("MemAvailable:"))})
		}},
		m{"load", 0, func(any, []any) any {
			b, _ := in.os.FS().ReadFile("/proc/loadavg")
			r := in.array(nil)
			for i, s := range strings.Fields(string(b)) {
				if i < 3 {
					n, _ := strconv.ParseFloat(s, 64)
					in.append(r, n)
				}
			}
			return r
		}},
		m{"cpus", 0, func(any, []any) any {
			b, _ := in.os.FS().ReadFile("/proc/cpuinfo")
			model, mhz := "unknown", 0.0
			for l := range strings.Lines(string(b)) {
				key, v, _ := strings.Cut(l, ":")
				if key, v = strings.TrimSpace(key), strings.TrimSpace(v); key == "model name" {
					model = v
				} else if key == "cpu MHz" {
					mhz, _ = strconv.ParseFloat(v, 64)
				} else if key == "" {
					break
				}
			}
			b, _ = in.os.FS().ReadFile("/proc/stat")
			r := in.array(nil)
			in.hold(r)
			for l := range strings.Lines(string(b)) {
				f := strings.Fields(l)
				if len(f) < 7 || !strings.HasPrefix(f[0], "cpu") || f[0] == "cpu" || len(r.arr) > 1024 {
					continue
				}
				c, t := in.object(), in.object()
				c.put(k("model"), model, fAll)
				c.put(k("speed"), math.Floor(mhz), fAll)
				for _, x := range []struct {
					n string
					i int
				}{{"user", 1}, {"nice", 2}, {"sys", 3}, {"idle", 4}, {"irq", 6}} {
					n, _ := strconv.ParseFloat(f[x.i], 64)
					t.put(k(x.n), n*10, fAll)
				}
				c.put(k("times"), t, fAll)
				in.append(r, c)
			}
			in.release(1)
			return r
		}},
		m{"user", 0, func(any, []any) any {
			u := in.Sh.User
			r := in.object()
			r.proto = nil
			r.put(k("uid"), float64(u.UID), fAll)
			r.put(k("gid"), float64(u.GID), fAll)
			r.put(k("username"), u.Name, fAll)
			r.put(k("homedir"), u.Home, fAll)
			r.put(k("shell"), u.Shell, fAll)
			return r
		}},
		m{"interfaces", 0, func(any, []any) any {
			r := in.object()
			in.hold(r)
			l, _ := in.os.FS().ReadDir("/sys/class/net")
			names := []string{"lo"}
			for _, i := range l {
				if i.Name != "lo" && len(names) < 256 {
					names = append(names, i.Name)
				}
			}
			for _, n := range names {
				x := in.os.Interface(n)
				var all []any
				for _, p := range x.Addrs {
					a := in.object()
					a.put(k("address"), p.Addr().String(), fAll)
					mask := netip.PrefixFrom(p.Addr(), p.Bits())
					fam := "IPv6"
					if p.Addr().Is4() {
						fam = "IPv4"
					}
					a.put(k("netmask"), maskOf(mask), fAll)
					a.put(k("family"), fam, fAll)
					a.put(k("mac"), macOf(x.MAC), fAll)
					a.put(k("internal"), p.Addr().IsLoopback(), fAll)
					a.put(k("cidr"), mask.String(), fAll)
					if fam == "IPv6" {
						a.put(k("scopeid"), 0.0, fAll)
					}
					in.charge(800)
					all = append(all, a)
				}
				if len(all) > 0 {
					r.put(k(n), in.array(all), fAll)
				}
			}
			in.release(1)
			return r
		}},
		m{"evaluate", 2, func(_ any, a []any) any {
			f, _ := arg(a, 1).(string)
			defer in.within(arg(a, 2))()
			return in.evaluate(in.str(arg(a, 0)), f)
		}},
		m{"evaluateIn", 3, func(_ any, a []any) any { // vm.runInContext
			defer in.within(arg(a, 3))()
			box, ok := arg(a, 1).(*Object)
			if !ok {
				box = in.object()
			}
			g := in.global
			c := in.object()
			c.class = "global"
			for _, p := range g.props { // the language is there, node is not
				switch p.k.s {
				case "process", "require", "module", "exports", "__filename", "__dirname", "fetch", "setTimeout", "setInterval", "setImmediate", "clearTimeout", "clearInterval", "clearImmediate", "Buffer", "crypto", "performance", "URL", "structuredClone", "queueMicrotask", "console":
					continue
				}
				if p.f&fEnum == 0 && p.f&fAcc == 0 {
					in.charge(80)
					c.add(p)
				}
			}
			for _, q := range in.keys(box, false, false) {
				in.charge(80)
				c.put(q, in.get(box, q), fAll)
			}
			c.put(k("globalThis"), c, fHid)
			in.global = c
			in.hold(g)
			defer func() {
				in.global = g
				in.release(1)
				for i := range c.props {
					if p := &c.props[i]; p.f&fEnum != 0 {
						in.set(box, p.k, p.v)
					}
				}
			}()
			f, _ := arg(a, 2).(string)
			return in.evaluate(in.str(arg(a, 0)), f)
		}},
		m{"sql", 1, func(_ any, a []any) any {
			if in.SQL == nil {
				in.unknown("node:sqlite")
				return `{"error":"unable to open database file","code":14}`
			}
			in.flush()
			s := in.SQL(in.os.Ctx, in.str(arg(a, 0)))
			if in.os.Ctx.Err() != nil {
				panic(gone{130})
			}
			in.sized(len(s))
			return s
		}},
		m{"isatty", 1, func(_ any, a []any) any { return in.os.Isatty(in.int(arg(a, 0), -1)) }},
		m{"window", 1, func(_ any, a []any) any {
			c, r, ok := in.os.Window(in.int(arg(a, 0), 1), false, 0, 0)
			if !ok {
				return null
			}
			return in.array([]any{float64(c), float64(r)})
		}},
		m{"kindOfFd", 1, func(_ any, a []any) any {
			fd := in.int(arg(a, 0), -1)
			if in.os.Isatty(fd) {
				return "tty"
			}
			i, err := in.os.Stat(fd)
			switch {
			case err != nil:
				return "none"
			case i.Mode.IsRegular():
				return "file"
			}
			return "pipe"
		}},
	)
}

func macOf(b []byte) string {
	if len(b) == 0 {
		return "00:00:00:00:00:00"
	}
	return net.HardwareAddr(b).String()
}

func maskOf(p netip.Prefix) string {
	b := p.Addr().AsSlice()
	for i := range b {
		n := max(0, min(8, p.Bits()-8*i))
		b[i] = byte(0xff << (8 - n)) //nolint:gosec // cut to a byte
	}
	a, _ := netip.AddrFromSlice(b)
	return a.String()
}

// within gives what runs next so many milliseconds, until done is called.
func (in *Interp) within(ms any) (done func()) {
	f, ok := ms.(float64)
	if !ok || f < 1 {
		return func() {}
	}
	was := in.until
	in.until, in.lateBy = in.Now().Add(time.Duration(min(f, 1e9))*time.Millisecond), number(f)
	return func() { in.until = was }
}
