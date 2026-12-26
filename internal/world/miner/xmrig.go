package miner

import (
	_ "embed" // its help
	"encoding/json"
	"fmt"
	"math"
	"path"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The colours of xmrig, by the names in its source.
const (
	off    = "\x1b[0m"
	grey   = "\x1b[1;30m"
	red    = "\x1b[0;31m"
	redB   = "\x1b[1;31m"
	greenB = "\x1b[1;32m"
	yellow = "\x1b[0;33m"
	yelloB = "\x1b[1;33m"
	pinkB  = "\x1b[1;35m"
	cyan   = "\x1b[0;36m"
	cyanB  = "\x1b[1;36m"
	white  = "\x1b[1;37m"

	tagNet    = "\x1b[44;1m" + white + " net     " + off
	tagCPU    = "\x1b[46;1m" + white + " cpu     " + off
	tagMSR    = "\x1b[46;1m" + white + " msr     " + off
	tagMiner  = "\x1b[45;1m" + white + " miner   " + off
	tagSignal = "\x1b[43;1m" + white + " signal  " + off
	tagConfig = "\x1b[46;1m" + white + " config  " + off
	tagRx     = "\x1b[44m" + white + " randomx " + off + " "
)

// xmrigLong are its long options: which setting one is, and whether it takes a value.
var xmrigLong = func() map[string]setting {
	m := map[string]setting{}
	for _, s := range strings.Fields("api-worker-id api-id daemon-poll-interval daemon-job-timeout self-select daemon-zmq-port av cpu-affinity cpu-priority donate-over-proxy hugepage-size rotation retries retry-pause user-agent max-cpu-usage cpu-memory-pool cpu-argon2-impl argon2-impl data-dir title pause-on-active dns-ttl spend-secret-key bench benchmark verify token seed hash tls-fingerprint tls-cert tls-cert-key tls-dhparam tls-protocols tls-ciphers tls-ciphersuites tls-gen asm randomx-init randomx-mode opencl-devices opencl-platform opencl-loader cuda-loader cuda-devices cuda-bfactor-hint cuda-bsleep-hint health-print-time") {
		m[s] = setting{kNothing, "="}
	}
	for _, s := range strings.Fields("http-enabled http-no-restricted submit-to-origin keepalive nicehash no-huge-pages no-hugepages huge-pages-jit hugepages-jit syslog cpu-no-yield no-yield verbose no-title pause-on-battery ipv4 ipv6 stress submit randomx-no-numa randomx-1gb-pages 1gb-pages randomx-wrmsr wrmsr randomx-no-rdmsr no-rdmsr randomx-cache-qos cache-qos opencl opencl-no-cache print-platforms cuda no-nvml export-topology no-dmi") {
		m[s] = setting{kNothing, ""}
	}
	for k, v := range map[string]string{"algo": kAlgo, "coin": kCoin, "url": kURL, "user": kUser, "pass": kPass, "userpass": kUserPass, "rig-id": kRigID, "proxy": kProxy, "http-host": kAPIHost, "http-port": kAPIPort, "http-access-token": kToken, "config": kConfig, "donate-level": kDonate, "log-file": kLog, "print-time": kPrint, "threads": kThreads, "cpu-max-threads-hint": kHint} {
		m[k] = setting{v, "="}
	}
	for k, v := range map[string]string{"daemon": kDaemon, "background": kBack, "no-color": kNoColour, "no-cpu": kNoCPU, "tls": kTLS, "help": kHelp, "version": kVersion, "dry-run": kDryRun} {
		m[k] = setting{v, ""}
	}
	return m
}()

// xmrigShort are the short ones that take a value, and the others.
var xmrigShort = map[byte]string{'a': kAlgo, 'c': kConfig, 'p': kPass, 'x': kProxy, 'r': kNothing, 'R': kNothing, 's': kNothing, 't': kThreads, 'T': kNothing, 'o': kURL, 'u': kUser, 'O': kUserPass, 'v': kNothing, 'l': kLog}

// readXMRig reads its command line as getopt_long does, complaints and all.
func (r *Run) readXMRig(args []string) {
	var l []setting
	var bad strings.Builder
	name, rest := "xmrig", []string(nil)
	if len(args) > 0 {
		name, rest = args[0], args[1:]
	}
	file := ""
	put := func(key, v string) {
		if key == kConfig {
			file = v
		} else if len(l) < 256 && key != kNothing {
			l = append(l, setting{key, short(v)})
		}
	}
	for i := 0; i < len(rest) && i < 256; i++ {
		a := rest[i]
		switch {
		case a == "--":
			i = len(rest)
		case strings.HasPrefix(a, "--"):
			o, v, eq := strings.Cut(a[2:], "=")
			s, ok := xmrigLong[o]
			if !ok {
				s, ok = begins(o)
			}
			switch {
			case !ok:
				fmt.Fprintf(&bad, "%s: unrecognized option '--%s'\n", name, short(o))
				continue
			case s.value == "" && eq:
				fmt.Fprintf(&bad, "%s: option '--%s' doesn't allow an argument\n", name, o)
				continue
			case s.value != "" && !eq && i+1 == len(rest):
				fmt.Fprintf(&bad, "%s: option '--%s' requires an argument\n", name, o)
				continue
			case s.value != "" && !eq:
				i++
				v = rest[i]
			}
			put(s.key, v)
		case len(a) > 1 && a[0] == '-':
			for k := 1; k < len(a); k++ {
				key, takes := xmrigShort[a[k]]
				switch {
				case takes && k+1 < len(a):
					put(key, a[k+1:])
					k = len(a)
				case takes && i+1 < len(rest):
					i++
					put(key, rest[i])
				case takes:
					fmt.Fprintf(&bad, "%s: option requires an argument -- '%c'\n", name, a[k])
				case a[k] == 'B':
					put(kBack, "")
				case a[k] == 'V':
					put(kVersion, "")
				case a[k] == 'h':
					put(kHelp, "")
				case strings.IndexByte("kS46", a[k]) < 0:
					fmt.Fprintf(&bad, "%s: invalid option -- '%c'\n", name, a[k])
				}
			}
		}
	}
	r.set(l)
	if r.bad = bad.String(); r.help || r.version {
		return
	}
	if file != "" {
		r.jsonXMRig(r.find(file), l)
	}
	beside := path.Dir(r.host.Exe)
	home := "/root"
	if r.host.Env != nil {
		home = r.host.Env("HOME")
	}
	for _, f := range []string{path.Join(beside, "config.json"), path.Join(home, ".xmrig.json"), path.Join(home, ".config/xmrig.json")} {
		if len(r.Pools) > 0 {
			break
		}
		r.jsonXMRig(f, l)
	}
}

// begins finds the option that a name is the beginning of. That does if there is only one.
func begins(name string) (s setting, ok bool) {
	n := 0
	for k, x := range xmrigLong {
		if len(name) > 1 && strings.HasPrefix(k, name) {
			s = x
			n++
		}
	}
	return s, n == 1
}

// jsonXMRig reads a configuration of xmrig's. What the command line said besides holds.
func (r *Run) jsonXMRig(name string, given []setting) {
	b := r.file(name)
	if b == nil {
		return
	}
	var c struct {
		HTTP struct {
			Enabled bool
			Host    *string
			Port    int
			Token   *string `json:"access-token"`
		}
		API struct {
			Worker *string `json:"worker-id"`
		}
		Background bool
		Colors     *bool
		Log        *string `json:"log-file"`
		Print      *int    `json:"print-time"`
		Donate     *int    `json:"donate-level"`
		CPU        json.RawMessage
		Pools      []struct {
			Algo, Coin, URL, User, Pass, Socks5 *string
			Rig                                 any `json:"rig-id"`
			TLS, Daemon                         bool
			Enabled                             *bool
		}
	}
	if jsonsize.Unmarshal(lax(b), &c) != nil {
		return
	}
	var l []setting
	add := func(k string, v *string) {
		s := ""
		if v != nil {
			s = *v
		}
		l = append(l, setting{k, short(s)})
	}
	for _, p := range c.Pools[:min(len(c.Pools), maxPools)] {
		if p.URL == nil || p.Enabled != nil && !*p.Enabled {
			continue
		}
		rig, _ := text(p.Rig)
		tls := pick(p.TLS, "true", "false")
		for _, x := range []struct {
			k string
			v *string
		}{{kURL, p.URL}, {kUser, p.User}, {kPass, p.Pass}, {kAlgo, p.Algo}, {kCoin, p.Coin}, {kProxy, p.Socks5}, {kRigID, &rig}, {kTLS, &tls}} {
			add(x.k, x.v)
		}
	}
	for k, v := range map[string]*string{kLog: c.Log, kToken: c.HTTP.Token, kRig: c.API.Worker} {
		if v != nil {
			add(k, v)
		}
	}
	if c.HTTP.Enabled && c.HTTP.Port > 0 {
		add(kAPIHost, c.HTTP.Host)
		l = append(l, setting{kAPIPort, itoa(c.HTTP.Port)})
	}
	if c.Background {
		l = append(l, setting{kBack, ""})
	}
	if c.Print != nil {
		l = append(l, setting{kPrint, itoa(*c.Print)})
	}
	if c.Donate != nil {
		l = append(l, setting{kDonate, itoa(*c.Donate)})
	}
	if c.Colors != nil && !*c.Colors {
		l = append(l, setting{kNoColour, ""})
	}
	var cpu struct {
		Enabled *bool
		Hint    int `json:"max-threads-hint"`
		Rx      any
	}
	if json.Unmarshal(c.CPU, &cpu) == nil {
		if cpu.Enabled != nil && !*cpu.Enabled {
			l = append(l, setting{kNoCPU, ""})
		}
		switch rx := cpu.Rx.(type) {
		case []any: // the processor for each thread
			l = append(l, setting{kThreads, itoa(len(rx))})
		case float64:
			l = append(l, setting{kThreads, itoa(int(min(rx, 1e5)))})
		default:
			l = append(l, setting{kHint, itoa(cpu.Hint)})
		}
	}
	if own := len(r.Pools) > 0; own { // with -o as well, those of the file are not used
		pools, algo := r.Pools, r.Algo
		r.set(append(l, given...))
		r.Pools, r.Algo = pools, algo
	} else {
		var other []setting
		for _, s := range given {
			if s.key != kURL {
				other = append(other, s)
			}
		}
		r.set(append(other, l...))
	}
	r.Config = name
}

// built is when the releases were made.
var built = map[string]string{"6.21.3": "Apr 23 2024", "6.22.0": "Aug 11 2024", "6.22.1": "Oct 23 2024", "6.22.2": "Nov  3 2024", "6.22.3": "Jun  4 2025", "6.23.0": "Jun 16 2025", "6.24.0": "Jun 23 2025", "6.25.0": "Dec 23 2025", "6.26.0": "Mar 28 2026", "6.27.0": "Nov 23 2026"}

// buildOf is what a release was made with, and when. Older ones than those in built are said to be of the first of them.
func buildOf(version string) (gcc, uv, ssl, hwloc, date string) {
	if date = built[version]; date == "" {
		date = built["6.21.3"]
	}
	if version == newest[XMRig] {
		return "15.2.0", "1.52.1", "3.5.9", "2.15.0", date
	}
	return "13.2.1", "1.51.0", "3.0.16", "2.12.1", date
}

func (r *Run) xmrig() {
	m, info := r.host.Machine, world.CPUOf(r.host.Machine)
	gcc, uv, ssl, hwloc, date := buildOf(r.Version)
	switch {
	case r.help:
		r.Says = r.bad + xmrigUsage
		return
	case r.version:
		r.Says = r.bad + fmt.Sprintf("XMRig %s\n built on %s with GCC %s\n features: 64-bit AES\n\nlibuv/%s\nOpenSSL/%s\nhwloc/%s\n", r.Version, date, gcc, uv, ssl, hwloc)
		return
	case len(r.Pools) == 0:
		r.Says, r.Code = r.bad+r.stamp(0)+redB+"no valid configuration found, try https://xmrig.com/wizard"+off+"\n", 2
		return
	}
	p := r.Pools[0]
	threads := r.threads(m.CPUs)
	algo := lower(p.Algo)
	if algo == "" {
		algo = "rx/0"
	}
	if algo == "randomx" || algo == "rx" || algo == "monero" {
		algo = "rx/0"
	}
	rx := strings.HasPrefix(algo, "rx/")
	mine := !r.NoCPU && r.way.Trouble == Fine

	item := func(name string) string { return greenB + " * " + off + white + fmt.Sprintf("%-13s", name) + off }
	var b strings.Builder
	b.WriteString(r.bad)
	fmt.Fprintf(&b, "%s%sXMRig/%s%s%s gcc/%s%s%s (built for Linux%s%s x86-64,%s%s 64 bit)%s\n", item("ABOUT"), cyanB, r.Version, off, white, gcc, off, white, off, white, off, white, off)
	fmt.Fprintf(&b, "%s * %s%s%-13slibuv/%s OpenSSL/%s hwloc/%s%s\n", greenB, off, white, "LIBS", uv, ssl, hwloc, off)
	fmt.Fprintf(&b, "%s%s\n%s%sdisabled%s\n", item("HUGE PAGES"), pick(r.host.Root, greenB+"supported"+off, redB+"unavailable"+off), item("1GB PAGES"), yelloB, off)
	cores := info.CoresPerSocket * 2
	fmt.Fprintf(&b, "%s * %s%s%-13s%s (2)%s %s64-bit%s %sAES%s\n", greenB, off, white, "CPU", m.CPUModel, off, greenB, off, greenB, off)
	fmt.Fprintf(&b, "%s   %-13s%s%sL2:%s%s%.1f MB%s%s L3:%s%s%.1f MB%s%s %d%sC%s/%s%s%d%sT%s NUMA:%s%s2%s\n", white, "", off, grey, off, white, float64(2*cores), off, grey, off, white, float64(info.CacheKB)/512, off, cyanB, cores, off, grey, off, cyanB, m.CPUs, off, grey, off, cyanB, off)
	mem := telemetry.MemoryAt(m, r.Start)
	total, used := float64(mem.Total)/(1<<20), float64(mem.Total-mem.Available)/(1<<20)
	fmt.Fprintf(&b, "%s%s%.1f/%.1f%s%s GB%s%s (%.0f%%)%s\n", item("MEMORY"), cyanB, used, total, off, cyan, off, grey, used/total*100, off)
	if r.host.Root && !m.Serves() {
		fmt.Fprintf(&b, "%s%s%s%s - %s%s%s\n", item("MOTHERBOARD"), white, world.FirmwareOf(m).Vendor, off, white, world.BoardName(m), off)
	}
	fmt.Fprintf(&b, "%s%s%s%d%%%s\n", item("DONATE"), white, pick(r.Donate == 0, redB, ""), r.Donate, off)
	fmt.Fprintf(&b, "%s * %s%s%-13sauto:%sintel%s%s\n", greenB, off, white, "ASSEMBLY", greenB, off, off)
	for i, p := range r.Pools {
		what := " algo " + white + pick(p.Algo == "", "auto", lower(p.Algo)) + off
		if p.Coin != "" {
			what = " coin " + white + p.Coin + off
		}
		fmt.Fprintf(&b, "%s * %s%sPOOL #%-7d%s\x1b[1;%dm%s%s%s\n", greenB, off, white, i+1, off, pick(p.TLS, 32, 36), p.Addr(), off, what)
	}
	if r.host.Colour && !r.NoColour {
		key := func(k, rest string) string { return "\x1b[45;1m" + k + off + white + rest + off }
		fmt.Fprintf(&b, "%s * %s%sCOMMANDS     %s%s%s%s%sre%s\x1b[45m%ss%s%sults, %s%s\n", greenB, off, white, off, key("h", "ashrate, "), key("p", "ause, "), key("r", "esume, "), white, off, white, off, white, off, key("c", "onnection"))
	} else {
		b.WriteString(" * COMMANDS     'h' hashrate, 'p' pause, 'r' resume, 's' results, 'c' connection\n")
	}
	if r.dry {
		r.Says = b.String() + r.stamp(0) + tagConfig + " " + white + "OK" + off + "\n"
		return
	}
	r.once(0, b.String())

	to := white + p.Addr() + off
	log := func(at time.Duration, format string, a ...any) {
		r.once(at, r.stamp(at)+fmt.Sprintf(format, a...)+"\n")
	}
	trouble := func(what, why string) func(int, time.Duration) string {
		return func(_ int, at time.Duration) string {
			ip := pick(what == "DNS", "", r.way.Addr.String()+" ")
			return r.stamp(at) + tagNet + " \x1b[1;" + pick(p.TLS, "32", "36") + "m" + p.Addr() + off + " " + ip + red + what + " error: " + off + redB + "\"" + why + "\"" + off + "\n"
		}
	}
	r.last = func(at time.Duration, sig int) string {
		what := map[int]string{sigHUP: "SIGHUP", sigINT: "SIGINT", sigTERM: "SIGTERM"}[sig]
		if sig == sigINT && r.host.Colour { // it reads the keys of its terminal
			what = "Ctrl+C"
		}
		s := r.stamp(at) + tagSignal + " " + yellow + what + " received, exiting" + off + "\n"
		if r.Ready > 0 && at > r.Ready {
			s += r.stamp(at) + tagCPU + yellow + " stopped" + off + grey + fmt.Sprintf(" (%d ms)", 2+r.noise(aReply, -1, 9)) + off + "\n"
		}
		return s
	}
	defer r.colours()
	switch r.way.Trouble {
	case NoName:
		r.beats = append(r.beats, beat{first: 40 * time.Millisecond, every: 5 * time.Second, say: trouble("DNS", "unknown node or service")})
		return
	case Refused:
		r.beats = append(r.beats, beat{first: r.way.Trip, every: 5*time.Second + r.way.Trip, say: trouble("connect", "connection refused")})
		return
	case TimedOut:
		r.beats = append(r.beats, beat{first: 20 * time.Second, every: 25 * time.Second, say: trouble("connect", "operation canceled")})
		return
	}

	joined := 2*r.way.Trip + 60*time.Millisecond + time.Duration(r.noise(aStart, 1, 40))*time.Millisecond
	r.rate = float64(threads) * float64(405+r.noise(aRate, -1, 45)) * pick(r.host.Root, 1, 0.58) // without its pages and the registers it is that much slower
	if !rx {
		r.rate *= 0.2
	}
	shares := r.found(joined+8*time.Second, func(k int, at time.Duration) string {
		good, bad := r.shares(beat{first: joined + 8*time.Second, every: r.every, spread: r.every - time.Second, what: aShare}, -1, at)
		diff, unit := scaled(r.rate * r.every.Seconds())
		if r.refused(k) {
			return r.stamp(at) + tagCPU + " " + redB + "rejected" + off + fmt.Sprintf(" (%d/%d) diff ", good, bad) + white + diff + unit + off + " " + red + "\"Block expired\"" + off + " " + grey + fmt.Sprintf("(%d ms)", r.reply(k)) + off + "\n"
		}
		return r.stamp(at) + tagCPU + " " + greenB + "accepted" + off + fmt.Sprintf(" (%d/%d) diff ", good, bad) + white + diff + unit + off + " " + grey + fmt.Sprintf("(%d ms)", r.reply(k)) + off + "\n"
	})
	job := func(k int, at time.Duration) string {
		diff, unit := scaled(r.rate * r.every.Seconds())
		height := ""
		if algo == "rx/0" && (p.Coin == "" || lower(p.Coin) == "monero" || lower(p.Coin) == "xmr") {
			height = fmt.Sprintf(" height %s%d%s (%d tx)", white, heightAt(r.Start.Add(at)), off, 12+r.noise(aHeight, k, 90))
		}
		return r.stamp(at) + tagNet + " " + pinkB + "new job" + off + " from " + to + " diff " + white + diff + unit + off + " algo " + white + algo + off + height + "\n"
	}
	log(joined, "%s %suse pool %s%s%s:%d %s%s%s%s%s %s%s%s", tagNet, white, off, cyanB, p.Host, p.Port, off, greenB, pick(p.TLS, "TLSv1.3 ", ""), off, "", grey, r.way.Addr, off)
	r.once(joined, job(-1, joined))
	r.beats = append(r.beats, beat{first: joined + 25*time.Second, every: 47 * time.Second, spread: 40 * time.Second, what: aJob, say: job})
	if !mine {
		return
	}
	t := joined + 2*time.Millisecond
	pages, pageC := 100, greenB
	if !r.host.Root {
		pages, pageC = 0, redB
	}
	size := 2048
	if rx {
		log(t, "%s use %sargon2%s implementation \x1b[1;32mAVX-512F%s", tagCPU, white, off, off)
		ms := 9 + r.noise(aStart, 2, 30)
		if t += time.Duration(ms) * time.Millisecond; r.host.Root {
			log(t, "%s %sregister values for \"intel\" preset have been set successfully%s%s (%d ms)%s", tagMSR, greenB, off, grey, ms, off)
		} else {
			log(t, "%s %sFAILED TO APPLY MSR MOD, HASHRATE WILL BE LOW%s", tagMSR, redB, off)
		}
		log(t, "%s%sinit dataset%s algo %s%s (%s%s%d%s%s threads)%s%s seed %s...%s", tagRx, pinkB, off, white, algo, off, cyanB, m.CPUs, off, white, off, grey, m.Seed.Hex("miner/epoch/"+itoa(heightAt(r.Start)>>11), 16), off)
		ms = 310 + r.noise(aStart, 3, 400)
		t += time.Duration(ms) * time.Millisecond
		for i, mb := range []int{2080, 2080} {
			log(t, "%s%s#%d %s%sallocated%s%s %d MB%s huge pages %s%3d%%%s%s (%d ms)%s", tagRx, cyanB, i, off, greenB, off, cyanB, mb, off, pageC, pages, off, grey, ms-3+i, off)
		}
		log(t, "%s%s#0 %s%sallocated%s%s  256 MB%s huge pages %s%3d%%%s %s+JIT%s (%d ms)%s", tagRx, cyanB, off, greenB, off, cyanB, off, pageC, pages, off, greenB, off+grey, ms, off)
		log(t, "%s%s-- %s%sallocated%s%s 4416 MB%s huge pages %s%3d%% %d/2208%s%s (%d ms)%s", tagRx, cyanB, off, greenB, off, cyanB, off, pageC, pages, 2208*pages/100, off, grey, ms+1, off)
		ms = 1900 + r.noise(aStart, 4, 1500)
		t += time.Duration(ms) * time.Millisecond
		log(t, "%s%s#0 %s%sdataset ready%s%s (%d ms)%s", tagRx, cyanB, off, greenB, off, grey, ms, off)
		ms = 240 + r.noise(aStart, 5, 200)
		t += time.Duration(ms) * time.Millisecond
		log(t, "%s%s#1 %s%sdataset ready%s%s (%d ms)%s", tagRx, cyanB, off, greenB, off, grey, ms, off)
	}
	profile, _, _ := strings.Cut(algo, "/")
	log(t, "%s use profile \x1b[44m%s %s %s%s (%s%d%s%s threads)%s scratchpad %s%d KB%s", tagCPU, white, profile, off, white, cyanB, threads, off, white, off, cyanB, size, off)
	ms := 40 + r.noise(aStart, 6, 120)
	t += time.Duration(ms) * time.Millisecond
	log(t, "%s%s READY%s threads %s%d/%d (%d)%s huge pages %s%d%% %d/%d%s memory %s%d KB%s%s (%d ms)%s", tagCPU, greenB, off, cyanB, threads, threads, threads, off, pageC, pages, threads*pages/100, threads, off, cyanB, threads*size, off, grey, ms, off)
	r.Ready, r.Procs, r.RSS = t, threads, 2_441_216
	every := r.Every
	if every <= 0 {
		every = time.Minute
	}
	r.beats = append(r.beats, shares, beat{first: every, every: every, say: func(_ int, at time.Duration) string {
		v := r.speeds(at)
		return r.stamp(at) + tagMiner + " " + white + "speed" + off + " 10s/60s/15m " + cyanB + speed(v[0]) + off + cyan + " " + speed(v[1]) + " " + speed(v[2]) + " " + off + cyanB + "H/s" + off + " max " + cyanB + speed(v[3]) + " H/s" + off + "\n"
	}})
}

// speeds are what xmrig made in the last 10 seconds, minute and quarter of an hour, and at its best. One that it cannot
// say yet is not a number.
func (r *Run) speeds(at time.Duration) (v [4]float64) {
	up := at - r.Ready
	for i, d := range []time.Duration{10 * time.Second, time.Minute, 15 * time.Minute} {
		v[i] = math.NaN()
		if r.Ready > 0 && up >= d {
			v[i] = r.near(r.rate, []float64{0.011, 0.004, 0.001}[i], aRate+i<<8, int(at/d))
		}
	}
	v[3] = math.NaN()
	if r.Ready > 0 && up >= 10*time.Second {
		v[3] = r.rate * (1.004 + 0.008*(1-math.Exp(-up.Minutes()/20)))
		v[0] = min(v[0], v[3])
	}
	return v
}

func speed(f float64) string {
	switch {
	case math.IsNaN(f):
		return "n/a"
	case f < 100:
		return fixed(f, 2)
	}
	return fixed(f, 1)
}

// scaled is how xmrig shows a difficulty.
func scaled(f float64) (n, unit string) {
	d := int64(f)
	switch {
	case d >= 100_000_000_000:
		return fmt.Sprint(d / 1_000_000_000), "G"
	case d >= 100_000_000:
		return fmt.Sprint(d / 1_000_000), "M"
	case d >= 1_000_000:
		return fmt.Sprint(d / 1000), "K"
	}
	return fmt.Sprint(d), ""
}

// heightAt is about how long Monero's chain is.
func heightAt(t time.Time) int {
	return 3_309_000 + int(t.Sub(time.Date(2024, 12, 24, 0, 0, 0, 0, time.UTC)).Minutes()/2)
}

// stamp is how xmrig says when.
func (r *Run) stamp(at time.Duration) string {
	t := r.Start.Add(at).UTC()
	return t.Format("[2006-01-02 15:04:05") + grey + t.Format(".000") + off + "] "
}

//go:embed xmrig.txt
var xmrigUsage string
