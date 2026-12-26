package miner

import (
	"math"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/jsonsize"
)

func lower(s string) string { return strings.ToLower(s) }

const (
	maxPools  = 16
	maxField  = 400     // bytes of a wallet and the like
	maxConfig = 1 << 20 // of a file with settings
)

func short(s string) string { return s[:min(len(s), maxField)] }

// setting is an option with what was given for it, by the name that it has here.
type setting struct{ key, value string }

// The names of the settings.
const (
	kAlgo     = "algo"
	kCoin     = "coin"
	kURL      = "url"
	kUser     = "user"
	kPass     = "pass"
	kWorker   = "worker"
	kUserPass = "userpass"
	kProxy    = "proxy"
	kLog      = "log"
	kLogs     = "logs" // it writes a log, of a name of its own unless that is given too
	kConfig   = "config"
	kProfile  = "profile"
	kThreads  = "threads"
	kHint     = "hint"
	kTLS      = "tls"
	kDevices  = "devices"
	kAPI      = "api"
	kAPIHost  = "api-host"
	kAPIPort  = "api-port"
	kToken    = "token"
	kBack     = "back"
	kNoCPU    = "no-cpu"
	kNoGPU    = "no-gpu"
	kPrint    = "print"
	kDonate   = "donate"
	kNoColour = "no-colour"
	kRig      = "rig"
	kRigID    = "rig-id"
	kDaemon   = "daemon"
	kHelp     = "help"
	kDryRun   = "dry-run"
	kVersion  = "version"
	kNothing  = "-"
)

// switches are the options that take no value.
const switches = " tls back no-cpu no-gpu no-colour daemon dry-run help version logs - "

// options are those of the programs whose options may be given in any way: by their names, with what they are here.
var options = map[string]map[string]string{
	SRBMiner: {"--algorithm": kAlgo, "--algorithm-gpu": kAlgo, "--algorithm-cpu": kAlgo, "--pool": kURL, "--wallet": kUser, "--worker": kWorker, "--password": kPass, "--tls": "tls=", "--proxy": kProxy, "--log-file": kLog, "--disable-cpu": kNoCPU, "--disable-gpu": kNoGPU, "--gpu-id": kDevices, "--cpu-threads": kThreads, "--api-enable": kAPI + "-",
		"--api-port": kAPIPort, "--api-rig-name": kRig, "--help": kHelp, "--version": kVersion, "--background": kNothing},
	LolMiner: {"-a": kAlgo, "--algo": kAlgo, "-c": kCoin, "--coin": kCoin, "-p": kURL, "--pool": kURL, "-u": kUser, "--user": kUser, "--pass": kPass, "--worker": kWorker, "--tls": "tls=", "--devices": kDevices, "--socks5": kProxy, "--apiport": kAPIPort, "--apihost": kAPIHost, "--shortstats": kNothing + "=", "--longstats": kPrint,
		"--log": kLogs, "--logfile": kLog, "--config": kConfig, "--json": kConfig, "--profile": kProfile, "-h": kHelp, "--help": kHelp, "-v": kVersion, "--version": kVersion, "--nocolor": kNoColour},
	TRex: {"-a": kAlgo, "--algo": kAlgo, "--coin": kCoin, "-o": kURL, "--url": kURL, "-u": kUser, "--user": kUser, "-p": kPass, "--pass": kPass, "-w": kWorker, "--worker": kWorker, "-d": kDevices, "--devices": kDevices, "--proxy": kProxy, "-l": kLog, "--log-path": kLog, "-c": kConfig, "--config": kConfig, "--api-bind-http": "bind",
		"--gpu-report-interval": kNothing + "=", "--no-color": kNoColour, "-h": kHelp, "--help": kHelp, "--version": kVersion},
	Rigel: {"-a": kAlgo, "--algorithm": kAlgo, "--a1": kAlgo, "--coin": kCoin, "-o": kURL, "--url": kURL, "-u": kUser, "--username": kUser, "-p": kPass, "--password": kPass, "-w": kWorker, "--worker": kWorker, "-d": kDevices, "--devices": kDevices, "--proxy": kProxy, "-l": kLog, "--log-file": kLog, "--api-bind": "bind",
		"--stats-interval": kPrint, "--no-tui": kNothing, "--no-colour": kNoColour, "--no-color": kNoColour, "-h": kHelp, "--help": kHelp, "-V": kVersion, "--version": kVersion},
	GMiner:   {"-a": kAlgo, "--algo": kAlgo, "-s": kURL, "--server": kURL, "-n": "port", "--port": "port", "-u": kUser, "--user": kUser, "-p": kPass, "--pass": kPass, "--worker": kWorker, "--ssl": "tls=", "--proxy": kProxy, "-d": kDevices, "--devices": kDevices, "-l": kLog, "--logfile": kLog, "--api": kNothing + "="},
	NBMiner:  {"-a": kAlgo, "--algo": kAlgo, "-o": kURL, "--url": kURL, "-u": kUser, "--user": kUser, "-p": kPass, "--password": kPass, "-d": kDevices, "--devices": kDevices, "--proxy": kProxy, "--log-file": kLog, "-c": kConfig, "--config": kConfig},
	BzMiner:  {"-a": kAlgo, "-p": kURL, "-w": kUser, "-r": kWorker, "--pool_password": kPass, "-c": kConfig, "-o": kLog, "--http_enabled": kNothing + "="},
	WildRig:  {"-a": kAlgo, "--algo": kAlgo, "-o": kURL, "--url": kURL, "-u": kUser, "--user": kUser, "-p": kPass, "--pass": kPass, "-w": kWorker, "--worker": kWorker, "--proxy": kProxy, "-l": kLog, "--log-file": kLog, "-c": kConfig, "-d": kDevices, "--opencl-devices": kDevices},
	OneZero:  {"-a": kAlgo, "--algo": kAlgo, "-o": kURL, "--pool": kURL, "-w": kUser, "--wallet": kUser, "--worker": kWorker, "-p": kPass, "--pass": kPass, "--proxy": kProxy, "-d": kDevices, "--devices": kDevices, "--log-file": kLog},
	CPUMiner: {"-a": kAlgo, "--algo": kAlgo, "-o": kURL, "--url": kURL, "-u": kUser, "--user": kUser, "-p": kPass, "--pass": kPass, "-O": kUserPass, "--userpass": kUserPass, "-x": kProxy, "--proxy": kProxy, "-t": kThreads, "--threads": kThreads, "-c": kConfig, "--config": kConfig, "-B": kBack, "--background": kBack, "-h": kHelp, "--help": kHelp, "-V": kVersion, "--version": kVersion},
}

// read takes in the command line and the file that it names.
func (r *Run) read(args []string) {
	if r.Program == XMRig {
		r.readXMRig(args)
		return
	}
	l := settings(options[r.Program], args[min(1, len(args)):])
	if r.Program == SRBMiner {
		l = apart(l)
	}
	var file, profile string
	for _, s := range l {
		switch s.key {
		case kConfig:
			file = s.value
		case kProfile:
			profile = s.value
		}
	}
	if file != "" {
		l = append(r.configured(file, profile), l...)
	}
	r.set(l)
}

// apart has what SRBMiner-MULTI is told of several algorithms at once, with ";" between, one after the other.
func apart(l []setting) (out []setting) {
	for _, s := range l {
		for v := range strings.SplitSeq(s.value, ";") {
			if len(out) < 256 {
				out = append(out, setting{s.key, v})
			}
		}
	}
	return out
}

// settings are the options of a command line. An option may have its value behind it or after "=".
func settings(names map[string]string, args []string) (l []setting) {
	for i := 0; i < len(args) && len(l) < 256; i++ {
		name, v, eq := strings.Cut(args[i], "=")
		key, ok := names[name]
		if !ok && !eq || !strings.HasPrefix(name, "-") {
			if !ok && strings.HasPrefix(name, "-") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++ // somebody else's value is none of these
			}
			continue
		}
		if !ok {
			continue
		}
		if !eq && !strings.Contains(switches, " "+key+" ") && key != kAPI+"-" {
			if i+1 == len(args) {
				break
			}
			i++
			v = args[i]
		}
		l = append(l, setting{strings.TrimSuffix(key, "="), short(v)})
	}
	return l
}

// set makes the order out of the settings. Each URL begins another pool, and what is given again is that of the next.
func (r *Run) set(l []setting) {
	var pools []Pool
	seen := map[string]int{}
	at := func(key string) *Pool {
		n := seen[key]
		seen[key]++
		for len(pools) <= n && len(pools) < maxPools {
			pools = append(pools, Pool{})
		}
		return &pools[min(n, len(pools)-1)]
	}
	logs, port, host := false, 0, "0.0.0.0"
	for _, s := range l {
		v := strings.TrimSpace(s.value)
		n, _ := strconv.Atoi(v)
		switch s.key {
		case kAlgo:
			at(kAlgo).Algo = v
		case kCoin:
			at(kCoin).Coin = v
		case kURL:
			at(kURL).URL = v
		case kUser:
			at(kUser).User = v
		case kPass:
			at(kPass).Pass = v
		case kUserPass:
			p := at(kUser)
			p.User, p.Pass, _ = strings.Cut(v, ":")
		case kWorker:
			at(kWorker).Worker = v
		case kRigID:
			at(kRigID).Rig = v
		case kProxy:
			at(kProxy).Proxy = v
		case kTLS:
			at(kTLS).TLS = v == "" || v == "true" || v == "1" || v == "on"
		case "port":
			at("port").Port = n
		case kDaemon:
			at(kDaemon).Solo = true
		case kLog:
			r.Log, logs = v, true
		case kLogs:
			logs = true
		case kThreads:
			r.Threads = max(0, min(n, 1<<16))
		case kHint:
			r.Hint = n
		case kDevices:
			r.Devices = nil
			for _, d := range strings.FieldsFunc(v, func(c rune) bool { return c < '0' || c > '9' }) {
				if i, err := strconv.Atoi(d); err == nil && len(r.Devices) < 64 {
					r.Devices = append(r.Devices, i)
				}
			}
		case kAPI + "-":
			port = pick(port == 0, 21550, port)
		case kAPIPort:
			port = n
		case kAPIHost:
			host = v
		case "bind":
			r.API = binding(v)
		case kToken:
			r.Token = v
		case kBack:
			r.Back = true
		case kNoCPU:
			r.NoCPU = true
		case kNoGPU:
			r.NoGPU = true
		case kPrint:
			r.Every = time.Duration(max(0, min(n, 86400))) * time.Second
		case kDonate:
			r.Donate = max(0, min(n, 100))
		case kNoColour:
			r.NoColour = true
		case kRig:
			r.Rig = v
		case kHelp:
			r.help = true
		case kVersion:
			r.version = true
		case kDryRun:
			r.dry = true
		}
	}
	if port > 0 && port < 1<<16 {
		a, err := netip.ParseAddr(host)
		if err != nil {
			a = netip.IPv4Unspecified()
		}
		r.API = netip.AddrPortFrom(a, uint16(port))
	}
	r.Pools = nil
	for i, p := range pools {
		if p.URL == "" {
			continue
		}
		if p.Algo == "" && pools[0].Algo != "" {
			p.Algo = pools[0].Algo
		}
		if p.User == "" && i > 0 {
			p.User, p.Pass = pools[0].User, pools[0].Pass
		}
		if p.settle(); p.Host != "" {
			r.Pools = append(r.Pools, p)
		}
	}
	if len(pools) > 0 {
		r.Algo = pools[0].Algo
		if len(r.Pools) == 0 && pools[0].User != "" {
			r.bad = "no pool"
		}
	}
	if logs && r.Log == "" {
		r.Log = r.Program + "_" + r.Start.UTC().Format("2006-01-02_15-04-05") + ".txt"
	}
}

// binding is where an API listens: a port, or an address with one.
func binding(v string) netip.AddrPort {
	if n, err := strconv.ParseUint(v, 10, 16); err == nil && n > 0 {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(n))
	}
	a, _ := netip.ParseAddrPort(v)
	if a.Port() == 0 {
		return netip.AddrPort{}
	}
	return a
}

// settle takes the URL of a pool apart, and tells the wallet from the worker.
func (p *Pool) settle() {
	s := p.URL
	for _, sep := range []string{",", "!"} { // more pools for when this one is gone
		s, _, _ = strings.Cut(s, sep)
	}
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
		if x := lower(scheme); strings.Contains(x, "ssl") || strings.Contains(x, "tls") || x == "stratums" || strings.HasSuffix(x, "s") && strings.Contains(x, "+") {
			p.TLS = true
		} else if strings.HasPrefix(x, "daemon") || strings.HasPrefix(x, "solo") {
			p.Solo = true
		}
	}
	if u, h, ok := cutLast(s, "@"); ok { // xmrig's old way, and lolMiner's
		if s = h; p.User == "" {
			p.User, _, _ = strings.Cut(u, ":")
		}
	}
	s, _, _ = strings.Cut(s, "/")
	host, port, ok := cutLast(s, ":")
	if !ok {
		host = s
	}
	if n, err := strconv.Atoi(port); err == nil && n > 0 && n < 1<<16 {
		p.Port = n
	} else if p.Port == 0 {
		p.Port = 3333
	}
	if p.Host = strings.Trim(host, "[]"); len(p.Host) > 253 || strings.ContainsFunc(p.Host, func(c rune) bool { return c <= ' ' || c > '~' }) {
		p.Host = ""
	}
	p.Wallet = p.User
	if u, err := url.QueryUnescape(p.User); err == nil && strings.Contains(p.User, "%") {
		p.Wallet = u
	}
	if w, k, ok := cutLast(p.Wallet, "."); ok && p.Worker == "" && len(k) < 65 {
		p.Wallet, p.Worker = w, k
	} else if w, k, ok := strings.Cut(p.Wallet, "/"); ok && p.Worker == "" {
		p.Wallet, p.Worker = w, k
	}
	if p.Worker == "" {
		p.Worker = p.Rig
	}
}

func cutLast(s, sep string) (before, after string, ok bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// find is the path of a file that the program names.
func (r *Run) find(name string) string {
	if strings.HasPrefix(name, "/") {
		return path.Clean(name)
	}
	return path.Join(r.host.Dir, name)
}

// file reads a file with settings.
func (r *Run) file(name string) []byte {
	if r.host.Read == nil {
		return nil
	}
	b, ok := r.host.Read(name)
	if !ok || len(b) > maxConfig {
		return nil
	}
	return b
}

// configured reads the settings of a file: JSON, or lines of "name = value" as lolMiner's.
func (r *Run) configured(name, profile string) (l []setting) {
	b := r.file(r.find(name))
	if b == nil {
		return nil
	}
	r.Config = r.find(name)
	names := options[r.Program]
	add := func(k string, v any) {
		key := names["--"+lower(strings.ReplaceAll(k, "_", "-"))]
		if key == "" {
			key = names[strings.TrimSpace(k)]
		}
		if s, ok := text(v); ok && key != "" && len(l) < 256 {
			l = append(l, setting{strings.TrimSuffix(key, "="), short(s)})
		}
	}
	var o map[string]any
	if jsonsize.Unmarshal(lax(b), &o) != nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(strings.TrimSpace(line), "#") {
				add(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
		return l
	}
	var each func(o map[string]any, deep int)
	each = func(o map[string]any, deep int) {
		for _, k := range inOrder(o) {
			switch v := o[k].(type) {
			case []any:
				for _, x := range v[:min(len(v), maxPools)] {
					if m, ok := x.(map[string]any); ok && deep < 3 {
						each(m, deep+1)
					} else {
						add(k, x)
					}
				}
			case map[string]any:
				if deep < 3 && (deep > 0 || profile == "" || k == profile || k == "DEFAULTS") {
					each(v, deep+1)
				}
			default:
				add(k, v)
			}
		}
	}
	each(o, 0)
	return l
}

// inOrder are the names in o: those that belong to a pool in the order that makes sense of them.
func inOrder(o map[string]any) (l []string) {
	for k := range o {
		l = append(l, k)
	}
	slices.Sort(l)
	return l
}

// text is a value of JSON as an option has it.
func text(v any) (string, bool) {
	switch v := v.(type) {
	case string:
		return v, true
	case bool:
		return strconv.FormatBool(v), true
	case float64:
		if v == math.Trunc(v) && math.Abs(v) < 1e15 {
			return strconv.FormatInt(int64(v), 10), true
		}
		return strconv.FormatFloat(v, 'g', -1, 64), true
	}
	return "", false
}

// lax takes comments and the commas before a closing bracket out of JSON, which the miners let pass.
func lax(b []byte) []byte {
	out := make([]byte, 0, len(b))
	in := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case in:
			out = append(out, c)
			if c == '\\' && i+1 < len(b) {
				i++
				out = append(out, b[i])
			} else if c == '"' {
				in = false
			}
		case c == '"':
			in = true
			out = append(out, c)
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for i < len(b) && b[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			for i += 2; i < len(b) && (b[i] != '/' || b[i-1] != '*'); i++ {
			}
		case c == ']' || c == '}':
			n := len(out)
			for n > 0 && strings.IndexByte(" \t\r\n", out[n-1]) >= 0 {
				n--
			}
			if n > 0 && out[n-1] == ',' {
				out = out[:n-1]
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}
