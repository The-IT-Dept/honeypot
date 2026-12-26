// Package miner acts out the programs that mine: what their users expect to see of them, from their command lines and
// configurations. A program that a visitor brings is recognised by its bytes, its name and its arguments. Nothing of it
// is ever run or interpreted.
//
// All that one prints follows from when it was started and from a number of its own, so what is there at any time can be
// made when somebody looks, and one that nobody looks at costs nothing.
package miner

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The programs that are known. What the first five print is acted out. Of the others only the settings are read.
const (
	XMRig    = "XMRig"
	SRBMiner = "SRBMiner-MULTI"
	LolMiner = "lolMiner"
	TRex     = "T-Rex"
	Rigel    = "Rigel"
	GMiner   = "GMiner"
	NBMiner  = "NBMiner"
	BzMiner  = "BzMiner"
	WildRig  = "WildRig Multi"
	OneZero  = "OneZeroMiner"
	CPUMiner = "cpuminer"
)

// newest are the versions that are said when nothing tells which one it is.
var newest = map[string]string{XMRig: "6.27.0", SRBMiner: "4.0.0", LolMiner: "1.98a", TRex: "0.26.8", Rigel: "1.23.2"}

// Host is what a miner finds where it is started.
type Host struct {
	Machine *identity.Machine
	Cards   []int    // the GPUs that it is shown
	Free    []int    // MiB that each GPU of the machine has left
	Warm    [][2]int // how warm each GPU and its memory were, in degrees
	Exe     string   // its file, if that is another than Look is told
	Dir     string   // where it was started
	Root    bool
	Colour  bool // it prints on a terminal
	Now     time.Time
	Env     func(string) string
	Read    func(path string) ([]byte, bool)
	Reach   func(host string, port int) Way
}

// Way is how a miner gets to its pool, or what is wrong with it.
type Way struct {
	Addr    netip.Addr
	Trip    time.Duration
	Trouble Trouble
}

// Trouble is why a pool cannot be reached.
type Trouble int

// What can be wrong.
const (
	Fine Trouble = iota
	NoName
	Refused
	TimedOut
)

// Pool is where a miner works for whom.
type Pool struct {
	URL, Host        string // as it was given, and only the host
	Port             int
	User, Pass       string
	Wallet, Worker   string // the parts of User, or what was given apart
	Algo, Coin, Rig  string
	TLS              bool
	Proxy            string
	SelfSelect, Solo bool
}

// Addr is the host with the port.
func (p Pool) Addr() string { return p.Host + ":" + itoa(p.Port) }

// Order is what a miner was told to do.
type Order struct {
	Program, Version string
	Known            bool // the version is that of the file, not a guess
	Algo             string
	Pools            []Pool
	Config           string // the file that settings came from
	Log              string // the file that it writes too
	API              netip.AddrPort
	Token            string // that its API asks for
	Threads, Hint    int
	Devices          []int
	Back             bool // it goes into the background by itself
	NoCPU, NoGPU     bool
	Every            time.Duration // between its reports, if that was asked for
	NoColour         bool
	Donate           int
	Rig              string // its name for the API

	help, version bool
	dry           bool   // it only looks at its settings
	bad           string // what is wrong with the command line, as it says so
}

// Run is a miner that was started, or one that said something and ended.
type Run struct {
	Order
	Start time.Time
	Says  string // it said this and ended, with Code
	Code  int
	Mute  bool // what it prints is not known here
	Cards []Card
	Procs int           // the processors that it takes
	RSS   int64         // KiB
	Ready time.Duration // when it begins to compute, 0 if it never does
	Busy  time.Duration // when it begins to prepare for that on the GPUs

	host  Host
	seed  uint64
	rate  float64 // of one GPU, or of all processors
	unit  scale
	every time.Duration // between two shares
	way   Way
	head  []line
	beats []beat
	last  func(at time.Duration, sig int) string // what it says when a signal stops it

	weigh       sync.Once
	piece, keep time.Duration // what is thrown away of its text at a time, and how much of the last is there
}

// Card is what a miner has of a GPU. No is the number that CUDA gives it, among those that the program is shown.
type Card struct{ No, GPU, MiB, Load int }

// Ended reports whether the program has ended by itself.
func (r *Run) Ended() bool { return r.Says != "" || r.Code != 0 }

var (
	named = []struct {
		program string
		file    *regexp.Regexp
		inside  []string // what is in the file, whatever it is called
	}{
		{SRBMiner, regexp.MustCompile(`(?i)^srbminer`), []string{"SRBMiner-MULTI", "srbminer"}},
		{LolMiner, regexp.MustCompile(`(?i)^lolminer`), []string{"lolMiner"}},
		{TRex, regexp.MustCompile(`(?i)^t-?rex`), []string{"T-Rex NVIDIA GPU miner"}},
		{Rigel, regexp.MustCompile(`(?i)^rigel`), []string{"rigelminer"}},
		{GMiner, regexp.MustCompile(`(?i)^gminer`), []string{"GMiner"}},
		{NBMiner, regexp.MustCompile(`(?i)^nbminer`), []string{"NBMiner"}},
		{BzMiner, regexp.MustCompile(`(?i)^bzminer`), []string{"BzMiner"}},
		{WildRig, regexp.MustCompile(`(?i)^wildrig`), []string{"WildRig"}},
		{OneZero, regexp.MustCompile(`(?i)^onezerominer`), []string{"onezerominer"}},
		{CPUMiner, regexp.MustCompile(`(?i)^(cpuminer|minerd)`), []string{"cpuminer"}},
		{XMRig, regexp.MustCompile(`(?i)xmrig`), []string{"XMRig", "xmrig"}},
	}
	forXMRig = regexp.MustCompile(`(^| )(--donate-level|--randomx-|--cpu-max-threads-hint|--rig-id|--nicehash|--cpu-priority)|(^| )(-a|--algo)[ =](rx|cn|gr|ghostrider|argon2)\b`)
	versions = map[string]*regexp.Regexp{
		XMRig:    regexp.MustCompile(`(?i)xmrig[-_v]*(\d\.\d{1,2}\.\d{1,2})`),
		SRBMiner: regexp.MustCompile(`(?i)srbminer-(?:multi|custom)[-_]?(\d{1,2}-\d{1,2}-\d{1,2})`),
		LolMiner: regexp.MustCompile(`(?i)(?:lolminer[-_v]*|/)(1\.\d{2}[a-z]?)(?:[_/]|$)`),
		TRex:     regexp.MustCompile(`(?i)t-rex-(0\.\d{1,2}\.\d{1,2})`),
		Rigel:    regexp.MustCompile(`(?i)rigel-(1\.\d{1,2}\.\d{1,2})`),
	}
)

// Which says which miner a file is, or "". sure is false when only its bytes or its arguments say so, which is also what
// a program has that brings a miner with it.
func Which(file string, data []byte, args []string) (program string, sure bool) {
	base := path.Base(file)
	for _, x := range named {
		if x.file.MatchString(base) {
			return x.program, true
		}
	}
	for _, x := range named {
		for _, s := range x.inside {
			if bytes.Contains(data, []byte(s)) {
				return x.program, false
			}
		}
	}
	rest := args[min(1, len(args)):]
	has := func(l ...string) bool {
		return !slices.ContainsFunc(l, func(o string) bool {
			return !slices.ContainsFunc(rest, func(a string) bool { return a == o || strings.HasPrefix(a, o+"=") })
		})
	}
	switch {
	case forXMRig.MatchString(strings.Join(rest, " ")):
		return XMRig, false
	case has("--algorithm", "--pool", "--wallet"):
		return SRBMiner, false
	case has("--algo", "--pool", "--user"):
		return LolMiner, false
	}
	return "", false
}

// Look is the miner that file is, started with args, or nil when it is none that is known.
func Look(h Host, file string, data []byte, args []string) *Run {
	if h.Exe == "" {
		h.Exe = file
	}
	program, sure := Which(file, data, args)
	if program == "" && h.set(file, args) {
		program = XMRig
	}
	if program == "" || h.Machine == nil {
		return nil
	}
	r := &Run{Order: Order{Program: program, Donate: 1}, Start: h.Now, host: h}
	r.Version, r.Known = versionOf(program, h, data)
	r.read(args)
	if len(r.Pools) == 0 && !sure { // more likely something that brings a miner with it
		return nil
	}
	r.seed = binary.BigEndian.Uint64([]byte(h.Machine.Seed.Hex("miner/"+strings.Join(args, " ")+h.Now.String(), 16)))
	if len(r.Pools) > 0 {
		r.way = Way{Trip: 40 * time.Millisecond}
		if h.Reach != nil {
			r.way = h.Reach(r.Pools[0].Host, r.Pools[0].Port)
		}
	}
	r.play()
	r.host.Env, r.host.Read, r.host.Reach = nil, nil, nil // a log may be there for long, and with these the shell would be
	if !h.Colour || r.NoColour {
		r.Says = plain(r.Says)
	}
	return r
}

// set reports whether the program has a configuration of xmrig's, which few but it understand: a renamed copy that was
// packed has nothing else that shows what it is.
func (h Host) set(file string, args []string) bool {
	name := path.Join(path.Dir(file), "config.json")
	for i, a := range args[min(1, len(args)):] {
		if v, ok := strings.CutPrefix(a, "--config="); ok {
			name = v
		} else if (a == "-c" || a == "--config") && i+2 < len(args) {
			name = args[i+2]
		}
	}
	if !path.IsAbs(name) {
		name = path.Join(h.Dir, name)
	}
	if h.Read == nil {
		return false
	}
	b, ok := h.Read(name)
	return ok && len(b) <= maxConfig && bytes.Contains(b, []byte(`"pools"`)) && bytes.Contains(b, []byte(`"url"`)) && (bytes.Contains(b, []byte("donate-")) || bytes.Contains(b, []byte(`"cpu"`)) || bytes.Contains(b, []byte(`"randomx"`)))
}

// play prepares what the program does.
func (r *Run) play() {
	r.RSS = 21_760 // until it has something to compute
	switch r.Program {
	case XMRig:
		r.xmrig()
	case SRBMiner:
		r.srbminer()
	case LolMiner:
		r.lolminer()
	case TRex:
		r.trex()
	case Rigel:
		r.rigel()
	case CPUMiner:
		r.Mute, r.Procs, r.RSS = true, r.threads(r.host.Machine.CPUs), 14_336
	default:
		r.Mute, r.RSS = true, 412_000
		r.take()
	}
}

// versionOf reads the version of a miner out of its path or its bytes.
func versionOf(program string, h Host, data []byte) (v string, known bool) {
	re := versions[program]
	if re == nil {
		return "", false
	}
	exe := h.Exe
	if !strings.HasPrefix(exe, "/") {
		exe = path.Join(h.Dir, exe)
	}
	if m := re.FindStringSubmatch(exe[max(0, len(exe)-1024):]); m != nil {
		return strings.ReplaceAll(m[1], "-", "."), true
	}
	if program == XMRig {
		for at, n := 0, 0; n < 4096; n++ { // no library in it has reached a 6
			i := bytes.Index(data[at:], []byte("\x006."))
			if i < 0 {
				break
			}
			at += i + 1
			if s := data[at:min(at+9, len(data))]; numbered.Match(s) {
				v, _, _ := bytes.Cut(s, []byte{0})
				return string(v), true
			}
		}
	}
	return newest[program], false
}

var numbered = regexp.MustCompile(`^6\.\d{1,2}\.\d{1,2}\x00`)

// take has the program on its GPUs, with what its algorithm needs of them.
func (r *Run) take() {
	w := workOf(r.Algo)
	r.rate, r.unit = w.rate, w.unit
	if world.B300(r.host.Machine) {
		r.rate *= 1.04 // the clock is that much higher
	}
	for n, i := range r.host.Cards {
		if len(r.Devices) == 0 || slices.Contains(r.Devices, n) {
			r.Cards = append(r.Cards, Card{No: n, GPU: i, MiB: w.mib, Load: w.load})
		}
	}
}

// threads is how many processors it uses of those that it would use by itself.
func (r *Run) threads(all int) int {
	switch {
	case r.Threads > 0:
		return min(r.Threads, 4*r.host.Machine.CPUs)
	case r.Hint > 0 && r.Hint < 100:
		return max(1, all*r.Hint/100)
	}
	return max(1, all)
}

// noise is a number below n that depends on the run, on what and on k.
func (r *Run) noise(what, k, n int) int {
	x := r.seed + uint64(what)*0x9E3779B97F4A7C15 + uint64(k)*0xD1B54A32D192ED03 //nolint:gosec // it is mixed
	x = (x ^ x>>30) * 0xBF58476D1CE4E5B9
	x = (x ^ x>>27) * 0x94D049BB133111EB
	return int((x ^ x>>31) % uint64(n)) //nolint:gosec // the remainder fits an int
}

// near is f but for up to part of it.
func (r *Run) near(f, part float64, what, k int) float64 {
	return f * (1 + part*(float64(r.noise(what, k, 2001))/1000-1))
}

// What noise is asked for.
const (
	aShare = iota + 1
	aJob
	aReply
	aCard
	aRate
	aWatt
	aWarmth
	aStart
	aHeight
	aID
)
