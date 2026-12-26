package miner

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/world"
)

// card is a GPU's name as the miners shorten it: without the maker's, and for a board of this kind without the board's.
func (r *Run) card() string { return strings.TrimPrefix(r.host.Machine.GPUName, "NVIDIA ") }

func (r *Run) bus(i int) int64 { return world.Bus(r.host.Machine.GPUs[r.Cards[i].GPU].BusID) }

// free is how much memory card i had left when the program was started, in MiB.
func (r *Run) free(i int) int {
	if g := r.Cards[i].GPU; g < len(r.host.Free) {
		return r.host.Free[g]
	}
	return r.host.Machine.GPUMemMiB / 12
}

// report is how often one that prints its figures at an interval does.
func (r *Run) report(usual time.Duration) time.Duration {
	if r.Every > 0 {
		return r.Every
	}
	return usual
}

// amount is a number with the letter for its thousands, as T-Rex and Rigel have it.
func amount(f float64, digits int, space string) string {
	unit := 0
	for ; f >= 1000 && unit < 6; unit++ {
		f /= 1000
	}
	return fixed(f, digits) + space + []string{"", "K", "M", "G", "T", "P", "E"}[unit]
}

// width has every text of l as long as the longest.
func width(l []string, n int) int {
	for _, s := range l {
		n = max(n, len([]rune(s)))
	}
	return n
}

// middle puts s in the middle of n places.
func middle(s string, n int, with string) string {
	left := max(0, n-len([]rune(s)))
	return strings.Repeat(with, left/2) + s + strings.Repeat(with, left-left/2)
}

// SRBMiner-MULTI: its log of version 3.8.0, which it writes the same to the terminal.
func (r *Run) srbminer() {
	m := r.host.Machine
	r.RSS = 687_000
	stamped := func(at time.Duration, l ...string) string {
		return each(r.Start.Add(at).UTC().Format("[2006-01-02 15:04:05] "), l)
	}
	if r.version || r.help {
		r.Says = "SRBMiner-MULTI " + r.Version + "\n"
		return
	}
	if len(r.Pools) == 0 {
		r.Says, r.Code = stamped(0, "Miner version: "+r.Version, "OS: linux"), 1
		return
	}
	r.take()
	algos := []string{}
	for _, p := range r.Pools {
		if a := lower(p.Algo); a != "" {
			algos = append(algos, a)
		}
	}
	algo := "auto"
	if len(algos) > 0 {
		algo = algos[0]
	}
	if onCPU.MatchString(algo) || r.NoGPU {
		r.Cards = nil
	}
	cores := 0
	if onCPU.MatchString(algo) && !r.NoCPU {
		cores = r.threads(m.CPUs)
	}
	w := workOf(algo)
	name := lower(strings.ReplaceAll(m.GPUName, " ", "_"))
	acc := world.AcceleratorOf(m)
	mib := m.GPUMemMiB
	l := []string{"Miner version: " + r.Version, "OS: linux"}
	if len(r.Cards) > 0 {
		l = append(l, "Platform 0: NVIDIA Corporation", "Found 1 OpenCL platform/s", "Default OpenCL platform set to 0", fmt.Sprintf("Found %d GPU device/s on platform 0", len(r.host.Cards)), "OpenCL backend inited", "Cuda backend inited", "A0 --busy-wait-recheck value is 0.05")
	}
	for i := range r.Cards {
		l = append(l, fmt.Sprintf("GPU%d: %-70s[%-14s][%4d GB][CU:%8d][BUS: %02x]", r.Cards[i].No, name, "blackwell", mib>>10, acc.Units, r.bus(i)))
	}
	if len(r.Cards) > 0 {
		l = append(l, "GPU sensors: enabled")
	}
	for i, p := range r.Pools {
		if a := lower(p.Algo); i == 0 || a != "" {
			l = append(l, fmt.Sprintf("Algorithm/s: %s [%.2f%% fee]", pick(a == "", "auto", a), pick(cores > 0, 0.85, workOf(a).fee)))
		}
	}
	l = append(l, "Gpu mining: "+pick(len(r.Cards) > 0, "enabled", "disabled"), "Cpu mining: "+pick(cores > 0, "enabled", "disabled"), "Watchdog: enabled", "Starting init of worker threads")
	cuda, _, _ := strings.Cut(m.Versions.CUDA, ".")
	minor, _ := strconv.Atoi(strings.TrimPrefix(m.Versions.CUDA, cuda+"."))
	for i := range r.Cards {
		of := fmt.Sprintf("GPU%d [%s] [BUS:%02x] ", r.Cards[i].No, name, r.bus(i))
		l = append(l, of+fmt.Sprintf("is SM_10%d", acc.Minor), of+fmt.Sprintf("driver version: %s.%02d", cuda, minor), of+fmt.Sprintf("reported total memory: %d MB", mib-acc.Kept), of+fmt.Sprintf("memory bus width: %d bit", acc.BusBits),
			of+fmt.Sprintf("reported free memory: %d MB", r.free(i)), of+fmt.Sprintf("max buffer size: %d MB", (mib-acc.Kept)*19/20), of+"is CMP: FALSE")
	}
	for i := range r.Cards {
		l = append(l, fmt.Sprintf("GPU%d |A0|%-20s|", r.Cards[i].No, algo))
	}
	if len(r.Cards) > 0 {
		l = append(l, fmt.Sprintf("NVIDIA NVML[%s] initialised successfully! [%d devices]", m.Versions.Driver, len(r.host.Cards)))
	}
	l = append(l, "Finished init of worker threads")
	if r.API.IsValid() {
		l = append(l, fmt.Sprintf("HTTP API enabled on port %d", r.API.Port()))
	} else {
		l = append(l, "HTTP API disabled")
	}
	r.once(0, stamped(0, l...))
	up := 4 * time.Second
	if len(r.Cards) > 0 {
		r.once(up, stamped(up, "GPU temperature protection monitor thread started", "GPU sensors thread started"))
	}
	p := r.Pools[0]
	if r.way.Trouble != Fine {
		r.beats = []beat{{first: up + r.wait(), every: 5*time.Second + r.wait(), say: func(_ int, at time.Duration) string {
			return stamped(at, "Reconnecting to "+p.Addr()+" in 5 seconds [0]")
		}}}
		return
	}
	joined := up + 2*r.way.Trip + 80*time.Millisecond
	r.once(joined, stamped(joined, "Connected to "+p.Addr()+" [0]"))
	if len(r.Cards) == 0 {
		if cores > 0 { // what it says of shares on processors nobody here knows
			r.Ready, r.Procs, r.RSS = joined+3*time.Second, cores, pick[int64](strings.HasPrefix(algo, "random"), 2_441_216, 687_000)
		}
		return
	}
	r.Busy = joined
	r.Ready = joined + seconds(1.5+w.dag*0.7)
	found := r.found(r.Ready+12*time.Second, nil)
	count := func(i int, at time.Duration) (int, int) { return r.shares(found, i, at) }
	found.say = func(k int, at time.Duration) string {
		g := r.Cards[r.finder(k)].No
		if r.refused(k) {
			return stamped(at, fmt.Sprintf("GPU%d[t0] share rejected [stale share] [%s][0]", g, algo))
		}
		return stamped(at, fmt.Sprintf("GPU%d[t0] share accepted [%5dms] [%s][0]", g, r.reply(k), algo))
	}
	eff := func(rate, watts float64) string { return fixed(rate/r.unit.of/watts, 3) }
	stats := func(_ int, at time.Duration) string {
		l := []string{"[A0][" + algo + "]"}
		all, power := 0.0, 0.0
		for i, c := range r.Cards {
			h, w := r.hashes(i, at), r.watts(i, at)
			all, power = all+h, power+w
			good, bad := count(i, at)
			t, _ := r.warm(i, at)
			l = append(l, fmt.Sprintf("GPU%d %s: %.2f %s [T:%dC FAN:0%% P:%.1fW EFF:%s CC:%d MC:%d A:%d R:%d HW:0]", c.No, r.card(), h/r.unit.of, r.unit.name, t, w, eff(h, w), r.mhz(i), acc.MemMHz, good, bad))
		}
		good, bad := count(-1, at)
		l = append(l, fmt.Sprintf("Total: %.2f %s [P:%.1fW EFF:%s A:%d R:%d HW:0]", all/r.unit.of, r.unit.name, power, eff(all, power), good, bad))
		avg := "Average hashrate:"
		up := at - r.Ready
		for i, d := range []time.Duration{time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour} { // the longest that it has is what the longer ones say as well
			d = min(d, up)
			avg += pick(i > 0, " |", "") + fmt.Sprintf(" %s %.2f %s", []string{"1m", "15m", "1h", "6h"}[i], r.near(r.mean(-1), 0.002, aRate+7<<8, int(at/max(d, time.Second)))/r.unit.of, r.unit.name)
		}
		return stamped(at, append(l, avg)...)
	}
	for k := range 10 {
		if at := up + 26*time.Second + time.Duration(k)*30*time.Second; at > r.Ready+5*time.Second {
			r.once(at, stats(0, at))
		}
	}
	diff := int(r.rate * float64(len(r.Cards)) * r.every.Seconds() / (1 << 32))
	r.beats = []beat{found, {first: up + 6*time.Minute, every: 90 * time.Second, say: stats}, {first: 6 * time.Minute, every: 6 * time.Minute, say: func(k int, at time.Duration) string {
		since := func(t time.Duration) string {
			d, h, m, s := clock(t)
			return fmt.Sprintf("%dd %02d:%02d:%02d", d, h, m, s)
		}
		return stamped(at, "Uptime: "+since(at), "[A0]["+algo+"]", "Pool: "+p.Addr(), "Connection: "+since(at-joined), fmt.Sprintf("Latency: ~%d ms", r.reply(k)), fmt.Sprintf("Diff: %d", max(1, diff)), fmt.Sprintf("Last job: %d sec ago", r.noise(aJob, k, 12)))
	}}}
}

// onCPU are the algorithms that SRBMiner-MULTI has for processors alone.
var onCPU = regexp.MustCompile(`^(random|yes(power|crypt)|cryptonight|argon2d|ghostrider|minotaur|panthera|power2b|cpupower|flex$)`)

// each puts what comes before a line before all of l.
func each(before string, l []string) string {
	var b strings.Builder
	for _, s := range l {
		b.WriteString(before + s + "\n")
	}
	return b.String()
}

// wait is how long it takes until a pool that is not there is given up.
func (r *Run) wait() time.Duration {
	switch r.way.Trouble {
	case TimedOut:
		return 10 * time.Second
	case Refused:
		return r.way.Trip
	}
	return 50 * time.Millisecond
}

// lolNames are what lolMiner calls its algorithms.
var lolNames = map[string]string{
	"autolykos2": "Autolykos V2", "etchash": "Etchash", "ethash": "Ethash", "ubqhash": "Ubqhash", "equi125_4": "Flux (ZelHash)", "equi144_5": "Equihash 144/5", "equi192_7": "Equihash 192/7", "beam-iii": "BeamHash III", "cr29": "Cuckaroo 29", "c30ctx": "Cuckaroo 30 CTX",
	"c31": "Cuckatoo 31", "c32": "Cuckatoo 32", "octopus": "Octopus", "karlsenhashv2": "Karlsenhash", "fishhash": "Fishhash", "nexapow": "NexaPow",
}

const lolBanner = `+---------------------------------------------------------+
|   _       _ __  __ _                   _    ___   ___   |
|  | | ___ | |  \/  (_)_ __   ___ _ __  / |  / _ \ ( _ )  |
|  | |/ _ \| | |\/| | | '_ \ / _ \ '__| | | | (_) |/ _ \  |
|  | | (_) | | |  | | | | | |  __/ |    | |_ \__, | (_) | |
|  |_|\___/|_|_|  |_|_|_| |_|\___|_|    |_(_)  /_/ \___/  |
|                                          Bugfix Version |
|                                                         |
|              This software is for mining                |
|              Autolykos V2                               |
|              Ethash, Etchash                            |
|              Equihash 144/5, 192/7                      |
|              Fishhash                                   |
|              BeamHash III                               |
|              NexaPow                                    |
|              Flux (ZelHash)                             |
|              Karlsenhash                                |
|              Octopus                                    |
|              Cuck(ar)oo 29                              |
|              Cuckaroo   30 CTX                          |
|              Cuckatoo   31/32                           |
|                                                         |
|                                                         |
|            Made by Lolliedieb, September 2025           |
+---------------------------------------------------------+

`

// lolMiner of version 1.98a.
func (r *Run) lolminer() {
	m := r.host.Machine
	r.Version, r.RSS = newest[LolMiner], 498_000 // the one whose banner is known
	if r.version || r.help {
		r.Says = "lolMiner " + r.Version + "\n"
		return
	}
	if len(r.Pools) == 0 {
		r.Says, r.Code = lolBanner+"Setup Miner... \n", 1
		return
	}
	p := r.Pools[0]
	algo := lower(p.Algo)
	if n := alias[algo]; n != "" {
		algo = n
	}
	r.Algo = pick(algo == "", p.Coin, algo)
	r.take()
	name := lolNames[algo]
	if name == "" {
		name = pick(p.Algo == "", p.Coin, p.Algo)
	}
	w := workOf(r.Algo)
	unit := strings.ToLower(r.unit.name[:1]) + r.unit.name[1:]
	unit = map[string]string{"kH/s": "kh/s", "mH/s": "Mh/s", "gH/s": "Gh/s", "tH/s": "Th/s", "sol/s": "sol/s", "g/s": "g/s"}[unit]
	var b strings.Builder
	b.WriteString(lolBanner + "Setup Miner... \nOpenCL driver detected.\nNumber of OpenCL supported GPUs: 0 \n")
	fmt.Fprintf(&b, "Cuda driver detected.\nNumber of Cuda supported GPUs: %d \n", len(r.host.Cards))
	for n, g := range r.host.Cards {
		on := false
		for _, c := range r.Cards {
			on = on || c.GPU == g
		}
		fmt.Fprintf(&b, "Device %d: \n    Name:    %s \n    Address: %d:0 \n    Vendor:  NVIDIA Corporation \n    Drivers: Cuda \n    Memory:  %d MByte \n    Active:  %s\n", n, m.GPUName, world.Bus(m.GPUs[g].BusID), m.GPUMemMiB-world.AcceleratorOf(m).Kept, pick(on, "true (Selected Algorithm: "+name+") ", "false (Device deselected) "))
	}
	r.once(0, b.String()+"\n")
	r.once(400*time.Millisecond, "Connecting to pool...\n")
	if len(r.Cards) == 0 {
		r.Says, r.Code = b.String()+"\nAll devices deselected or failed compatiblity check. Closing lolMiner\n", 1 //nolint:misspell // it does say that
		return
	}
	if r.way.Trouble != Fine {
		r.beats = []beat{{first: 400*time.Millisecond + r.wait(), every: 5*time.Second + r.wait(), say: func(int, time.Duration) string {
			return "Lost connection to stratum server " + p.Addr() + " or server not reachable. \nTrying to connect in 5 second(s) \n"
		}}}
		return
	}
	job := func(k int, at time.Duration) string {
		id := fmt.Sprintf("%04x", r.noise(aID, k, 1<<16))
		if w.dag > 0 {
			return fmt.Sprintf("New job received: %s Epoch: %d Difficulty: %s\n", id, 200+r.noise(aHeight, 0, 500), amount(r.rate*float64(len(r.Cards))*r.every.Seconds(), 2, ""))
		}
		return fmt.Sprintf("New job received: %s Height: %d Target: %08x3F000000...\n", id, r.block(at), 0)
	}
	joined := 700*time.Millisecond + 2*r.way.Trip
	r.Busy = joined
	r.Ready = joined + seconds(1.2+w.dag*0.6)
	found := r.found(r.Ready+10*time.Second, nil)
	text := fmt.Sprintf("DNS over HTTPS resolve succeeded\nConnected to %s(%s):%d  (TLS %s)\nSubscribed to stratum server\nNew extranonce received: %04x\nAuthorized worker: %s \n", p.Host, r.way.Addr, p.Port, pick(p.TLS, "enabled", "disabled"), r.noise(aID, -1, 1<<16), pick(p.Worker != "", p.Wallet+"."+p.Worker, p.User))
	r.once(joined, text+job(-1, joined)+"Start Mining...\n")
	if w.dag > 0 {
		var a, b string
		for i := range r.Cards {
			a += fmt.Sprintf("GPU %d: Starting DAG generation (normal mode)\n", i)
			b += fmt.Sprintf("GPU %d: DAG generation completed (%d ms)\n", i, int(w.dag*600)+r.noise(aCard, 9+i, 90))
		}
		r.once(joined+300*time.Millisecond, a)
		r.once(r.Ready, b)
	}
	found.say = func(k int, _ time.Duration) string {
		g := r.finder(k)
		d := r.rate * float64(len(r.Cards)) * r.every.Seconds() * (1 + float64(r.noise(aShare, k, 400))/100)
		return fmt.Sprintf("GPU %d: Found a share of difficulty %s \nGPU %d: %s (%d ms) \n", g, pick(r.unit == grph || r.unit == sols, fixed(1+float64(r.noise(aShare, k, 90))/10, 1), amount(d, 2, "")), g, pick(r.refused(k), "Share is invalid or stale", "Share accepted"), r.reply(k))
	}
	best := func(at time.Duration) string {
		return amount(r.rate*float64(len(r.Cards))*float64(max(1, r.upTo(found, at)))*r.every.Seconds(), 2, "")
	}
	average := func(_ int, at time.Duration) string {
		s := "Average speed (15s): "
		all := 0.0
		for i := range r.Cards {
			h := 0.0
			if at > r.Ready+8*time.Second {
				h = r.hashes(i, at)
			}
			all += h
			s += pick(i > 0, " | ", "") + fmt.Sprintf("%.2f %s", h/r.unit.of, unit)
		}
		if len(r.Cards) > 1 {
			s += fmt.Sprintf(" Total: %.2f %s", all/r.unit.of, unit)
		}
		return s + " \n"
	}
	stats := func(_ int, at time.Duration) string {
		var b strings.Builder
		d, h, mi, s := clock(at)
		fmt.Fprintf(&b, "----------------------------------------------- \nStatistics (%s); Uptime: %dh %dm %ds \nlolMiner %s, Nvidia %s%s\nMining: %s \nConnected to: %s (%dms latency) \n\n", r.Start.Add(at).UTC().Format("15:04:05"), d*24+h, mi, s, r.Version, m.Versions.Driver, pick(r.API.IsValid(), fmt.Sprintf(", Api port %d", r.API.Port()), ""), name, p.Addr(), r.reply(0))
		fmt.Fprintf(&b, "      Name        Speed    Pool  Shares   Best    Eff.   Power  CCLK  MCLK  Core  Fan\n                   %s    %s     A/R  Share  %s/W       W   MHz   MHz  Temp  Pct\n", unit, unit, unit)
		all, power := 0.0, 0.0
		for i := range r.Cards {
			rate, watts := r.hashes(i, at), r.watts(i, at)
			all, power = all+rate, power+watts
			good, bad := r.shares(found, i, at)
			t, _ := r.warm(i, at)
			fmt.Fprintf(&b, "GPU %d %-11.11s %6.2f  %6.2f  %6s  %6s  %.3f  %6.1f  %4d  %4d    %2d  err\n", i, r.card(), rate/r.unit.of, r.pooled(i, at)/r.unit.of, fmt.Sprintf("%d/%d", good, bad), best(at), rate/r.unit.of/watts, watts, r.mhz(i), world.AcceleratorOf(m).MemMHz, t)
		}
		good, bad := r.shares(found, -1, at)
		fmt.Fprintf(&b, "--------------------------- \nTotal             %6.2f  %6.2f  %6s  %6s  %.3f  %6.1f                       \n----------------------------------------------- \n", all/r.unit.of, r.pooled(-1, at)/r.unit.of, fmt.Sprintf("%d/%d", good, bad), best(at), all/r.unit.of/power, power)
		return b.String()
	}
	r.beats = []beat{{first: joined + 21*time.Second, every: 33 * time.Second, spread: 30 * time.Second, what: aJob, say: job}, found, {first: 15 * time.Second, every: 15 * time.Second, say: average}, {first: r.report(time.Minute), every: r.report(time.Minute), say: stats}}
}

// pooled is the rate that the shares say, of card i or of all: it wavers a good deal more than what is computed.
func (r *Run) pooled(i int, at time.Duration) float64 {
	if at < r.Ready+30*time.Second {
		return 0
	}
	return r.near(r.mean(i), 0.4/(1+at.Hours()), aRate+9<<8, i<<32+int(at/time.Minute))
}

// block is about how long a chain is that finds a block every two minutes.
func (r *Run) block(at time.Duration) int {
	return 1_200_000 + r.noise(aHeight, 0, 900_000) + int((r.Start.Unix()+int64(at/time.Second))%31_536_000/120)
}

// trex is T-Rex 0.26.8.
func (r *Run) trex() {
	m := r.host.Machine
	r.RSS = 731_000
	stamp := func(at time.Duration, l ...string) string {
		return each(r.Start.Add(at).UTC().Format("20060102 15:04:05 "), l)
	}
	head := []string{"T-Rex NVIDIA GPU miner v" + r.Version + "  -  [Linux]", "r.104788c2d052", ""}
	switch {
	case r.help || r.version:
		r.Says = "T-Rex NVIDIA GPU miner v" + r.Version + "  -  [Linux]\n"
		return
	case len(r.Pools) == 0:
		r.Says, r.Code = stamp(0, append(head, "T-Rex finished.")...), 1
		return
	}
	if !r.API.IsValid() {
		r.API = binding("4067")
	}
	r.take()
	p := r.Pools[0]
	algo := lower(p.Algo)
	switch {
	case algo == "":
		algo = "ethash"
	case !trexKnows[algo]:
		r.Says, r.Code = stamp(0, append(head, "ERROR: Can't start T-Rex, algorithm \""+p.Algo+"\" isn't supported", "T-Rex finished.")...), 1
		return
	case len(r.host.Cards) == 0:
		r.Says, r.Code = stamp(0, append(head, "ERROR: Can't start T-Rex, can't initialize CUDA engine, cuda exception: CUDA_ERROR_NO_DEVICE. Is NVIDIA driver installed?", "T-Rex finished.")...), 1
		return
	}
	w := workOf(algo)
	l := append(head, "", "NVIDIA Driver v"+m.Versions.Driver, "")
	for i, c := range r.Cards {
		l = append(l, fmt.Sprintf("+ GPU #%d: [00:%02x.0|%s] %s, %d MB", c.No, r.bus(i), strings.TrimPrefix(m.GPUPCI, "10de:"), r.card(), m.GPUMemMiB-world.AcceleratorOf(m).Kept))
	}
	fee := pick(algo == "autolykos2" || algo == "octopus", "2", "1")
	l = append(l, "", "WARN: DevFee "+fee+"% ("+algo+")", "", "URL : "+pick(strings.Contains(p.URL, "://"), p.URL, "stratum+tcp://"+p.URL), "USER: "+p.User, "PASS: "+p.Pass)
	if p.Worker != "" {
		l = append(l, "WRK : "+p.Worker)
	}
	r.once(0, stamp(0, append(l, "", "Starting on: "+p.Addr())...))
	t := 180 * time.Millisecond
	dashes := strings.Repeat("-", 51)
	l = []string{"ApiServer: HTTP server started on " + r.API.String(), dashes, "For control navigate to: http://" + r.API.String() + "/trex", dashes}
	for _, c := range r.Cards {
		l = append(l, fmt.Sprintf("GPU #%d: intensity 22", c.No))
	}
	r.once(t, stamp(t, l...))
	r.last = func(at time.Duration, sig int) string {
		if sig != sigINT { // what it says of another nobody here knows
			return ""
		}
		return stamp(at, "WARN: shutdown t-rex, got Ctrl+C from console", "WARN: Miner is going to shutdown...") + stamp(at+time.Second, "Main loop finished. Cleaning up resources...", "ApiServer: stopped listening on "+r.API.String(), "T-Rex finished.")
	}
	if r.way.Trouble != Fine {
		r.beats = []beat{{first: t + r.wait(), every: 10*time.Second + r.wait(), say: func(_ int, at time.Duration) string {
			return stamp(at, "ERROR: No connection, retry after 10 seconds")
		}}}
		return
	}
	job := func(_ int, at time.Duration) string {
		diff := amount(r.rate*float64(len(r.Cards))*r.every.Seconds(), 2, " ")
		if w.dag > 0 {
			n := r.block(at)
			return stamp(at, fmt.Sprintf("%s epoch: %d, block: %d, diff: %s", algo, n/7500, n, diff))
		}
		return stamp(at, fmt.Sprintf("%s block: %d, diff: %s", algo, r.block(at), diff))
	}
	joined := t + 2*r.way.Trip + 90*time.Millisecond
	r.Busy = joined
	r.Ready = joined + seconds(1.5+w.dag*0.8)
	found := r.found(r.Ready+7*time.Second, nil)
	r.once(joined, stamp(joined, "Using protocol: stratum1.", "Authorizing...", "Authorized successfully.", fmt.Sprintf("Extranonce is set to: %06x", r.noise(aID, 0, 1<<24)))+job(0, joined))
	if w.dag > 0 {
		var a, b []string
		for k, c := range r.Cards {
			a = append(a, fmt.Sprintf("GPU #%d: generating DAG %.2f GB for epoch %d ...", c.No, w.dag, r.block(joined)/7500))
			b = append(b, fmt.Sprintf("GPU #%d: DAG generated [crc: %08x, time: %d ms], memory left: %.2f GB", c.No, r.noise(aID, 1, 1<<32), int(w.dag*800)+r.noise(aCard, 9+c.No, 90), float64(r.free(k))/1024-w.dag))
		}
		r.once(joined+200*time.Millisecond, stamp(joined+200*time.Millisecond, a...))
		r.once(r.Ready, stamp(r.Ready, b...))
	}
	per := func(rate, watts float64) string { // hashes for a watt, without a space
		f := rate / watts
		switch {
		case f >= 1e6:
			return fixed(f/1e6, 2) + "MH/W"
		case f >= 1e3:
			return fixed(f/1e3, 0) + "kH/W"
		}
		return fixed(f, 2) + "H/W"
	}
	rate := func(f float64) string { return amount(f, 2, " ") + "H/s" }
	found.say = func(k int, at time.Duration) string {
		good, bad := r.shares(found, -1, at)
		what := pick(r.refused(k), "[FAIL]", "[ OK ]")
		return stamp(at, fmt.Sprintf("%s %d/%d - %s, %dms ... GPU #%d", what, good, good+bad, rate(r.hashes(-1, at)), r.reply(k), r.Cards[r.finder(k)].No))
	}
	stats := func(_ int, at time.Duration) string {
		lines, speeds := []string{}, []string{}
		all, power := 0.0, 0.0
		for i := range r.Cards {
			h := r.hashes(i, at)
			speeds = append(speeds, rate(h))
			all, power = all+h, power+r.watts(i, at)
		}
		wide := width(speeds, 0)
		part := func(good, bad int) string {
			return fmt.Sprintf("%d/%d R:%s%%", good, good+bad, strings.TrimRight(strings.TrimRight(fixed(float64(bad)*100/float64(max(1, good+bad)), 2), "0"), "."))
		}
		for i, c := range r.Cards {
			t, mt := r.warm(i, at)
			w := r.watts(i, at)
			good, bad := r.shares(found, i, at)
			s := fmt.Sprintf("GPU #%d: %s - %*s, [T:%d/%dC, P:%.0fW, E:%s]", c.No, r.card(), wide, speeds[i], t, mt, w, per(r.hashes(i, at), w))
			if good+bad > 0 {
				s += ", " + part(good, bad)
			}
			lines = append(lines, s)
		}
		up := at - r.Ready
		n := r.upTo(found, at)
		rpm := func(k, of int) string {
			return strings.TrimRight(strings.TrimRight(fixed(float64(k)/max(float64(of)/60, 0.5), 3), "0"), ".")
		}
		sum := fmt.Sprintf("Shares/min: %s (Avg. %s)", rpm(n-r.upTo(found, max(0, at-time.Minute)), 60), rpm(n, int(up.Seconds())))
		if len(r.Cards) > 1 {
			sum = "Hashrate: " + rate(all) + ", " + sum + fmt.Sprintf(", Avg.P: %.0fW, Avg.E: %s", power, per(all, power))
		}
		good, bad := r.shares(found, -1, at)
		lines = append(lines, sum, fmt.Sprintf("Uptime: %s | Algo: %s | Driver: %s | T-Rex %s", words(at), algo, m.Versions.Driver, r.Version), "WD: "+words(at+2*time.Second)+", shares: "+pick(bad == 0, fmt.Sprintf("%d/%d", good, good), part(good, bad)), "")
		when := r.Start.Add(at).UTC().Format("20060102 15:04:05 ")
		return "\n" + middle(when, width(lines, 0)*6/7, "-") + "\nMining at " + p.Addr() + " [" + r.way.Addr.String() + "], diff: " + amount(r.rate*float64(len(r.Cards))*r.every.Seconds(), 2, " ") + "\n" + strings.Join(lines, "\n") + "\n"
	}
	r.beats = []beat{{first: joined + 26*time.Second, every: 31 * time.Second, spread: 28 * time.Second, what: aJob, say: job}, found, {first: 30 * time.Second, every: 30 * time.Second, say: stats}}
}

// trexKnows are the algorithms that T-Rex has.
var trexKnows = map[string]bool{"autolykos2": true, "blake3": true, "etchash": true, "ethash": true, "firopow": true, "kawpow": true, "mtp": true, "mtp-tcr": true, "multi": true, "octopus": true, "progpow": true, "progpow-veil": true, "progpow-veriblock": true, "progpowz": true, "tensority": true}

// words is a length of time as T-Rex says it.
func words(t time.Duration) string {
	d, h, m, s := clock(t)
	var l []string
	for i, n := range []int{d, h, m, s} {
		if n > 0 || len(l) > 0 || i == 3 {
			l = append(l, fmt.Sprintf("%d %s%s", n, []string{"day", "hour", "min", "sec"}[i], pick(n == 1, "", "s")))
		}
	}
	return strings.Join(l, " ")
}

// rigelFees are what Rigel takes, in per cent.
var rigelFees = map[string]string{"abelian": "1.0", "alephium": "0.7", "autolykos2": "1.0", "etchash": "0.7", "ethash": "0.7", "fishhash": "1.0", "karlsenhashv2": "1.0", "kawpow": "1.0", "nexapow": "2.0", "octopus": "2.0", "progpowz": "1.0", "sha256ton": "1.0", "sha3x": "1.0", "sha512256d": "1.0", "xelishashv3": "2.0", "zil": "0.0"}

// rigel is Rigel without its screen, as it writes to a log or with --no-tui.
func (r *Run) rigel() {
	m := r.host.Machine
	r.RSS = 356_000
	stamp := func(at time.Duration, l ...string) string {
		return each(r.Start.Add(at).UTC().Format("[2006-01-02 15:04:05] "), l)
	}
	usage := "\n\nFor more information, try '--help'.\n"
	algo := lower(r.Algo)
	algo, _, _ = strings.Cut(algo, "+")
	switch {
	case r.help || r.version:
		r.Says = "rigel " + r.Version + "\n"
		return
	case r.Algo == "" || len(r.Pools) == 0:
		missing := ""
		if r.Algo == "" {
			missing += "\n  --algorithm <ALGORITHM>"
		}
		if len(r.Pools) == 0 {
			missing += "\n  --url <URL>"
		}
		r.Says, r.Code = "error: the following required arguments were not provided:"+missing+usage, 2
		return
	case rigelFees[algo] == "":
		r.Says, r.Code = "error: Invalid value '"+r.Algo+"' for '--algorithm <ALGORITHM>'"+usage, 2
		return
	}
	r.Algo = algo
	r.take()
	w, p := workOf(algo), r.Pools[0]
	l := []string{"Rigel v" + r.Version + " - [Linux]", "", "Driver: v" + m.Versions.Driver, ""}
	for _, c := range r.Cards {
		l = append(l, fmt.Sprintf("+ GPU #%d: %s %dG", c.No, r.card(), (m.GPUMemMiB+512)>>10))
	}
	l = append(l, "", "Pools for "+algo+" (dev fee "+rigelFees[algo]+"%):", "URL:    "+p.Addr(), "User:   "+pick(p.Worker != "" && strings.HasSuffix(p.User, "."+p.Worker), p.User, p.Wallet))
	if p.Worker != "" {
		l = append(l, "Worker: "+p.Worker)
	}
	of := "[" + p.Addr() + "] "
	r.once(0, stamp(0, append(l, "", of+"connecting...")...))
	r.last = func(at time.Duration, sig int) string {
		if sig != sigINT { // what it says of another nobody here knows
			return ""
		}
		return stamp(at, "CTRL+C received, exiting", "miner terminated")
	}
	if r.way.Trouble != Fine {
		why := map[Trouble]string{NoName: "DNS-over-HTTPS resolve timed out", Refused: "Connection refused (os error 111)", TimedOut: "TCP connect timed out"}[r.way.Trouble]
		wait := pick(r.way.Trouble == Refused, r.way.Trip, 6*time.Second)
		r.beats = []beat{{first: wait, every: wait + 5*time.Second, say: func(_ int, at time.Duration) string { return stamp(at, of+"connection error: "+why) }},
			{first: wait + 5*time.Second, every: wait + 5*time.Second, say: func(_ int, at time.Duration) string { return stamp(at, of+"connecting...") }}}
		return
	}
	joined := 2*r.way.Trip + 60*time.Millisecond
	r.Busy = joined
	r.Ready = joined + seconds(0.6+w.dag*0.8)
	found := r.found(r.Ready+9*time.Second, func(k int, at time.Duration) string {
		g := r.Cards[r.finder(k)].No
		return stamp(at, of+fmt.Sprintf("GPU#%d solution %s (%dms)", g, pick(r.refused(k), "rejected - Stale share.", "accepted"), r.reply(k)))
	})
	diff := r.rate * float64(len(r.Cards)) * r.every.Seconds()
	r.once(joined, stamp(joined, of+"connected", of+fmt.Sprintf("difficulty: %s (%.2f)", amount(diff, 2, ""), diff/(1<<32))))
	if w.dag > 0 {
		epoch := r.block(joined) / 7500
		var a, b []string
		for _, c := range r.Cards {
			a = append(a, fmt.Sprintf("GPU#%d: building DAG for epoch %d, %.2f GB", c.No, epoch, w.dag))
			b = append(b, fmt.Sprintf("GPU#%d: DAG built in %.1fs", c.No, w.dag*0.8+float64(r.noise(aCard, 9+c.No, 2))/10))
		}
		r.once(joined+100*time.Millisecond, stamp(joined+100*time.Millisecond, a...))
		r.once(r.Ready, stamp(r.Ready, b...))
	}
	hash := func(f float64) string {
		if f == 0 {
			return "-"
		}
		return amount(f, 3, " ") + "H/s"
	}
	stats := func(_ int, at time.Duration) string {
		d, h, mi, s := clock(at)
		var first, second [][]string
		all, power := 0.0, 0.0
		for i, c := range r.Cards {
			t, mt := r.warm(i, at)
			w, rate := r.watts(i, at), r.hashes(i, at)
			good, bad := r.shares(found, i, at)
			all, power = all+rate, power+w
			first = append(first, []string{itoa(c.No), r.card(), fixed(w, 1) + "W", itoa(t) + "°C", itoa(mt) + "°C", "-", itoa(r.mhz(i)) + "MHz (+0)", itoa(world.AcceleratorOf(m).MemMHz) + "MHz (+0)"})
			second = append(second, []string{itoa(c.No), r.card(), hash(rate), hash(r.pooled(i, at)), itoa(good), itoa(bad), amount(rate/w, 2, " ") + "H/W"})
		}
		good, bad := r.shares(found, -1, at)
		l := []string{""}
		l = append(l, table("Rigel v"+r.Version+" - [Linux]", []string{"#", "Name", "Power", "T(core)", "T(mem)", "Fan", "Core", "Memory"}, first, 2, []string{fixed(power, 1) + "W"}, fmt.Sprintf("Uptime: %dd %02d:%02d:%02d", d, h, mi, s))...)
		l = append(l, "")
		l = append(l, table(algo, []string{"#", "Name", "Hashrate", "Pool", "Acc", "Rej", "Eff"}, second, 2, []string{hash(all), hash(r.pooled(-1, at)), itoa(good), itoa(bad), amount(all/power, 2, " ") + "H/W"}, "")...)
		return stamp(at, append(l, "")...)
	}
	r.beats = []beat{found, {first: r.report(20 * time.Second), every: r.report(20 * time.Second), say: stats}}
	if r.Log != "" { // its first line there is what it was started with
		r.once(0, "")
	}
}

// table is one of Rigel's: a title, the names of the columns, the rows, and a line below them in which the first columns
// are one with "Total: " and totals stands for those after them. rest, if any, takes what is left of that line.
func table(title string, names []string, rows [][]string, first int, totals []string, rest string) (l []string) {
	wide := make([]int, len(names))
	for i, n := range names {
		wide[i] = len([]rune(n))
		for _, row := range rows {
			wide[i] = max(wide[i], len([]rune(row[i])))
		}
		if k := i - first; k >= 0 && k < len(totals) {
			wide[i] = max(wide[i], len([]rune(totals[k])))
		}
	}
	all := len(names) - 1
	for _, w := range wide {
		all += w
	}
	right := func(s string, n int) string { return strings.Repeat(" ", max(0, n-len([]rune(s)))) + s }
	line := func(cells []string, center bool) string {
		out := make([]string, len(cells))
		for i, c := range cells {
			switch {
			case i == 1: // the names stand on the left
				out[i] = c + strings.Repeat(" ", max(0, wide[i]-len([]rune(c))))
			case center:
				out[i] = middle(c, wide[i], " ")
			default:
				out[i] = right(c, wide[i])
			}
		}
		return "|" + strings.Join(out, "|") + "|"
	}
	l = append(l, "+"+middle(" "+title+" ", all, "=")+"+", line(names, true))
	for _, row := range rows {
		l = append(l, line(row, false))
	}
	sep := make([]string, len(wide))
	for i, w := range wide {
		sep[i] = strings.Repeat("-", w)
	}
	l = append(l, "+"+strings.Join(sep, "+")+"+")
	before := wide[0] + 1 + wide[1] + 1 + wide[2]
	s := "|" + right("Total: "+totals[0], before) + "|"
	if rest != "" {
		s += middle(rest, all-before-1, " ") + "|"
	} else {
		for i, t := range totals[1:] {
			s += right(t, wide[first+1+i]) + "|"
		}
	}
	return append(l, s, "+"+strings.Repeat("=", all)+"+")
}
