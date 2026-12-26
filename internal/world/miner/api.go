package miner

import (
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Answer is what the API of the miner says to a request at a time since its start, or code 0 when this is not known of
// the program. auth is the header Authorization.
func (r *Run) Answer(method, path, auth string, at time.Duration) (code int, ctype, body string) {
	path, _, _ = strings.Cut(path, "?")
	if method != http.MethodGet && method != http.MethodHead && r.Program != XMRig {
		return http.StatusMethodNotAllowed, "text/plain", ""
	}
	switch r.Program {
	case XMRig:
		return r.xmrigAPI(method, path, auth, at)
	case TRex:
		if path == "/summary" {
			return http.StatusOK, "application/json", web.Compact.JSON(r.trexSummary(at))
		}
		return http.StatusNotFound, "text/html", ""
	case SRBMiner:
		return http.StatusOK, "application/json", web.Compact.JSON(r.srbSummary(at))
	case LolMiner:
		if path == "/summary" || path == "/" {
			return http.StatusOK, "application/json", Laid(r.lolSummary(at), "")
		}
		return http.StatusNotFound, "text/html", ""
	}
	return 0, "", ""
}

// Laid is how xmrig lays out JSON: four spaces, and lists of plain things on one line.
func Laid(v any, in string) string {
	const step = "    "
	switch v := v.(type) {
	case web.O:
		if len(v) == 0 {
			return "{}"
		}
		var l []string
		for i := 0; i+1 < len(v); i += 2 {
			l = append(l, in+step+web.Compact.JSON(v[i])+": "+Laid(v[i+1], in+step))
		}
		return "{\n" + strings.Join(l, ",\n") + "\n" + in + "}"
	case web.A:
		var l []string
		deep := false
		for _, x := range v {
			switch x.(type) {
			case web.O, web.A:
				deep = true
			}
			l = append(l, Laid(x, in+step))
		}
		if deep {
			return "[\n" + in + step + strings.Join(l, ",\n"+in+step) + "\n" + in + "]"
		}
		return "[" + strings.Join(l, ", ") + "]"
	}
	return web.Compact.JSON(v)
}

func (r *Run) xmrigAPI(method, path, auth string, at time.Duration) (int, string, string) {
	const js = "application/json"
	fail := func(code int) (int, string, string) {
		return code, js, Laid(web.O{"status", code, "error", strings.ToUpper(strings.ReplaceAll(http.StatusText(code), " ", "_"))}, "")
	}
	if r.Token != "" {
		token, ok := strings.CutPrefix(auth, "Bearer ")
		if !ok {
			return fail(http.StatusUnauthorized)
		}
		if token != r.Token {
			return fail(http.StatusForbidden)
		}
	}
	if method != http.MethodGet && method != http.MethodHead {
		return fail(http.StatusForbidden) // it is restricted unless told otherwise
	}
	switch path {
	case "/1/summary", "/2/summary", "/api.json":
		return http.StatusOK, js, Laid(r.xmrigSummary(at), "")
	}
	return fail(http.StatusNotFound)
}

func number(f float64, digits int) any {
	if math.IsNaN(f) {
		return nil
	}
	return web.Raw(fixed(f, digits))
}

func (r *Run) xmrigSummary(at time.Duration) web.O {
	m, now := r.host.Machine, r.Start.Add(at)
	load, mem := telemetry.LoadAt(m, now), telemetry.MemoryAt(m, now)
	for i, over := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute} {
		load[i] += float64(r.Procs) * (1 - math.Exp(-max(0, (at-r.Ready).Seconds())/over.Seconds()))
	}
	v := r.speeds(at)
	good, bad := 0, 0
	for _, b := range r.beats {
		if b.what == aShare {
			good, bad = r.shares(b, -1, at)
		}
	}
	diff := int64(r.rate * r.every.Seconds())
	up := int64(at / time.Second)
	p := r.Pools[0]
	_, uv, _, hwloc, _ := buildOf(r.Version)
	gcc, _, _, _, _ := buildOf(r.Version)
	algo := pick[any](r.Ready > 0, pick(p.Algo == "", "rx/0", lower(p.Algo)), nil)
	reached := r.way.Trouble == Fine
	ip, name := pick[any](reached, r.way.Addr.String(), nil), pick(reached, p.Addr(), "")
	return web.O{"id", m.Seed.Hex(fmt.Sprint("miner/id/", r.seed), 16), "worker_id", pick(r.Rig == "", m.Hostname, r.Rig), "uptime", up, "restricted", true,
		"resources", web.O{"memory", web.O{"free", mem.Available << 10, "total", mem.Total << 10, "resident_set_memory", r.RSS << 10}, "load_average", web.A{number(load[0], 2), number(load[1], 2), number(load[2], 2)}, "hardware_concurrency", m.CPUs},
		"features", web.A{"api", "asm", "http", "hwloc", "tls", "opencl", "cuda"},
		"results", web.O{"diff_current", diff, "shares_good", good, "shares_total", good + bad, "avg_time", up / int64(max(1, good)), "avg_time_ms", up * 1000 / int64(max(1, good)), "hashes_total", int64(good) * diff, "best", web.A{0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		"algo", algo, "connection", web.O{"pool", name, "ip", ip, "uptime", pick(reached, up, 0), "uptime_ms", pick(reached, up*1000, 0), "ping", pick(reached, r.reply(0), 0), "failures", 0, "tls", pick[any](p.TLS && reached, "TLSv1.3", nil), "tls-fingerprint", nil, "algo", algo, "diff", diff, "accepted", good, "rejected", bad, "avg_time", up / int64(max(1, good)), "avg_time_ms", up * 1000 / int64(max(1, good)), "hashes_total", int64(good) * diff},
		"version", r.Version, "kind", "miner", "ua", "XMRig/" + r.Version + " (Linux x86_64) libuv/" + uv + " gcc/" + gcc,
		"cpu", web.O{"brand", m.CPUModel, "aes", true, "avx2", true, "x64", true, "64_bit", true, "l2", int64(m.CPUs) << 20, "l3", int64(world.CPUOf(m).CacheKB) << 11, "cores", m.CPUs / 2, "threads", m.CPUs, "packages", 2, "nodes", 2, "backend", "hwloc/" + hwloc, "msr", "intel", "assembly", "intel", "arch", "x86_64", "flags", web.A{"aes", "vaes", "avx", "avx2", "avx512f", "bmi2", "osxsave", "pdpe1gb", "sse2", "ssse3", "sse4.1", "popcnt", "cat_l3"}},
		"donate_level", r.Donate, "paused", false, "algorithms", web.A{"cn/1", "cn/2", "cn/r", "cn/fast", "cn/half", "cn/xao", "cn/rto", "cn/rwz", "cn/zls", "cn/double", "cn/ccx", "cn-lite/1", "cn-heavy/0", "cn-heavy/tube", "cn-heavy/xhv", "cn-pico", "cn-pico/tlo", "cn/upx2", "rx/0", "rx/2", "rx/wow", "rx/arq", "rx/graft", "rx/sfx", "rx/yada", "argon2/chukwa", "argon2/chukwav2", "argon2/ninja", "ghostrider"},
		"hashrate", web.O{"total", web.A{number(v[0], 1), number(v[1], 1), number(v[2], 1)}, "highest", number(v[3], 1)}, "hugepages", r.host.Root}
}

// foundBy are the shares of card i, or of all, whatever the program.
func (r *Run) foundBy(i int, at time.Duration) (good, bad int) {
	for _, b := range r.beats {
		if b.what == aShare {
			return r.shares(b, i, at)
		}
	}
	return 0, 0
}

// now is what card i makes at a time: nothing before it is ready.
func (r *Run) now(i int, at time.Duration) float64 {
	if r.Ready == 0 || at < r.Ready {
		return 0
	}
	return r.hashes(i, at)
}

// trexSummary has the names that T-Rex's description of its API has.
func (r *Run) trexSummary(at time.Duration) web.O {
	m, up := r.host.Machine, int64(at/time.Second)
	var gpus web.A
	for i, c := range r.Cards {
		good, bad := r.foundBy(i, at)
		t, _ := r.warm(i, at)
		h := int64(r.now(i, at))
		gpus = append(gpus, web.O{"device_id", c.No, "efficiency", fmt.Sprintf("%.0fkH/W", float64(h)/r.watts(i, at)/1000), "fan_speed", 0, "gpu_id", c.No, "gpu_user_id", c.No, "hashrate", h, "hashrate_day", 0, "hashrate_hour", pick(at > time.Hour, h, 0), "hashrate_minute", h, "intensity", web.Raw("22.0"), "name", r.card(), "power", int(r.watts(i, at)),
			"shares", web.O{"accepted_count", good, "invalid_count", 0, "rejected_count", bad, "solved_count", 0}, "temperature", t, "vendor", "NVIDIA"})
	}
	good, bad := r.foundBy(-1, at)
	h, p := int64(r.now(-1, at)), r.Pools[0]
	return web.O{"accepted_count", good, "active_pool", web.O{"difficulty", amount(r.rate*float64(len(r.Cards))*r.every.Seconds(), 2, " "), "ping", r.reply(0), "retries", 0, "url", p.URL, "user", p.User, "worker", p.Worker}, "algorithm", pick(p.Algo == "", "ethash", lower(p.Algo)), "api", "4.2", "cuda", "11.20", "description", "T-Rex NVIDIA GPU miner", "driver", m.Versions.Driver, "gpu_total", len(r.Cards), "gpus", gpus,
		"hashrate", h, "hashrate_day", 0, "hashrate_hour", pick(at > time.Hour, h, 0), "hashrate_minute", h, "name", "t-rex", "os", "linux", "rejected_count", bad, "revision", "104788c2d052", "sharerate", web.Raw(fixed(60/r.every.Seconds(), 3)), "sharerate_average", web.Raw(fixed(float64(good+bad)/max(1, at.Minutes()), 3)), "solved_count", 0, "success", 1, "time", r.Start.Add(at).Unix(), "uptime", up, "version", r.Version}
}

// srbSummary has what the scripts that watch SRBMiner-MULTI read out of its API.
func (r *Run) srbSummary(at time.Duration) web.O {
	devices, rates := web.A{}, web.O{}
	for i, c := range r.Cards {
		t, _ := r.warm(i, at)
		devices = append(devices, web.O{"device", "GPU" + itoa(c.No), "device_id", c.No, "model", lower(strings.ReplaceAll(r.host.Machine.GPUName, " ", "_")), "bus_id", r.bus(i), "temperature", t, "asic_power", int(r.watts(i, at)), "core_clock", r.mhz(i), "memory_clock", world.AcceleratorOf(r.host.Machine).MemMHz})
		rates = append(rates, "gpu"+itoa(c.No), number(r.now(i, at), 2))
	}
	good, bad := r.foundBy(-1, at)
	all := number(r.now(-1, at), 2)
	p := r.Pools[0]
	return web.O{"rig_name", pick(r.Rig == "", "SRBMiner-Rig", r.Rig), "cpu_threads", r.Procs, "mining_time", int64(at / time.Second), "miner_version", r.Version, "gpu_devices", devices,
		"algorithms", web.A{web.O{"id", 0, "name", lower(p.Algo), "pool", web.O{"pool", p.Addr(), "latency", r.reply(0), "uptime", max(0, int64(at/time.Second)-4)}, "shares", web.O{"accepted", good, "rejected", bad}, "hashrate", web.O{"1min", all, "now", all, "gpu", append(rates, "total", all), "cpu", web.O{}}}}}
}

// lolSummary has what the scripts that watch lolMiner read out of its API.
func (r *Run) lolSummary(at time.Duration) web.O {
	var gpus web.A
	rate := func(i int) any { return number(r.now(i, at)/r.unit.of, 2) }
	for i, c := range r.Cards {
		good, bad := r.foundBy(i, at)
		t, _ := r.warm(i, at)
		gpus = append(gpus, web.O{"Index", i, "Name", r.host.Machine.GPUName, "Performance", rate(i), "Consumption (W)", number(r.watts(i, at), 1), "Fan Speed (%)", 0, "Temp (deg C)", t, "Session_Accepted", good, "Session_Submitted", good + bad, "Session_HWErr", 0, "PCIE_Address", fmt.Sprintf("%d:0", world.Bus(r.host.Machine.GPUs[c.GPU].BusID))})
	}
	good, bad := r.foundBy(-1, at)
	p := r.Pools[0]
	return web.O{"Software", "lolMiner " + r.Version, "Mining", web.O{"Algorithm", pick(lolNames[r.Algo] == "", r.Algo, lolNames[r.Algo])}, "Stratum", web.O{"Current_Pool", p.Addr(), "Current_User", p.User, "Average_Latency", r.reply(0)},
		"Session", web.O{"Startup", r.Start.Unix(), "Startup_String", r.Start.UTC().Format("2006-01-02_15-04-05"), "Uptime", int64(at / time.Second), "Last_Update", r.Start.Add(at).Unix(), "Active_GPUs", len(r.Cards), "Performance_Summary", rate(-1), "Performance_Unit", strings.ToLower(r.unit.name), "Accepted", good, "Submitted", good + bad, "TotalPower", number(r.power(at), 1)}, "GPUs", gpus}
}

func (r *Run) power(at time.Duration) (w float64) {
	for i := range r.Cards {
		w += r.watts(i, at)
	}
	return w
}
