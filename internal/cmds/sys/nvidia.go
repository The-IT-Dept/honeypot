package sys

import (
	"context"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cc"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(nvidiaSMI, "nvidia-smi")
	bin(gpustat, "gpustat")
	bin(nvtop, "nvtop")
	bin(dcgmi, "dcgmi")
	add(nvcc, "/usr/local/cuda-13.0/bin/nvcc")
}

// smi is what nvidia-smi has been told to change.
type smi struct {
	Limit   map[int]float64
	Compute map[int]string
}

// gpu is a reading with what this source has done to the GPU.
type gpu struct {
	telemetry.GPU
	Limit   float64
	Compute string // "Default", "Exclusive_Process", "Prohibited"
	PID     int    // of the program using it, or 0
	Proc    string
	users   []box.Tenant // everybody who holds memory on it
}

// settings is where those of the GPUs are kept: with the machine, also when they are looked at from a container.
func settings(p *shell.Proc) *vfs.Overlay {
	if box.Of(p.Deps) == nil {
		return p.FS.Overlay()
	}
	return box.Outside(p.Deps).Homes.For(shell.HomeKey(sourceOf(p)))
}

// gpus reads the GPUs, with what the visitor has set and runs on them.
func gpus(p *shell.Proc) []gpu {
	m := p.Deps.Machine
	var st smi
	box.Load(settings(p), "nvsmi", &st)
	b := box.Of(p.Deps)
	read := box.Cards(p, p.Now())
	out := make([]gpu, len(read))
	for i, c := range read {
		g := gpu{GPU: c.GPU, Limit: float64(m.GPUPowerW), Compute: "Default", users: c.Users}
		i = onHost(p, i)
		if l, ok := st.Limit[i]; ok {
			g.Limit = l
			g.PowerW = min(g.PowerW, l*0.99)
		}
		if c := st.Compute[i]; c != "" {
			g.Compute = c
		}
		if len(g.users) > 0 {
			g.PID, g.Proc = g.users[0].PID, g.users[0].Name
		}
		if b != nil && !b.HostPID {
			g.users = nil // the driver does not name those of another PID namespace
		}
		out[g.Index] = g
	}
	return out
}

// onHost is the number that the machine has for a GPU which a container knows by another.
func onHost(p *shell.Proc, i int) int {
	if b := box.Of(p.Deps); b != nil && b.Cards != nil {
		return b.Cards[i]
	}
	return i
}

const smiSpec = "h,help L,list-gpus B,list-excluded-gpus q,query x,xml-format l:,loop loop-ms:,lms i:,id f:,filename d:,display a u,unit dtd debug: version " +
	"query-gpu: query-compute-apps:,query-accounted-apps query-supported-clocks: query-retired-pages: query-remapped-rows: format: help-query-gpu help-query-compute-apps " +
	"pm:,persistence-mode e:,ecc-config p:,reset-ecc-errors c:,compute-mode r,gpu-reset pl:,power-limit mig:,multi-instance-gpu lgc:,lock-gpu-clocks rgc,reset-gpu-clocks ac:,applications-clocks rac,reset-applications-clocks am:,accounting-mode ca,clear-accounted-apps"

// wide are nvidia-smi's options with one dash and more than one letter.
var wide = map[string]bool{"pm": true, "pl": true, "mig": true, "lgc": true, "rgc": true, "ac": true, "rac": true, "am": true, "ca": true, "lms": true}

func nvidiaSMI(ctx context.Context, p *shell.Proc) int {
	args := slices.Clone(p.Args)
	for i, a := range args {
		if n, _, _ := strings.Cut(strings.TrimPrefix(a, "-"), "="); len(a) > 2 && a[0] == '-' && wide[n] {
			args[i] = "-" + a
		}
	}
	if len(args) > 0 {
		switch args[0] {
		case "topo":
			return smiTopo(p, args[1:])
		case "nvlink":
			return smiNVLink(p, args[1:])
		case "dmon", "pmon":
			return smiMon(ctx, p, args[0], args[1:])
		case "mig", "vgpu", "drain", "clocks", "c2c", "encodersessions", "fbcsessions", "power-hint", "boost-slider", "conf-compute", "power-smoothing", "power-profiles", "gpm", "pci", "power":
			if args[0] == "pci" {
				for _, g := range gpus(p) {
					say(p, "GPU %d: %s (UUID: %s)\n    Tx Throughput: %d KB/s\n    Rx Throughput: %d KB/s\n", g.Index, p.Deps.Machine.GPUName, g.UUID, g.UtilPct*12091, g.UtilPct*9552)
				}
				return 0
			}
			put(p, pick(args[0] == "mig", "No MIG-enabled devices found.\n", "No supported devices were found.\n"))
			return 6
		}
	}
	o, bad := getopt(smiSpec, args)
	if bad != "" || len(o.args) > 0 {
		put(p, "Invalid combination of input arguments. Please run 'nvidia-smi -h' for help.\n\n")
		return 2
	}
	m := p.Deps.Machine
	switch {
	case o.has("h"):
		put(p, smiHelp(m.Versions.Driver))
		return 0
	case o.has("version"):
		v := m.Versions.Driver
		say(p, "NVIDIA-SMI version  : %s\nNVML version        : %s\nDRIVER version      : %s\nCUDA Version        : %s\n", v, v[:strings.LastIndexByte(v, '.')], v, m.Versions.CUDA)
		return 0
	case o.has("help-query-gpu"):
		put(p, smiFieldHelp())
		return 0
	}
	if !pause(ctx, p, 350*time.Millisecond) {
		return 130
	}
	sel, ok := selectGPUs(p, o.get("i", ""))
	if !ok {
		put(p, "No devices were found\n")
		return 6
	}
	if st, done := smiSet(p, o, sel); done {
		return st
	}
	every := time.Duration(0)
	if o.has("l") {
		every = time.Duration(o.num("l", 5, 1, 3600)) * time.Second
	}
	if o.has("loop-ms") {
		every = time.Duration(o.num("loop-ms", 1000, 100, 3600_000)) * time.Millisecond
	}
	w := p.Stdout
	if f := o.get("f", ""); f != "" {
		var b strings.Builder
		st := smiShow(p, o, sel, true, &b)
		if err := p.FS.WriteFile(p.Path(f), []byte(b.String()), 0o644); err != nil {
			warn(p, "Unable to open file %s for writing.", f)
			return 1
		}
		return st
	}
	for first := true; ; first = false {
		var b strings.Builder
		st := smiShow(p, o, sel, first, &b)
		if _, err := io.WriteString(w, b.String()); err != nil || every == 0 || st != 0 {
			return st
		}
		if !p.Sleep(ctx, every) {
			return 130
		}
		if sel, ok = selectGPUs(p, o.get("i", "")); !ok {
			return 6
		}
	}
}

// selectGPUs reads the GPUs -i names: indexes, UUIDs, serial numbers or bus addresses.
func selectGPUs(p *shell.Proc, ids string) ([]gpu, bool) {
	all := gpus(p)
	if ids == "" {
		return all, true
	}
	var out []gpu
	for _, id := range strings.Split(ids, ",") {
		n := slices.IndexFunc(all, func(g gpu) bool {
			return id == strconv.Itoa(g.Index) || strings.EqualFold(id, g.UUID) || id == g.Serial || strings.EqualFold(id, g.BusID) || strings.EqualFold("0000"+id, g.BusID)
		})
		if n < 0 || len(out) >= len(all) {
			return nil, false
		}
		out = append(out, all[n])
	}
	return out, true
}

// smiSet handles the options that change something.
func smiSet(p *shell.Proc, o *opts, sel []gpu) (status int, done bool) {
	each := func(what string, f func(g gpu)) (int, bool) {
		if !root(p) {
			say(p, "Unable to set %s for GPU %s: Insufficient Permissions\nTerminating early due to previous errors.\n", what, sel[0].BusID)
			return 4, true
		}
		for _, g := range sel {
			f(g)
		}
		put(p, "All done.\n")
		return 0, true
	}
	var st smi
	state := settings(p)
	box.Load(state, "nvsmi", &st)
	if st.Limit == nil {
		st.Limit = map[int]float64{}
	}
	if st.Compute == nil {
		st.Compute = map[int]string{}
	}
	switch {
	case o.has("pl"):
		w, err := strconv.ParseFloat(o.get("pl", ""), 64)
		if most := float64(p.Deps.Machine.GPUPowerW); err != nil || !(w >= 200 && w <= most) { // also refuses NaN
			say(p, "Provided power limit %.2f W is not a valid power limit which should be between 200.00 W and %.2f W for GPU %s\nTerminating early due to previous errors.\n", w, most, sel[0].BusID)
			return 2, true
		}
		return each("power management limit", func(g gpu) {
			say(p, "Power limit for GPU %s was set to %.2f W from %.2f W.\n", g.BusID, w, g.Limit)
			st.Limit[onHost(p, g.Index)] = w
			box.Store(state, "nvsmi", st)
		})
	case o.has("c"):
		c := map[string]string{"0": "Default", "DEFAULT": "Default", "2": "Prohibited", "PROHIBITED": "Prohibited", "3": "Exclusive_Process", "EXCLUSIVE_PROCESS": "Exclusive_Process"}[strings.ToUpper(o.get("c", ""))]
		if c == "" {
			put(p, "Invalid compute mode specified. Please run 'nvidia-smi -h' for help.\n")
			return 2, true
		}
		return each("the compute mode", func(g gpu) {
			say(p, "Set compute mode to %s for GPU %s.\n", strings.ToUpper(c), g.BusID)
			st.Compute[onHost(p, g.Index)] = c
			box.Store(state, "nvsmi", st)
		})
	case o.has("pm"):
		return each("persistence mode", func(g gpu) { say(p, "Persistence mode is already Enabled for GPU %s.\n", g.BusID) })
	case o.has("e"):
		return each("ECC mode", func(g gpu) { say(p, "ECC support is already Enabled for GPU %s.\n", g.BusID) })
	case o.has("mig"):
		return each("MIG mode", func(g gpu) {
			say(p, "Warning: MIG mode is in pending enable state for GPU %s:In use by another client\n", g.BusID)
		})
	case o.has("lgc", "rgc", "ac", "rac"):
		return each("GPU clocks", func(g gpu) {
			say(p, "%s\n", pick(o.has("lgc"), "GPU clocks set to \"(gpuClkMin "+strings.Replace(o.get("lgc", ""), ",", ", gpuClkMax ", 1)+")\" for GPU "+g.BusID, "All done resetting clocks for GPU "+g.BusID))
		})
	case o.has("am", "ca", "p"):
		return each("accounting mode", func(gpu) {})
	case o.has("r"):
		if !root(p) {
			say(p, "GPU %s: Insufficient Permissions\n", sel[0].BusID)
			return 4, true
		}
		for _, g := range sel {
			if g.PID != 0 {
				say(p, "GPU %s: In use by another client\n", g.BusID)
				warn(p, "\n%d device(s) could not be reset because they are in use by other processes.", len(sel))
				return 255, true
			}
			say(p, "GPU %s was successfully reset.\n", g.BusID)
		}
		put(p, "All done.\n")
		return 0, true
	}
	return 0, false
}

func smiShow(p *shell.Proc, o *opts, sel []gpu, first bool, w *strings.Builder) int {
	m := p.Deps.Machine
	switch {
	case o.has("L"):
		for _, g := range sel {
			fmt.Fprintf(w, "GPU %d: %s (UUID: %s)\n", g.Index, m.GPUName, g.UUID)
		}
	case o.has("B"):
		w.WriteString("No excluded devices found.\n")
	case o.has("query-gpu"):
		return smiQuery(p, o, sel, first, w)
	case o.has("query-compute-apps"):
		return smiApps(p, o, sel, first, w)
	case o.has("query-supported-clocks", "query-retired-pages", "query-remapped-rows"):
		w.WriteString("[N/A]\n")
	case o.has("x"):
		smiXML(p, sel, w)
	case o.has("q", "d"):
		return smiFull(p, sel, o.get("d", ""), w)
	default:
		smiTable(p, sel, w)
	}
	return 0
}

const rule = "+-----------------------------------------+------------------------+----------------------+\n"
const wideRule = "+-----------------------------------------------------------------------------------------+\n"

// smiTable is the picture everybody knows. Every line is 91 columns.
func smiTable(p *shell.Proc, sel []gpu, w *strings.Builder) {
	m := p.Deps.Machine
	fmt.Fprintf(w, "%s       \n%s", p.Now().UTC().Format(time.ANSIC), wideRule)
	fmt.Fprintf(w, "| NVIDIA-SMI %-22s Driver Version: %-14s CUDA Version: %-8s |\n", m.Versions.Driver, m.Versions.Driver, m.Versions.CUDA)
	w.WriteString(rule + "| GPU  Name                 Persistence-M | Bus-Id          Disp.A | Volatile Uncorr. ECC |\n" +
		"| Fan  Temp   Perf          Pwr:Usage/Cap |           Memory-Usage | GPU-Util  Compute M. |\n" +
		"|                                         |                        |               MIG M. |\n" +
		"|=========================================+========================+======================|\n")
	for _, g := range sel {
		c := map[string]string{"Exclusive_Process": "E. Process"}[g.Compute]
		if c == "" {
			c = g.Compute
		}
		name := m.GPUName
		if len(name) > 27 {
			name = name[:24] + "..."
		}
		fmt.Fprintf(w, "| %3d  %-27s    On  |   %s Off |                    0 |\n", g.Index, name, g.BusID)
		fmt.Fprintf(w, "| N/A   %2dC    P0          %5dW / %4dW | %7dMiB / %6dMiB |    %3d%% %12s |\n", g.TempC, int(g.PowerW), int(g.Limit), g.MemUsedMiB, m.GPUMemMiB, g.UtilPct, c)
		w.WriteString("|                                         |                        |             Disabled |\n" + rule)
	}
	w.WriteString("\n" + wideRule)
	w.WriteString("| Processes:                                                                              |\n" +
		"|  GPU   GI   CI              PID   Type   Process name                        GPU Memory |\n" +
		"|        ID   ID                                                               Usage      |\n" +
		"|=========================================================================================|\n")
	n := 0
	for _, g := range sel {
		for _, u := range g.users {
			fmt.Fprintf(w, "| %4d   N/A  N/A %15d      C   %-33s %9dMiB |\n", g.Index, u.PID, clipLeft(u.Name, 33), u.MiB)
			n++
		}
	}
	if n == 0 {
		w.WriteString("|  No running processes found                                                             |\n")
	}
	w.WriteString(wideRule)
}

func clipLeft(s string, n int) string {
	if len(s) > n {
		return "..." + s[len(s)-n+3:]
	}
	return s
}

// field is a column of --query-gpu.
type field struct {
	name, unit string // the header's name, when it differs from the one asked for, and the unit
	get        func(p *shell.Proc, g gpu) string
}

const deprecated = "[Requested functionality has been deprecated]"

var fields = map[string]field{}

func init() {
	fixed := func(v string) func(*shell.Proc, gpu) string { return func(*shell.Proc, gpu) string { return v } }
	add := func(get func(p *shell.Proc, g gpu) string, unit string, names ...string) {
		for _, n := range names {
			f := field{unit: unit, get: get}
			if n != names[0] {
				f.name = names[0]
			}
			fields[n] = f
		}
	}
	num := func(f func(p *shell.Proc, g gpu) int) func(*shell.Proc, gpu) string {
		return func(p *shell.Proc, g gpu) string { return strconv.Itoa(f(p, g)) }
	}
	watts := func(f func(p *shell.Proc, g gpu) float64) func(*shell.Proc, gpu) string {
		return func(p *shell.Proc, g gpu) string { return fmt.Sprintf("%.2f", f(p, g)) }
	}
	add(func(p *shell.Proc, _ gpu) string { return p.Now().UTC().Format("2006/01/02 15:04:05.000") }, "", "timestamp")
	add(func(p *shell.Proc, _ gpu) string { return p.Deps.Machine.Versions.Driver }, "", "driver_version", "gsp_firmware_version")
	add(func(p *shell.Proc, _ gpu) string { return strconv.Itoa(len(p.Deps.Machine.GPUs)) }, "", "count", "gpu_count")
	add(func(p *shell.Proc, _ gpu) string { return p.Deps.Machine.GPUName }, "", "name", "gpu_name")
	add(func(_ *shell.Proc, g gpu) string { return g.Serial }, "", "serial", "gpu_serial")
	add(func(_ *shell.Proc, g gpu) string { return g.UUID }, "", "uuid", "gpu_uuid")
	add(func(_ *shell.Proc, g gpu) string { return strconv.Itoa(g.Index) }, "", "index")
	add(func(_ *shell.Proc, g gpu) string { return g.BusID }, "", "pci.bus_id", "gpu_bus_id")
	add(fixed("0x0000"), "", "pci.domain")
	add(func(_ *shell.Proc, g gpu) string { return "0x" + g.BusID[9:11] }, "", "pci.bus")
	add(fixed("0x00"), "", "pci.device")
	add(func(p *shell.Proc, _ gpu) string { return "0x" + strings.ToUpper(p.Deps.Machine.GPUPCI[5:]) + "10DE" }, "", "pci.device_id")
	add(func(p *shell.Proc, _ gpu) string { return "0x" + subsystem(p) + "10DE" }, "", "pci.sub_device_id")
	gen := func(p *shell.Proc, _ gpu) string { return pick(world.B300(p.Deps.Machine), "6", "5") }
	for _, n := range []string{"pcie.link.gen.current", "pcie.link.gen.gpucurrent", "pcie.link.gen.max", "pcie.link.gen.gpumax", "pcie.link.gen.hostmax"} {
		add(gen, "", n)
	}
	add(fixed("16"), "", "pcie.link.width.current")
	add(fixed("16"), "", "pcie.link.width.max")
	add(fixed("Yes"), "", "display_attached")
	add(fixed("Disabled"), "", "display_active")
	add(fixed("Enabled"), "", "persistence_mode")
	add(fixed("None"), "", "addressing_mode")
	add(fixed("Disabled"), "", "accounting.mode")
	add(fixed("4000"), "", "accounting.buffer_size")
	add(fixed("[N/A]"), "", "driver_model.current")
	add(fixed("[N/A]"), "", "driver_model.pending")
	add(func(p *shell.Proc, _ gpu) string { return world.FirmwareOf(p.Deps.Machine).VBIOS }, "", "vbios_version")
	add(func(p *shell.Proc, _ gpu) string { return world.FirmwareOf(p.Deps.Machine).InfoROM }, "", "inforom.img", "inforom.image")
	add(fixed("2.1"), "", "inforom.oem")
	add(fixed("7.16"), "", "inforom.ecc")
	add(fixed("[N/A]"), "", "inforom.pwr", "inforom.power")
	add(fixed("None"), "", "gpu_recovery_action")
	add(fixed("[N/A]"), "%", "fan.speed")
	add(fixed("P0"), "", "pstate")
	add(func(_ *shell.Proc, g gpu) string {
		return pick(g.PID == 0, "0x0000000000000001", "0x0000000000000004")
	}, "", "clocks_event_reasons.active", "clocks_throttle_reasons.active")
	add(fixed("0x00000000000001FF"), "", "clocks_event_reasons.supported", "clocks_throttle_reasons.supported")
	for _, n := range []string{"hw_slowdown", "hw_thermal_slowdown", "hw_power_brake_slowdown", "sw_thermal_slowdown", "sync_boost", "applications_clocks_setting"} {
		add(fixed("Not Active"), "", "clocks_event_reasons."+n, "clocks_throttle_reasons."+n)
	}
	add(func(_ *shell.Proc, g gpu) string { return pick(g.PID == 0, "Active", "Not Active") }, "", "clocks_event_reasons.gpu_idle", "clocks_throttle_reasons.gpu_idle")
	add(func(_ *shell.Proc, g gpu) string { return pick(g.PID != 0, "Active", "Not Active") }, "", "clocks_event_reasons.sw_power_cap", "clocks_throttle_reasons.sw_power_cap")
	add(num(func(p *shell.Proc, _ gpu) int { return p.Deps.Machine.GPUMemMiB }), "MiB", "memory.total")
	add(fixed("735"), "MiB", "memory.reserved")
	add(num(func(_ *shell.Proc, g gpu) int { return g.MemUsedMiB }), "MiB", "memory.used")
	add(num(func(p *shell.Proc, g gpu) int { return p.Deps.Machine.GPUMemMiB - 734 - g.MemUsedMiB }), "MiB", "memory.free")
	add(func(_ *shell.Proc, g gpu) string { return g.Compute }, "", "compute_mode")
	add(func(p *shell.Proc, _ gpu) string { return pick(world.B300(p.Deps.Machine), "10.3", "10.0") }, "", "compute_cap")
	add(num(func(_ *shell.Proc, g gpu) int { return g.UtilPct }), "%", "utilization.gpu")
	add(num(func(_ *shell.Proc, g gpu) int { return g.MemUtilPct }), "%", "utilization.memory")
	for _, n := range []string{"encoder", "decoder", "jpeg", "ofa"} {
		add(fixed("0"), "%", "utilization."+n)
	}
	for _, n := range []string{"encoder.stats.sessionCount", "encoder.stats.averageFps", "encoder.stats.averageLatency"} {
		add(fixed("0"), "", n)
	}
	add(fixed("Enabled"), "", "ecc.mode.current")
	add(fixed("Enabled"), "", "ecc.mode.pending")
	for _, c := range []string{"corrected", "uncorrected"} {
		for _, s := range []string{"volatile", "aggregate"} {
			for _, u := range []string{"total", "device_memory", "dram", "sram"} {
				add(fixed("0"), "", "ecc.errors."+c+"."+s+"."+u)
			}
		}
	}
	for _, n := range []string{"retired_pages.single_bit_ecc.count", "retired_pages.double_bit.count", "retired_pages.pending", "gom.current", "gom.pending"} {
		add(fixed("[N/A]"), "", n)
	}
	add(fixed("3840"), "", "remapped_rows.histogram.max")
	for _, n := range []string{"high", "partial", "low", "none"} {
		add(fixed("0"), "", "remapped_rows.histogram."+n)
	}
	add(num(func(_ *shell.Proc, g gpu) int { return g.TempC }), "", "temperature.gpu")
	add(num(func(_ *shell.Proc, g gpu) int { return g.MemTempC }), "", "temperature.memory")
	add(num(func(_ *shell.Proc, g gpu) int { return 87 - g.TempC }), "", "temperature.gpu.tlimit")
	add(fixed(deprecated), "", "power.management")
	add(watts(func(_ *shell.Proc, g gpu) float64 { return g.PowerW }), "W", "power.draw")
	add(watts(func(_ *shell.Proc, g gpu) float64 { return g.PowerW }), "W", "power.draw.average")
	add(watts(func(_ *shell.Proc, g gpu) float64 { return instant(g) }), "W", "power.draw.instant")
	for _, n := range []string{"power.limit", "enforced.power.limit"} {
		add(watts(func(_ *shell.Proc, g gpu) float64 { return g.Limit }), "W", n)
	}
	for _, n := range []string{"power.default_limit", "power.max_limit"} {
		add(watts(func(p *shell.Proc, _ gpu) float64 { return float64(p.Deps.Machine.GPUPowerW) }), "W", n)
	}
	add(fixed("200.00"), "W", "power.min_limit")
	add(num(func(_ *shell.Proc, g gpu) int { return g.SMClockMHz }), "MHz", "clocks.current.graphics", "clocks.gr", "clocks.graphics")
	add(num(func(_ *shell.Proc, g gpu) int { return g.SMClockMHz }), "MHz", "clocks.current.sm", "clocks.sm")
	add(num(func(_ *shell.Proc, g gpu) int { return g.MemClkMHz }), "MHz", "clocks.current.memory", "clocks.mem", "clocks.memory")
	add(num(func(_ *shell.Proc, g gpu) int { return video(g) }), "MHz", "clocks.current.video", "clocks.video")
	for _, n := range []string{"clocks.applications.graphics", "clocks.applications.memory", "clocks.default_applications.graphics", "clocks.default_applications.memory", "display_mode"} {
		add(fixed(deprecated), pick(n == "display_mode", "", "MHz"), n)
	}
	add(num(func(p *shell.Proc, _ gpu) int { return maxSM(p) }), "MHz", "clocks.max.graphics", "clocks.max.gr")
	add(num(func(p *shell.Proc, _ gpu) int { return maxSM(p) }), "MHz", "clocks.max.sm")
	add(fixed("3996"), "MHz", "clocks.max.memory", "clocks.max.mem")
	add(fixed("Disabled"), "", "mig.mode.current")
	add(fixed("Disabled"), "", "mig.mode.pending")
	add(fixed("Enabled"), "", "gsp.mode.current")
	add(fixed("Enabled"), "", "gsp.mode.default")
	add(fixed("Completed"), "", "fabric.state")
	add(fixed("Success"), "", "fabric.status")
	add(func(p *shell.Proc, _ gpu) string { return p.Deps.Machine.Own().UUID("fabric") }, "", "fabric.cluster_uuid")
	add(num(func(_ *shell.Proc, g gpu) int { return g.Index + 1 }), "", "platform.module_id")
	add(fixed("Switch Connected"), "", "platform.peer_type")
}

func subsystem(p *shell.Proc) string { return world.AcceleratorOf(p.Deps.Machine).Subsystem }
func maxSM(p *shell.Proc) int        { return world.AcceleratorOf(p.Deps.Machine).MaxMHz }
func instant(g gpu) float64          { return g.PowerW * (1 + float64(g.UtilPct%5-2)/250) }
func video(g gpu) int                { return pick(g.PID == 0, 600, 1410) }

// format is --format's options.
type format struct{ csv, header, units bool }

func smiFormat(o *opts) format {
	f := format{header: true, units: true}
	for _, x := range strings.Split(o.get("format", ""), ",") {
		switch strings.TrimSpace(x) {
		case "csv":
			f.csv = true
		case "noheader":
			f.header = false
		case "nounits":
			f.units = false
		}
	}
	return f
}

func smiQuery(p *shell.Proc, o *opts, sel []gpu, first bool, w *strings.Builder) int {
	f := smiFormat(o)
	if !f.csv {
		w.WriteString("\"--format=\" switch is missing or is missing the \"csv\" format. Please run 'nvidia-smi -h' for help.\n\n")
		return 2
	}
	var names []string
	for _, n := range strings.Split(o.get("query-gpu", ""), ",") {
		n = strings.TrimSpace(n)
		if _, ok := fields[n]; !ok {
			fmt.Fprintf(w, "Field \"%s\" is not a valid field to query.\n\n", n)
			return 2
		}
		if names = append(names, n); len(names) > 512 {
			break
		}
	}
	if f.header && first {
		for i, n := range names {
			w.WriteString(pick(i > 0, ", ", ""))
			w.WriteString(pick(fields[n].name != "", fields[n].name, n))
			if u := fields[n].unit; u != "" {
				w.WriteString(" [" + u + "]")
			}
		}
		w.WriteByte('\n')
	}
	for _, g := range sel {
		for i, n := range names {
			v := fields[n].get(p, g)
			if u := fields[n].unit; u != "" && f.units && v[0] != '[' {
				v += " " + u
			}
			w.WriteString(pick(i > 0, ", ", "") + v)
		}
		w.WriteByte('\n')
	}
	return 0
}

func smiApps(p *shell.Proc, o *opts, sel []gpu, first bool, w *strings.Builder) int {
	f := smiFormat(o)
	if !f.csv {
		w.WriteString("\"--format=\" switch is missing or is missing the \"csv\" format. Please run 'nvidia-smi -h' for help.\n\n")
		return 2
	}
	names := strings.Split(o.get("query-compute-apps", ""), ",")
	names = names[:min(len(names), 64)]
	row := func(get func(n string) (string, bool)) bool {
		for i, n := range names {
			v, ok := get(strings.TrimSpace(n))
			if !ok {
				fmt.Fprintf(w, "Field \"%s\" is not a valid field to query.\n\n", strings.TrimSpace(n))
				return false
			}
			w.WriteString(pick(i > 0, ", ", "") + v)
		}
		w.WriteByte('\n')
		return true
	}
	known := func(g gpu, u box.Tenant, n string) (string, bool) {
		switch n {
		case "pid":
			return strconv.Itoa(u.PID), true
		case "process_name", "name":
			return u.Name, true
		case "used_gpu_memory", "used_memory":
			return strconv.Itoa(u.MiB) + pick(f.units, " MiB", ""), true
		}
		x, ok := fields[n]
		if !ok || !strings.HasPrefix(n, "gpu_") && n != "timestamp" {
			return "", false
		}
		return x.get(p, g), true
	}
	if !row(func(n string) (string, bool) {
		_, ok := known(sel[0], box.Tenant{}, n)
		switch n {
		case "used_memory", "used_gpu_memory":
			n = "used_gpu_memory [MiB]"
		case "name":
			n = "process_name"
		}
		return n, ok
	}) {
		return 2
	}
	if !f.header || !first {
		w.Reset()
	}
	for _, g := range sel {
		for _, u := range g.users {
			row(func(n string) (string, bool) { return known(g, u, n) })
		}
	}
	return 0
}

func smiMon(ctx context.Context, p *shell.Proc, which string, args []string) int {
	o, bad := getopt("i: c:,count d:,delay s:,select o:,options f: h,help", args)
	if bad != "" || o.has("h") {
		say(p, "\n    GPU statistics are displayed in scrolling format with one line\n    per sampling interval. Metrics to be monitored can be adjusted\n    based on the width of terminal window.\n\n    Usage: nvidia-smi %s [options]\n\n", which)
		return pick(bad != "", 2, 0)
	}
	if _, ok := selectGPUs(p, o.get("i", "")); !ok {
		put(p, "No devices were found\n")
		return 6
	}
	type col struct {
		head, unit string
		v          func(g gpu) string
	}
	n := func(f func(g gpu) int) func(gpu) string { return func(g gpu) string { return strconv.Itoa(f(g)) } }
	zero := func(gpu) string { return "0" }
	util := []col{{"sm", "%", n(func(g gpu) int { return g.UtilPct })}, {"mem", "%", n(func(g gpu) int { return g.MemUtilPct })}, {"enc", "%", zero}, {"dec", "%", zero}, {"jpg", "%", zero}, {"ofa", "%", zero}}
	groups := map[rune][]col{'p': {{"pwr", "W", n(func(g gpu) int { return int(g.PowerW) })}, {"gtemp", "C", n(func(g gpu) int { return g.TempC })}, {"mtemp", "C", n(func(g gpu) int { return g.MemTempC })}}, 'u': util,
		'c': {{"mclk", "MHz", n(func(g gpu) int { return g.MemClkMHz })}, {"pclk", "MHz", n(func(g gpu) int { return g.SMClockMHz })}}, 'v': {{"pviol", "%", n(func(g gpu) int { return g.UtilPct / 9 })}, {"tviol", "bool", zero}},
		'm': {{"fb", "MB", n(func(g gpu) int { return g.MemUsedMiB })}, {"bar1", "MB", n(func(gpu) int { return 9 })}, {"ccpm", "MB", zero}}, 'e': {{"sbecc", "errs", zero}, {"dbecc", "errs", zero}, {"pci", "errs", zero}},
		't': {{"rxpci", "MB/s", n(func(g gpu) int { return g.UtilPct * 10 })}, {"txpci", "MB/s", n(func(g gpu) int { return g.UtilPct * 12 })}}}
	var cols []col
	head, unit := "# gpu ", "# Idx "
	if which == "pmon" {
		cols = util
		head, unit = "# gpu         pid   type ", "# Idx           #    C/G "
	} else {
		for _, c := range o.get("s", "puc") {
			if len(cols) < 40 {
				cols = append(cols, groups[c]...)
			}
		}
	}
	for _, c := range cols {
		head += fmt.Sprintf("%6s ", c.head)
		unit += fmt.Sprintf("%6s ", c.unit)
	}
	if which == "pmon" {
		head, unit = head+"   command ", unit+"   name "
	}
	count := o.num("c", -1, -1, 1<<30)
	for k := 0; count < 0 || k < count; k++ {
		sel, _ := selectGPUs(p, o.get("i", ""))
		var b strings.Builder
		if k*len(sel)%40 == 0 {
			b.WriteString(head + "\n" + unit + "\n")
		}
		for _, g := range sel {
			fmt.Fprintf(&b, "%5d ", g.Index)
			if which == "pmon" {
				if len(g.users) == 0 {
					b.WriteString("         -     -      -      -      -      -      -      -    -              \n")
					continue
				}
				for i, u := range g.users[1:] {
					fmt.Fprintf(&b, "%11d     C %6d %6d      0      0      0      0    %-15s\n%5d ", u.PID, 40+i, 22, clip(path.Base(u.Name), 15), g.Index)
				}
				fmt.Fprintf(&b, "%11d     C ", g.PID)
			}
			for _, c := range cols {
				fmt.Fprintf(&b, "%6s ", c.v(g))
			}
			if which == "pmon" {
				fmt.Fprintf(&b, "   %-15s", clip(g.Proc, 15))
			}
			b.WriteByte('\n')
		}
		if !put(p, b.String()) {
			return 1
		}
		if k+1 != count && !p.Sleep(ctx, time.Duration(o.num("d", 1, 1, 60))*time.Second) {
			return 130
		}
	}
	return 0
}

func gpustat(_ context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	c := func(code, s string) string {
		if p.IsTTY(1) {
			return "\x1b[" + code + "m" + s + "\x1b(B\x1b[m"
		}
		return s
	}
	say(p, "%s  %s  %s\n", c("1;37", fmt.Sprintf("%-26s", m.Hostname)), p.Now().UTC().Format(time.ANSIC), c("1;30", m.Versions.Driver))
	for _, g := range gpus(p) {
		who := ""
		for _, u := range g.users {
			who += fmt.Sprintf(" root(%dM)", u.MiB)
		}
		say(p, "%s %s | %s, %s | %s / %d MB |%s\n", c("36", fmt.Sprintf("[%d]", g.Index)), c("34", m.GPUName), c("31", fmt.Sprintf("%d°C", g.TempC)), c("32", fmt.Sprintf("%3d %%", g.UtilPct)), c("1;33", fmt.Sprintf("%6d", g.MemUsedMiB)), m.GPUMemMiB, who)
	}
	return 0
}

func nvtop(ctx context.Context, p *shell.Proc) int {
	if o, ok := parse(p, "v,version h,help d: C,no-color s,snapshot"); !ok {
		return 1
	} else if o.has("v") {
		put(p, "nvtop version 3.0.2\n")
		return 0
	}
	if !p.IsTTY(1) {
		warn(p, "Error opening terminal: unknown.")
		return 1
	}
	m := p.Deps.Machine
	return screen(ctx, p, time.Second, func(cols, rows int) string {
		var b strings.Builder
		sel := gpus(p)
		for _, g := range sel {
			bar := func(v, of, w int) string {
				n := v * w / max(1, of)
				return "[" + strings.Repeat("|", n) + strings.Repeat(" ", w-n) + "]"
			}
			b.WriteString(clip(fmt.Sprintf(" \x1b[36mDevice %d\x1b[0m [%s] PCIe GEN %d@16x RX: %.2f GiB/s TX: %.2f GiB/s", g.Index, m.GPUName, pick(world.B300(m), 6, 5), float64(g.UtilPct)/108, float64(g.UtilPct)/86), cols+8) + "\n")
			b.WriteString(clip(fmt.Sprintf(" GPU %4dMHz MEM %4dMHz TEMP %3d°C FAN N/A%% POW %4d / %4d W", g.SMClockMHz, g.MemClkMHz, g.TempC, int(g.PowerW), int(g.Limit)), cols) + "\n")
			w := max(8, cols/2-24)
			b.WriteString(clip(fmt.Sprintf(" GPU%s %3d%%  MEM%s %.1fGi/%.1fGi", bar(g.UtilPct, 100, w), g.UtilPct, bar(g.MemUsedMiB, m.GPUMemMiB, w), float64(g.MemUsedMiB)/1024, float64(m.GPUMemMiB)/1024), cols) + "\n")
		}
		b.WriteString("\x1b[30;46m" + clip(fmt.Sprintf("%-*s", cols, "    PID USER DEV    TYPE  GPU        GPU MEM    CPU  HOST MEM Command"), cols) + "\x1b[0m\n")
		for _, g := range sel {
			for _, u := range g.users {
				b.WriteString(clip(fmt.Sprintf("%7d root %3d Compute %3d%% %6dMiB %3d%% %5d%%   %4dMiB %s", u.PID, g.Index, g.UtilPct, u.MiB, u.MiB*100/m.GPUMemMiB, 104, 7020, u.Name), cols) + "\n")
			}
		}
		l := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
		return strings.Join(l[:min(len(l), max(1, rows-1))], "\n") + "\nF2Setup F6Sort F9Kill F10Quit"
	})
}

func nvcc(ctx context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args, "--version") || slices.Contains(p.Args, "-V") {
		put(p, "nvcc: NVIDIA (R) Cuda compiler driver\nCopyright (c) 2005-2025 NVIDIA Corporation\nBuilt on Wed_Aug_20_01:58:59_PM_PDT_2025\nCuda compilation tools, release 13.0, V13.0.88\nBuild cuda_13.0.r13.0/compiler.36424714_0\n")
		return 0
	}
	if st, ok := buildSample(ctx, p); ok {
		return st
	}
	var args []string
	files, plain := 0, true
	var first [2]string        // of those files: its name and its text
	asC := map[string]string{} // what was made of a .cu file, by where it is for the moment
	defer func() {
		for f := range asC {
			_ = p.FS.Remove(f)
		}
	}()
	for i := 0; i < len(p.Args); i++ {
		a := p.Args[i]
		name, _, _ := strings.Cut(a, "=")
		switch {
		case !strings.HasPrefix(a, "-"):
			if ext := path.Ext(a); slices.Contains([]string{".c", ".cu", ".cpp", ".cc", ".cxx"}, ext) {
				if _, err := p.FS.Stat(p.Path(a)); err != nil {
					warn(p, "nvcc fatal   : Could not open input file '%s': No such file or directory", clip(a, 200))
					return 1
				}
				if ext == ".cu" {
					b, _ := p.FS.ReadFile(p.Path(a))
					if text, ok := kernels(string(b)); ok {
						name := strings.TrimSuffix(path.Base(a), ext)
						f := fmt.Sprintf("/tmp/tmpxft_%08x_00000000-%d_%s.c", p.PID, len(asC), clip(name, 100))
						if p.FS.WriteFile(f, []byte(cc.CUDA+"\n#line 1 \""+a+"\"\n"+text), 0o600) == nil {
							if asC[f] = name + ".o"; first[0] == "" {
								first = [2]string{clip(a, 200), string(b)}
							}
							args = append(args, "-xc", f, "-xnone")
							files++
							continue
						}
					}
					plain = false
					args = append(args, "-xc++", a, "-xnone")
					files++
					continue
				}
				plain = plain && ext == ".c"
			}
			files++
			args = append(args, a)
		case slices.Contains([]string{"-arch", "--gpu-architecture", "-gencode", "--generate-code", "-code", "--gpu-code", "-Xcompiler", "--compiler-options", "-Xlinker", "--linker-options", "-Xptxas", "-Xnvlink", "-ccbin", "--compiler-bindir", "-x", "--language", "-t", "--threads", "-maxrregcount"}, name):
			if name == a { // what it is for comes next, and is not for the host's compiler
				i++
			}
		case a == "-o" || a == "-I" || a == "-L" || a == "-l" || a == "-D" || a == "--output-file":
			if i++; i >= len(p.Args) {
				warn(p, "nvcc fatal   : '%s' expects one argument", a)
				return 1
			}
			args = append(args, map[bool]string{true: "-o", false: a}[a == "--output-file"], p.Args[i])
		case a == "--compile":
			args = append(args, "-c")
		case a == "-c" || a == "-E" || a == "-g" || a == "-shared" || a == "-w" || a == "-lm" || regexp.MustCompile(`^-([IDLlUO]|std=|m64$)`).MatchString(a):
			args = append(args, a)
		case strings.HasPrefix(a, "-W") || strings.HasPrefix(a, "-f") && a != "-fast-math" && a != "-fPIC":
			warn(p, "nvcc fatal   : Unknown option '%s'", clip(a, 200))
			return 1
		}
	}
	if files == 0 {
		warn(p, "nvcc fatal   : No input files specified; use option --help for more information")
		return 1
	}
	if len(asC) > 0 {
		args = append(args, "-w", "-lm")
		if len(asC) == 1 && slices.Contains(args, "-c") && !slices.Contains(args, "-o") {
			for _, o := range asC {
				args = append(args, "-o", o)
			}
		}
	}
	// The host's compiler has what is not for the GPU. The front end for the rest is one that this server never gets through.
	q, says := *p, strings.Builder{}
	q.Stderr = &says
	st := q.Exec(ctx, map[bool]string{true: "gcc", false: "g++"}[plain], args...)
	if strings.Contains(says.String(), "terminated program cc1plus") || st != 0 && len(asC) > 0 {
		if s := front(says.String(), first[0], first[1]); s != "" && plain {
			_, _ = io.WriteString(p.Stderr, s)
			return 1
		}
		warn(p, "nvcc error   : 'cudafe++' died due to signal 9 (Kill signal)")
		return 9
	}
	_, _ = io.WriteString(p.Stderr, says.String())
	return st
}
