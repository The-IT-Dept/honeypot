package sys

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// The programs by which people find out what a GPU is worth. What they say is what the rest of this machine says of its
// GPUs, less for one that somebody else keeps busy, and while they run nvidia-smi shows them at work.

// device is a GPU that CUDA shows a program.
type device struct {
	gpu
	host int // the number that nvidia-smi has for it
	free int // MiB
}

func (d device) busy() bool { return d.UtilPct > 20 }

// share is how much of its speed a GPU has left for one more.
func (d device) share() float64 { return pick(d.busy(), 0.46, 0.985) + float64(d.host%4)/200 }

// cuda lists the GPUs that a program finds, in its own numbers.
func cuda(p *shell.Proc) (l []device) {
	all, kept := gpus(p), world.AcceleratorOf(p.Deps.Machine).Kept
	for n, i := range box.Visible(p) {
		d := device{gpu: all[i], host: i, free: max(0, p.Deps.Machine.GPUMemMiB-kept-all[i].MemUsedMiB)}
		d.Index = n
		l = append(l, d)
	}
	return l
}

// toil has GPUs work for a program, which holds mib of each, and waits for them. Whoever is asked stops when the visitor does.
func toil(ctx context.Context, p *shell.Proc, l []device, mib, load int, d time.Duration) bool {
	grip(p, l, mib, load, d)
	return pause(ctx, p, d)
}

func grip(p *shell.Proc, l []device, mib, load int, d time.Duration) {
	now := p.Now()
	var grips []shell.Grip
	for _, x := range l {
		grips = append(grips, shell.Grip{GPU: x.host, MiB: 516 + mib, Load: load, From: now, Until: now.Add(d + 200*time.Millisecond)})
	}
	box.Hold(p, grips)
}

func noCUDA(p *shell.Proc) bool { return len(cuda(p)) == 0 }

// cudaTool is one of them, by its name.
func cudaTool(ctx context.Context, p *shell.Proc, n string) int {
	defer box.Hold(p, nil)
	switch n {
	case "deviceQuery":
		return deviceQuery(ctx, p)
	case "bandwidthTest":
		return bandwidthTest(ctx, p)
	case "nvbandwidth":
		return nvbandwidth(ctx, p)
	case "gpu_burn":
		return gpuBurn(ctx, p)
	case "nbody":
		return nbody(ctx, p)
	case "clinfo":
		return clinfo(p)
	}
	return vectorAdd(ctx, p)
}

func deviceQuery(ctx context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	a, l := world.AcceleratorOf(m), cuda(p)
	say(p, "%s Starting...\n\n CUDA Device Query (Runtime API) version (CUDART static linking)\n\n", p.Name)
	if len(l) == 0 {
		put(p, "cudaGetDeviceCount returned 100\n-> no CUDA-capable device is detected\nResult = FAIL\n")
		return 1
	}
	if !toil(ctx, p, l[:1], 0, 0, 400*time.Millisecond) {
		return 130
	}
	say(p, "Detected %d CUDA Capable device(s)\n", len(l))
	v := m.Versions.CUDA
	mib := m.GPUMemMiB - a.Kept
	for _, d := range l {
		say(p, "\nDevice %d: \"%s\"\n", d.Index, m.GPUName)
		row := func(k, f string, x ...any) { say(p, "  %-46s "+f+"\n", append([]any{k + ":"}, x...)...) }
		say(p, "  CUDA Driver Version / Runtime Version          %s / %s\n", v, v)
		row("CUDA Capability Major/Minor version number", "10.%d", a.Minor)
		row("Total amount of global memory", "%d MBytes (%d bytes)", mib, int64(mib)<<20)
		say(p, "  (%03d) Multiprocessors, (128) CUDA Cores/MP:    %d CUDA Cores\n", a.Units, a.Units*128)
		row("GPU Max Clock rate", "%d MHz (%.2f GHz)", a.MaxMHz, float64(a.MaxMHz)/1000)
		row("Memory Clock rate", "%d Mhz (%.2f GHz)", a.MemMHz, float64(a.MemMHz)/1000)
		row("Memory Bus Width", "%d-bit", a.BusBits)
		row("L2 Cache Size", "%d bytes", a.CacheMiB<<20)
		put(p, "  Maximum Texture Dimension Size (x,y,z)         1D=(131072), 2D=(131072, 65536), 3D=(16384, 16384, 16384)\n  Maximum Layered 1D Texture Size, (num) layers  1D=(32768), 2048 layers\n  Maximum Layered 2D Texture Size, (num) layers  2D=(32768, 32768), 2048 layers\n")
		for _, x := range [][2]string{{"Total amount of constant memory", "65536 bytes"}, {"Total amount of shared memory per block", "49152 bytes"}, {"Total shared memory per multiprocessor", "233472 bytes"}, {"Total number of registers available per block", "65536"}, {"Warp size", "32"}, {"Maximum number of threads per multiprocessor", "2048"}, {"Maximum number of threads per block", "1024"},
			{"Max dimension size of a thread block (x,y,z)", "(1024, 1024, 64)"}, {"Max dimension size of a grid size    (x,y,z)", "(2147483647, 65535, 65535)"}, {"Maximum memory pitch", "2147483647 bytes"}, {"Texture alignment", "512 bytes"}, {"Concurrent copy and kernel execution", "Yes with 11 copy engine(s)"}, {"Run time limit on kernels", "No"}, {"Integrated GPU sharing Host Memory", "No"},
			{"Support host page-locked memory mapping", "Yes"}, {"Alignment requirement for Surfaces", "Yes"}, {"Device has ECC support", "Enabled"}, {"Device supports Unified Addressing (UVA)", "Yes"}, {"Device supports Managed Memory", "Yes"}, {"Device supports Compute Preemption", "Yes"}, {"Supports Cooperative Kernel Launch", "Yes"}} {
			say(p, "  %-46s%s%s\n", x[0]+":", pick(strings.HasPrefix(x[0], "Max dimension"), "", " "), x[1])
		}
		row("Device PCI Domain ID / Bus ID / location ID", "0 / %d / 0", world.Bus(d.BusID))
		put(p, "  Compute Mode:\n     < "+pick(d.Compute == "Exclusive_Process", "Exclusive Process (many threads in one process is able to use ::cudaSetDevice() with this device)", "Default (multiple host threads can use ::cudaSetDevice() with device simultaneously)")+" >\n")
	}
	if len(l) > 1 {
		for _, x := range l {
			for _, y := range l {
				if x.Index != y.Index {
					say(p, "> Peer access from %s (GPU%d) -> %s (GPU%d) : Yes\n", m.GPUName, x.Index, m.GPUName, y.Index)
				}
			}
		}
	}
	say(p, "\ndeviceQuery, CUDA Driver = CUDART, CUDA Driver Version = %s, CUDA Runtime Version = %s, NumDevs = %d\nResult = PASS\n", v, v, len(l))
	return 0
}

func bandwidthTest(ctx context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	a, l := world.AcceleratorOf(m), cuda(p)
	val := func(k string) (string, bool) {
		for _, x := range p.Args {
			if n, v, _ := strings.Cut(strings.TrimLeft(x, "-"), "="); n == k {
				return v, true
			}
		}
		return "", false
	}
	put(p, "[CUDA Bandwidth Test] - Starting...\nRunning on...\n\n")
	if len(l) == 0 {
		put(p, "cudaGetDeviceCount returned 100\n-> no CUDA-capable device is detected\n")
		return 1
	}
	at := l[:1]
	switch v, ok := val("device"); {
	case ok && v == "all":
		put(p, "\n!!!!!Cumulative Bandwidth to be computed from all the devices !!!!!!\n\n")
		at = l
	case ok:
		if i, err := strconv.Atoi(v); err == nil && i >= 0 && i < len(l) {
			at = l[i : i+1]
		} else {
			say(p, "\n!!!!!Invalid GPU number %d given hence default gpu %d will be used !!!!!\n", i, 0)
		}
	}
	for _, d := range at {
		say(p, " Device %d: %s\n", d.Index, m.GPUName)
	}
	put(p, " Quick Mode\n\n")
	_, h2d := val("htod")
	_, d2h := val("dtoh")
	_, d2d := val("dtod")
	mode, _ := val("memory")
	all := !h2d && !d2h && !d2d
	for _, x := range []struct {
		on   bool
		name string
		rate float64
	}{{h2d, "Host to Device", a.Host}, {d2h, "Device to Host", a.Host * 1.012}, {d2d, "Device to Device", a.Memory * 0.42}} {
		if !all && !x.on {
			continue
		}
		if !toil(ctx, p, at, 64, 30, 700*time.Millisecond) {
			return 130
		}
		sum := 0.0
		for _, d := range at {
			sum += x.rate / 1e9 * pick(x.name == "Device to Device", d.share(), 0.97+0.03*d.share()) * pick(mode == "pageable" && x.name != "Device to Device", 0.31, 1)
		}
		say(p, " %s Bandwidth, %d Device(s)\n %s Memory Transfers\n   Transfer Size (Bytes)\tBandwidth(GB/s)\n   32000000\t\t\t%.1f\n\n", x.name, len(at), pick(mode == "pageable", "PAGEABLE", "PINNED"), sum)
	}
	put(p, "Result = PASS\n\nNOTE: The CUDA Samples are not meant for performance measurements. Results may vary when GPU Boost is enabled.\n")
	return 0
}

// bandwidths are the tests of nvbandwidth: what the rows are, which way it goes and how much of which speed it gets.
var bandwidths = []struct {
	name, what string
	kind       string // "host" one row for the CPU, "pairs" GPU by GPU, "all" one row for all at once, "ns" a latency
	part       float64
	links      bool
}{
	{"host_to_device_memcpy_ce", "memcpy CE CPU(row) -> GPU(column)", "host", 1, false}, {"device_to_host_memcpy_ce", "memcpy CE CPU(row) <- GPU(column)", "host", 1.01, false},
	{"host_to_device_bidirectional_memcpy_ce", "memcpy CE CPU(row) <-> GPU(column)", "host", 0.93, false}, {"device_to_host_bidirectional_memcpy_ce", "memcpy CE CPU(row) <-> GPU(column)", "host", 0.94, false},
	{"device_to_device_memcpy_read_ce", "memcpy CE GPU(row) -> GPU(column)", "pairs", 1, true}, {"device_to_device_memcpy_write_ce", "memcpy CE GPU(row) <- GPU(column)", "pairs", 1.002, true},
	{"device_to_device_bidirectional_memcpy_read_ce", "memcpy CE GPU(row) <-> GPU(column) Total", "pairs", 1.97, true}, {"device_to_device_bidirectional_memcpy_write_ce", "memcpy CE GPU(row) <-> GPU(column) Total", "pairs", 1.98, true},
	{"all_to_host_memcpy_ce", "memcpy CE CPU(row) <- GPU(column)", "host", 0.98, false}, {"all_to_host_bidirectional_memcpy_ce", "memcpy CE CPU(row) <-> GPU(column)", "host", 0.88, false},
	{"host_to_all_memcpy_ce", "memcpy CE CPU(row) -> GPU(column)", "host", 0.98, false}, {"host_to_all_bidirectional_memcpy_ce", "memcpy CE CPU(row) <-> GPU(column)", "host", 0.88, false},
	{"all_to_one_write_ce", "memcpy CE All Gpus -> GPU(column) total", "all", 1, true}, {"all_to_one_read_ce", "memcpy CE All Gpus <- GPU(column) total", "all", 1, true},
	{"one_to_all_write_ce", "memcpy CE GPU(column) -> All GPUs total", "all", 1, true}, {"one_to_all_read_ce", "memcpy CE GPU(column) <- All GPUs total", "all", 1, true},
	{"host_device_latency_sm", "memory latency SM CPU(row) <-> GPU(column)", "ns", 1, false}, {"device_to_device_latency_sm", "Device to Device Latency SM GPU(row) <-> GPU(column)", "nspairs", 1, false}, {"device_local_copy", "memcpy local GPU(column)", "all", 0, false},
}

func nvbandwidth(ctx context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	a, l := world.AcceleratorOf(m), cuda(p)
	put(p, "nvbandwidth Version: v0.8\nBuilt from Git version: v0.8\n\n")
	o, bad := getopt("h,help l,list t:,testcase p:,testcasePrefixes v,verbose s,skipVerification d,disableAffinity i:,testSamples b:,bufferSize m,useMean j,json", p.Args)
	switch {
	case bad != "":
		warn(p, "ERROR: unrecognised option '%s'", bad)
		return 1
	case o.has("h"):
		put(p, "nvbandwidth CLI:\n  -h [ --help ]            Produce help message\n  -b [ --bufferSize ] arg  Memcpy buffer size in MiB\n  -l [ --list ]            List available testcases\n  -t [ --testcase ] arg    Testcase(s) to run (by name or index)\n  -p [ --testcasePrefixes ] arg\n                           Testcase(s) to run (by prefix)\n  -v [ --verbose ]         Verbose output\n  -s [ --skipVerification ]\n                           Skips data verification after copy\n  -d [ --disableAffinity ] Disable automatic CPU affinity control\n  -i [ --testSamples ] arg Iterations of the benchmark\n  -m [ --useMean ]         Use mean instead of median for results\n  -j [ --json ]            Print output in json format instead of plain text.\n\n")
		return 0
	case o.has("l"):
		put(p, "Index, Name:\n\tDescription\n=======================\n")
		for i, x := range bandwidths {
			say(p, "%d, %s:\n\t%s %s.\n\n", i, x.name, x.what, pick(strings.HasPrefix(x.kind, "ns"), "in ns", "bandwidth in GB/s"))
		}
		return 0
	}
	if len(l) == 0 {
		warn(p, "[CUDA_ERROR_NO_DEVICE] no CUDA-capable device is detected in expression cuInit(0) in main() : nvbandwidth.cpp:389")
		return 1
	}
	wanted := append(o.all("t"), pick(o.has("t"), o.args, nil)...)
	for _, w := range wanted {
		if i, err := strconv.Atoi(w); !slices.ContainsFunc(bandwidths, func(x struct {
			name, what, kind string
			part             float64
			links            bool
		}) bool {
			return x.name == w
		}) && (err != nil || i < 0 || i >= len(bandwidths)) {
			warn(p, "Testcase %s not found!", clip(w, 100))
			return 1
		}
	}
	f := strings.Split(m.Versions.CUDA+".0", ".")
	say(p, "CUDA Runtime Version: %s%s0000\nCUDA Driver Version: %[1]s%[2]s0000\nDriver Version: %[3]s\n\n%[4]s\n", f[0], f[1][:1], m.Versions.Driver, p.Deps.Nodename())
	for _, d := range l {
		say(p, "Device %d: %s (%s)\n", d.Index, m.GPUName, strings.TrimSuffix(d.BusID, ".0"))
	}
	put(p, "\n")
	for i, x := range bandwidths {
		if len(wanted) > 0 && !slices.Contains(wanted, x.name) && !slices.Contains(wanted, strconv.Itoa(i)) || o.has("p") && !strings.HasPrefix(x.name, o.get("p", "")) {
			continue
		}
		pairs := strings.HasSuffix(x.kind, "pairs")
		if len(l) < 2 && (pairs || x.links) {
			say(p, "Running %s.\nWaived: \n\n", x.name)
			continue
		}
		say(p, "Running %s.\n", x.name)
		if !toil(ctx, p, l, 1024, 42, pick(pairs, 2200*time.Millisecond, 1100*time.Millisecond)) {
			return 130
		}
		line, sum := "", 0.0
		for c := range l {
			line += fmt.Sprintf("%10d", c)
		}
		say(p, "%s %s\n  %s\n", x.what, pick(strings.HasPrefix(x.kind, "ns"), "(ns)", "bandwidth (GB/s)"), line)
		for r := range pick(pairs, len(l), 1) {
			row := fmt.Sprintf("%2d", r)
			for c, d := range l {
				if pairs && r == c {
					row += fmt.Sprintf("%10s", "N/A")
					continue
				}
				v := x.part
				switch {
				case x.kind == "ns":
					v = 580 + float64(d.host*3)
				case x.kind == "nspairs":
					v = 690 + float64((r*5+c*7)%23)
				case x.links:
					v *= a.Links / 1e9 * (0.97 + 0.03*d.share())
				case x.part == 0:
					v = a.Memory / 1e9 * 0.42 * d.share()
				default:
					v *= a.Host / 1e9 * (0.97 + 0.03*d.share())
				}
				v *= 1 + float64(m.Seed.Int(fmt.Sprintf("nvb/%d/%d/%d", i, r, d.host), 80)-40)/20000
				sum += v
				row += fmt.Sprintf("%10.2f", v)
			}
			put(p, row+"\n")
		}
		say(p, "\nSUM %s %.2f\n\n", x.name, sum)
	}
	put(p, "NOTE: The reported results may not reflect the full capabilities of the platform.\nPerformance can vary with software drivers, hardware clocks, and system topology.\n\n")
	return 0
}

func gpuBurn(ctx context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	a, l := world.AcceleratorOf(m), cuda(p)
	if len(l) == 0 {
		put(p, "Run length not specified in the command line. Using compare file: compare.fatbin\nBurning for 10 seconds.\n")
		warn(p, "Couldn't init CUDA: Error in \"init\": no CUDA-capable device is detected")
		return 1
	}
	secs, doubles, tensor, only, use, given := 10, false, false, -1, 0, false
	for i := 0; i < len(p.Args); i++ {
		next := func(short string) string {
			if v := strings.TrimPrefix(p.Args[i], short); v != "" {
				return v
			}
			i++
			return append(slices.Clone(p.Args), "", "")[i]
		}
		switch x := p.Args[i]; {
		case strings.HasPrefix(x, "-h"):
			put(p, "GPU Burn\nUsage: gpu-burn [OPTIONS] [TIME]\n\n-m X\tUse X MB of memory.\n-m N%\tUse N% of the available GPU memory.  Default is 90%\n-d\tUse doubles\n-tc\tTry to use Tensor cores\n-l\tLists all GPUs in the system\n-i N\tExecute only on GPU N\n-c FILE\tUse FILE as compare kernel.  Default is compare.fatbin\n-h\tShow this help message\n")
			return 0
		case strings.HasPrefix(x, "-l"):
			for _, d := range l {
				say(p, "ID %d: %s, %dMB\n", d.Index, m.GPUName, int64(m.GPUMemMiB-a.Kept)<<20/1_000_000)
			}
			return 0
		case x == "-d":
			doubles = true
		case x == "-tc":
			tensor = true
		case strings.HasPrefix(x, "-stts"):
			next("-stts")
		case strings.HasPrefix(x, "-m"):
			v := next("-m")
			n, err := strconv.Atoi(strings.TrimSuffix(v, "%"))
			if err != nil || n <= 0 {
				warn(p, "Syntax error near -m")
				return 22
			}
			use = pick(strings.HasSuffix(v, "%"), -n, n)
		case strings.HasPrefix(x, "-i"):
			only, _ = strconv.Atoi(next("-i"))
		case strings.HasPrefix(x, "-c"):
			next("-c")
		default:
			secs, _ = strconv.Atoi(x)
			given = true
		}
	}
	say(p, "%sUsing compare file: compare.fatbin\nBurning for %d seconds.\n", pick(given, "", "Run length not specified in the command line. "), secs)
	for _, d := range gpus(p) {
		say(p, "GPU %d: %s (UUID: %s)\n", d.Index, m.GPUName, d.UUID)
	}
	if only >= len(l) || only < -1 {
		warn(p, "Couldn't init a GPU test: Error in \"init\": invalid device ordinal")
		return 1
	}
	if only >= 0 {
		l = l[only : only+1]
	}
	size := pick(doubles, 8, 4) * 8192 * 8192
	used, calls := 0, make([]int, len(l))
	for _, d := range l {
		mib := pick(use > 0, use, d.free*pick(use < 0, -use, 90)/100)
		if mib > d.free || mib<<20 < 3*size {
			say(p, "Initialized device %d with %d MB of memory (%d MB available, using %d MB of it), using %s\n", d.Index, m.GPUMemMiB-a.Kept, d.free, mib, pick(doubles, "DOUBLES", "FLOATS"))
			warn(p, "Failure during compute: Error in \"C alloc\": out of memory\n\nNo clients are alive!  Aborting")
			return 123
		}
		used = max(used, mib)
		say(p, "Initialized device %d with %d MB of memory (%d MB available, using %d MB of it), using %s%s\nResults are %d bytes each, thus performing %d iterations\n", d.Index, m.GPUMemMiB-a.Kept, d.free, mib, pick(doubles, "DOUBLES", "FLOATS"), pick(tensor, ", using Tensor Cores", ""), size, mib<<20/size-2)
	}
	speed := pick(doubles, a.FP64, a.FP32) * 0.93
	const each = 2 * 8192 * 8192 * 8192 // operations in one product
	const step = 2 * time.Second
	secs = max(min(secs, 7*24*3600), 1)
	grip(p, l, used, 100, time.Duration(secs)*time.Second)
	for at := time.Duration(0); at < time.Duration(secs)*time.Second; {
		d := min(step, time.Duration(secs)*time.Second-at)
		if !pause(ctx, p, d) {
			return 130
		}
		at += d
		var done, bad, temps []string
		now := gpus(p)
		for i, x := range l {
			calls[i] += int(speed * x.share() * d.Seconds() / each)
			done = append(done, fmt.Sprintf("%d (%.0f Gflop/s) ", calls[i], speed*x.share()/1e9))
			bad = append(bad, "0 ")
			temps = append(temps, fmt.Sprintf("%d C ", now[x.host].TempC))
		}
		say(p, "\r%.1f%%  proc'd: %s  errors: %s  temps: %s", at.Seconds()*100/float64(secs), strings.Join(done, "/ "), strings.Join(bad, "/ "), strings.Join(temps, "/ "))
	}
	put(p, "\n\nKilling processes with SIGTERM (soft kill)\n")
	for _, d := range l {
		say(p, "Freed memory for dev %d\nUninitted cublas\n", d.Index)
	}
	say(p, "done\n\nTested %d GPUs:\n", len(l))
	for i := range l {
		say(p, "\tGPU %d: OK\n", i)
	}
	return 0
}

func nbody(ctx context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	a, l := world.AcceleratorOf(m), cuda(p)
	bodies, count, double, bench := 0, 1, false, false
	for _, x := range p.Args {
		n, v, _ := strings.Cut(strings.TrimLeft(x, "-"), "=")
		switch i, _ := strconv.Atoi(v); n {
		case "numbodies":
			bodies = min(max(i, 1), 1<<24)
		case "numdevices":
			count = max(i, 1)
		case "fp64":
			double = true
		case "benchmark":
			bench = true
		}
	}
	put(p, "Run \"nbody -benchmark [-numbodies=<numBodies>]\" to measure performance.\n\nNOTE: The CUDA Samples are not meant for performance measurements. Results may vary when GPU Boost is enabled.\n\n")
	if !bench {
		put(p, "freeglut (nbody): failed to open display ''\n")
		return 1
	}
	if count > len(l) {
		say(p, "Error: only %d Devices available, %d requested.  Exiting.\n", len(l), count)
		return 1
	}
	say(p, "> Windowed mode\n> Simulation data stored in video memory\n> %s precision floating point simulation\n> %d Devices used for simulation\n", pick(double, "Double", "Single"), count)
	for range count {
		say(p, "> Compute 10.%d CUDA device: [%s]\n", a.Minor, m.GPUName)
	}
	if bodies == 0 {
		bodies = a.Units * 1024 * count
	}
	each := pick(double, 30, 20)
	rate := 0.0
	for _, d := range l[:count] {
		rate += pick(double, a.FP64*0.52, a.FP32*1.31) * d.share() / float64(each)
	}
	took := float64(bodies) * float64(bodies) * 10 / rate
	if !toil(ctx, p, l[:count], 96, 99, time.Duration(min(took, 60)*float64(time.Second))+900*time.Millisecond) {
		return 130
	}
	say(p, "number of bodies = %d\n%[1]d bodies, total time for 10 iterations: %.3[2]f ms\n= %.3[3]f billion interactions per second\n= %.3[4]f %[5]s-precision GFLOP/s at %[6]d flops per interaction\n", bodies, took*1000, rate/1e9, rate*float64(each)/1e9, pick(double, "double", "single"), each)
	return 0
}

func vectorAdd(ctx context.Context, p *shell.Proc) int {
	put(p, "[Vector addition of 50000 elements]\n")
	l := cuda(p)
	if len(l) == 0 {
		warn(p, "Failed to allocate device memory: no CUDA-capable device is detected")
		return 1
	}
	put(p, "Copy input data from the host memory to the CUDA device\nCUDA kernel launch with 196 blocks of 256 threads\n")
	if !toil(ctx, p, l[:1], 2, 1, 300*time.Millisecond) {
		return 130
	}
	put(p, "Copy output data from the CUDA device to the host memory\nTest PASSED\nDone\n")
	return 0
}

func clinfo(p *shell.Proc) int {
	m := p.Deps.Machine
	a, l := world.AcceleratorOf(m), gpus(p)
	if noCUDA(p) {
		put(p, "Number of platforms                               0\n")
		return 0
	}
	if slices.Contains(p.Args, "-l") {
		put(p, "Platform #0: NVIDIA CUDA\n")
		for i := range l {
			say(p, " %s-- Device #%d: %s\n", pick(i == len(l)-1, "`", "+"), i, m.GPUName)
		}
		return 0
	}
	row := func(k, v string) { say(p, "  %-47s %s\n", k, v) }
	put(p, "Number of platforms                               1\n")
	row("Platform Name", "NVIDIA CUDA")
	row("Platform Vendor", "NVIDIA Corporation")
	row("Platform Version", "OpenCL 3.0 CUDA "+m.Versions.CUDA+".84")
	row("Platform Profile", "FULL_PROFILE")
	row("Platform Extensions", "cl_khr_global_int32_base_atomics cl_khr_global_int32_extended_atomics cl_khr_local_int32_base_atomics cl_khr_local_int32_extended_atomics cl_khr_fp64 cl_khr_3d_image_writes cl_khr_byte_addressable_store cl_khr_icd cl_khr_gl_sharing cl_nv_compiler_options cl_nv_device_attribute_query cl_nv_pragma_unroll cl_nv_copy_opts cl_nv_create_buffer cl_khr_int64_base_atomics cl_khr_int64_extended_atomics cl_khr_device_uuid cl_khr_pci_bus_info")
	row("Platform Extensions function suffix", "NV")
	put(p, "\n")
	row("Platform Name", "NVIDIA CUDA")
	say(p, "Number of devices                                 %d\n", len(l))
	for _, g := range l {
		mem := int64(m.GPUMemMiB-a.Kept) << 20
		for _, x := range [][2]string{{"Device Name", m.GPUName}, {"Device Vendor", "NVIDIA Corporation"}, {"Device Vendor ID", "0x10de"}, {"Device Version", "OpenCL 3.0 CUDA"}, {"Device UUID", strings.TrimPrefix(g.UUID, "GPU-")}, {"Driver Version", m.Versions.Driver}, {"Device OpenCL C Version", "OpenCL C 1.2"}, {"Device Type", "GPU"},
			{"Device Topology (NV)", "PCI-E, " + strings.ToLower(g.BusID[4:])}, {"Device Profile", "FULL_PROFILE"}, {"Device Available", "Yes"}, {"Compiler Available", "Yes"}, {"Linker Available", "Yes"}, {"Max compute units", strconv.Itoa(a.Units)}, {"Max clock frequency", strconv.Itoa(a.MaxMHz) + "MHz"}, {"Compute Capability (NV)", "10." + strconv.Itoa(a.Minor)},
			{"Max work item dimensions", "3"}, {"Max work item sizes", "1024x1024x64"}, {"Max work group size", "1024"}, {"Preferred work group size multiple (kernel)", "32"}, {"Warp size (NV)", "32"}, {"Address bits", "64, Little-Endian"},
			{"Global memory size", fmt.Sprintf("%d (%.1fGiB)", mem, float64(mem)/(1<<30))}, {"Error Correction support", "Yes"}, {"Max memory allocation", fmt.Sprintf("%d (%.2fGiB)", mem/4, float64(mem)/(4<<30))}, {"Unified memory for Host and Device", "No"}, {"Integrated memory (NV)", "No"}, {"Local memory size", "49152 (48KiB)"}, {"Max number of constant args", "9"}, {"Max constant buffer size", "65536 (64KiB)"}} {
			row(x[0], x[1])
		}
		put(p, "\n")
	}
	put(p, "NULL platform behavior\n")
	row("clGetPlatformInfo(NULL, CL_PLATFORM_NAME, ...)", "NVIDIA CUDA")
	row("clGetDeviceIDs(NULL, CL_DEVICE_TYPE_ALL, ...)", "Success [NV]")
	return 0
}
