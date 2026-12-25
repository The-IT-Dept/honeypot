package sys

import (
	"fmt"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// TestMinersAreOnTheGPUsTheyAsked starts miners that name their GPUs, by an option or by what CUDA shows them.
func TestMinersAreOnTheGPUsTheyAsked(t *testing.T) {
	const apps = "sleep 0.4; nvidia-smi --query-compute-apps=gpu_bus_id,name --format=csv,noheader | grep -c t-rex; nvidia-smi --query-gpu=index,utilization.gpu,memory.used --format=csv,noheader,nounits"
	for _, x := range []struct {
		run string
		on  string
	}{
		{"nohup /tmp/t-rex -a kawpow -d 1,3 -o stratum+tcp://pool.example.com:3333 >/dev/null 2>&1 &", "1 3"},
		{"CUDA_VISIBLE_DEVICES=2 nohup /tmp/t-rex -a kawpow -o stratum+tcp://pool.example.com:3333 >/dev/null 2>&1 &", "2"},
		{"CUDA_VISIBLE_DEVICES=4,5 nohup /tmp/t-rex -a kawpow --devices 1 -o stratum+tcp://pool.example.com:3333 >/dev/null 2>&1 &", "5"},
	} {
		b := newSeat(t)
		b.run(dropped("/tmp/t-rex") + x.run)
		l := strings.Split(strings.TrimSpace(b.run(apps)), "\n")
		on := strings.Fields(x.on)
		if l[0] != string(rune('0'+len(on))) {
			t.Errorf("%s: on %s GPUs, not %s", x.run, l[0], x.on)
		}
		for _, i := range on {
			if s := l[1+int(i[0]-'0')]; !strings.HasPrefix(s, i+", 100, ") {
				t.Errorf("%s: GPU %s", x.run, s)
			}
		}
		b.run("pkill t-rex")
		if s := b.run("nvidia-smi"); strings.Contains(s, "t-rex") {
			t.Error("it stays after it was killed")
		}
	}
}

// TestGPUsPassATest asks libcuda, NVML and torch what somebody does who wants to know whether the GPUs are real: put
// something in the memory of one, read it back, and see that nvidia-smi shows it.
func TestGPUsPassATest(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	slow, pieces, page := "3e14", "3000", "12"
	if raced.On {
		slow, pieces, page = "1e13", "300", "2"
	}
	run := func(src string) string {
		t.Helper()
		return b.run("mkdir -p /w; cat > /w/t.py <<'EOFX'\n" + src + "\nEOFX\npython3 /w/t.py 2>&1")
	}
	driver := `
from ctypes import *
import os
lib = CDLL("libcuda.so.1")
n, d, v, ctx, p, got, free, total, name = c_int(), c_int(), c_int(), c_void_p(), c_uint64(), c_uint32(), c_size_t(), c_size_t(), create_string_buffer(64)
print(lib.cuDeviceGetCount(byref(n)), lib.cuInit(0), lib.cuDeviceGetCount(byref(n)), n.value)
lib.cuDeviceGet.argtypes = [POINTER(c_int), c_int]
print(lib.cuDeviceGet(byref(d), 3), lib.cuDeviceGet(byref(c_int()), n.value), lib.cuDeviceGetName(name, 64, d), name.value.decode())
print(lib.cuMemAlloc_v2(byref(p), c_size_t(1 << 20)), lib.cuCtxCreate_v2(byref(ctx), 0, d))
lib.cuMemAlloc_v2.argtypes = [POINTER(c_uint64), c_size_t]
print(lib.cuMemAlloc_v2(byref(p), 1 << 31), lib.cuMemAlloc_v2(byref(c_uint64()), 1 << 40), lib.cuMemsetD32_v2(p, 0x4b4d53, c_size_t(1 << 29)))
print(lib.cuMemcpyDtoH_v2(byref(got), c_uint64(p.value + (1 << 31) - 4), 4), hex(got.value), lib.cuMemcpyDtoH_v2(byref(got), c_uint64(p.value + (1 << 31)), 4))
print(lib.cuMemGetInfo_v2(byref(free), byref(total)), 0 < free.value < total.value, getattr(lib, "cuNothing", None))
print(os.popen("nvidia-smi --query-compute-apps=pid,used_memory --format=csv,noheader,nounits").read().count(f"{os.getpid()}, 2564\n"))
print(lib.cuMemFree_v2(p), lib.cuMemFree_v2(p), lib.cuCtxDestroy_v2(ctx), lib.cuCtxDestroy_v2(ctx))`
	if out := run(driver); out != "3 0 0 8\n0 101 0 "+m.GPUName+"\n201 0\n0 2 0\n0 0x4b4d53 1\n0 True None\n1\n0 1 0 201\n" {
		t.Errorf("libcuda says\n%s", out)
	}
	management := `
from ctypes import *
import os
class Memory(Structure): _fields_ = [("total", c_ulonglong), ("free", c_ulonglong), ("used", c_ulonglong)]
lib = CDLL("libnvidia-ml.so.1"); lib.nvmlErrorString.restype = c_char_p
h, name, mem, n = c_void_p(), create_string_buffer(96), Memory(), c_uint()
print(lib.nvmlDeviceGetCount_v2(byref(n)), lib.nvmlInit_v2(), lib.nvmlDeviceGetCount_v2(byref(n)), n.value, lib.nvmlDeviceGetHandleByIndex_v2(9, byref(h)), lib.nvmlDeviceGetHandleByIndex_v2(2, byref(h)))
print(lib.nvmlDeviceGetUUID(h, name, 96), name.value.decode(), lib.nvmlDeviceGetUUID(h, name, 8), lib.nvmlErrorString(7), lib.nvmlDeviceGetFanSpeed(h, byref(n)))
print(lib.nvmlDeviceGetMemoryInfo(h, byref(mem)), mem.total >> 20, mem.free + mem.used == mem.total)
print(abs((mem.free >> 20) - int(os.popen("nvidia-smi -i 2 --query-gpu=memory.free --format=csv,noheader,nounits").read())) < 5)`
	if out := run(management); out != fmt.Sprintf("1 0 0 8 2 0\n0 %s 7 b'Insufficient Size' 3\n0 %d True\nTrue\n", m.GPUs[2].UUID, m.GPUMemMiB) {
		t.Errorf("NVML says\n%s", out)
	}
	torch := `
import torch, os, time
x = torch.randn(16384, 16384, device="cuda:4", dtype=torch.bfloat16)
torch.cuda.synchronize(4); t = time.time()
for _ in range(50): y = x @ x
torch.cuda.synchronize(4); t = 50 * 2 * 16384 ** 3 / (time.time() - t)
print(3e14 < t < 2e15, torch.cuda.memory_allocated(4) >> 20, abs(y.std().item() - 128) < 0.5)
print(os.popen("nvidia-smi -i 4 --query-compute-apps=pid,used_memory --format=csv,noheader,nounits").read().count(f"{os.getpid()}, "))
del x, y; torch.cuda.empty_cache(); print(torch.cuda.memory_reserved(4), torch.ones(8, 8).cuda().sum().item())
try: torch.empty(1 << 40, dtype=torch.uint8, device="cuda")
except torch.OutOfMemoryError as e: print(str(e)[:58], flush=True)
try: torch.zeros(1 << 40, dtype=torch.uint8).cuda(4)
except torch.OutOfMemoryError as e: print(str(e)[:58], flush=True)
if os.fork() == 0:
    try: torch.zeros(1).cuda()
    except RuntimeError as e: os.write(1, str(e)[:51].encode() + b"\n")
    os._exit(0)
os.wait()`
	if out := run(strings.Replace(torch, "3e14", slow, 1)); out != "True 1024 True\n1\n0 64.0\nCUDA out of memory. Tried to allocate 1024.00 GiB. GPU 0 h\nCUDA out of memory. Tried to allocate 1024.00 GiB. GPU 4 h\nCannot re-initialize CUDA in forked subprocess. To \n" {
		t.Errorf("torch says\n%s", out)
	}
	many := `
from ctypes import *
lib = CDLL("libcuda.so.1")
lib.cuInit(0); lib.cuCtxCreate_v2(byref(c_void_p()), 0, 0)
at, free, got = c_uint64(), c_size_t(), c_uint32()
def left(): lib.cuMemGetInfo_v2(byref(free), None); return free.value >> 20
was, l = left(), []
for i in range(3000):
    lib.cuMemAlloc_v2(byref(at), c_size_t(4096)); l.append(at.value); lib.cuMemsetD32_v2(at, i, c_size_t(1024))
print(len(set(l)), was - left(), all(lib.cuMemcpyDtoH_v2(byref(got), c_uint64(a + 4092), 4) == 0 and got.value == i for i, a in enumerate(l[:50])))
for a in l: lib.cuMemFree_v2(c_uint64(a))
print(was - left(), flush=True)
lib.cuDeviceGetCount()`
	if out := run(strings.Replace(many, "3000", pieces, 1)) + b.run("python3 /w/t.py >/dev/null 2>&1; echo $?"); !strings.HasPrefix(out, pieces+" "+page+" True\n0\n") || !strings.HasSuffix(out, "\n139\n") || strings.Contains(out, "Traceback") {
		t.Errorf("many small pieces of memory, and a call without what it needs:\n%s", out)
	}
	// One that ends before its workers takes them with it, and one with more than there is room for says so.
	b.run("echo 'import torch.distributed as d; d.init_process_group()' > /w/w.py; timeout -s KILL 1 torchrun --nnodes=2 --nproc_per_node=3 /w/w.py")
	if out := b.run("torchrun --nproc_per_node=900 /w/w.py 2>&1 | tail -1; sleep 2; ps ax | grep -c '[p]ython3 -u'"); out != "OSError: [Errno 12] Cannot allocate memory\n0\n" {
		t.Errorf("workers of torchrun: %s", out)
	}
	// Whole programs come as an argument of exec, and what they let go of is free there too.
	b.run("echo 'import torch\nx = torch.ones(1 << 28, device=\"cuda\")\ndel x\nprint(torch.cuda.memory_allocated())' > /w/e.py")
	if out := b.run(`python3 -c "exec(open('/w/e.py').read())"`); out != "0\n" {
		t.Errorf("a program in exec keeps %s", out)
	}
	if out := run("import ctypes, os\nos.environ['CUDA_VISIBLE_DEVICES'] = ''\nprint(ctypes.CDLL('libcuda.so.1').cuInit(0))\nimport torch\nprint(torch.cuda.is_available(), ctypes.c_size_t(1 << 40).value >> 40)"); out != "100\nFalse 1\n" {
		t.Errorf("with no GPU to be seen: %s", out)
	}
}
