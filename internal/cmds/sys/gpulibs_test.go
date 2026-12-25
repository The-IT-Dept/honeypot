package sys

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
)

// The libraries that work on GPUs are there once pip has brought them, and say the same of the GPUs as nvidia-smi.
func TestTheLibrariesOfGPUs(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	b := newSeat(t)
	m := b.d.Machine
	b.run("pip install --break-system-packages -q cupy-cuda13x 'jax[cuda13]' tensorflow GPUtil accelerate onnxruntime-gpu vllm")
	for _, x := range []struct {
		name, src string
		want      []string
	}{
		{"cupy", `
import cupy as cp
a = cp.arange(6).reshape(2, 3)
print(cp.cuda.runtime.getDeviceCount(), cp.cuda.runtime.getDeviceProperties(0)["name"].decode(), repr(a @ a.T), float(a.sum()), cp.cuda.Device(2).id)
try: cp.zeros((10**6, 10**6))
except cp.cuda.memory.OutOfMemoryError as e: print(e)
try: a + cp.asnumpy(a)
except TypeError as e: print(e)`, []string{"8 " + m.GPUName + " array([[ 5, 14],\n       [14, 50]]) 15.0 2\n", "Out of memory allocating 8,000,000,000,000 bytes (allocated so far: ", "Unsupported type <class 'numpy.ndarray'>"}},
		{"jax", `
import jax, jax.numpy as jnp, os
print(jax.devices()[:2], jax.device_count(), jax.default_backend(), jax.devices()[0].device_kind)
print(repr(jnp.dot(jnp.ones((2, 2)), jnp.ones((2, 2))).block_until_ready()), jax.jit(lambda x: x ** 2)(jnp.arange(3)))
print(os.popen("nvidia-smi --query-compute-apps=name --format=csv,noheader").read().count("python3"))`, []string{"[CudaDevice(id=0), CudaDevice(id=1)] 8 gpu " + m.GPUName + "\n", "Array([[2., 2.],\n       [2., 2.]], dtype=float32) [0 1 4]\n8\n"}},
		{"tensorflow", `
import tensorflow as tf
print(tf.config.list_physical_devices("GPU")[7], len(tf.config.list_physical_devices("GPU")))
with tf.device("/GPU:1"): a = tf.constant([[1.0, 2.0], [3.0, 4.0]]); b = tf.matmul(a, a)
print(b.numpy().tolist(), b.device)`, []string{"PhysicalDevice(name='/physical_device:GPU:7', device_type='GPU') 8\n", "Created device /job:localhost/replica:0/task:0/device:GPU:0 with ", "name: " + m.GPUName + ", pci bus id: ", "[[7.0, 10.0], [15.0, 22.0]] /job:localhost/replica:0/task:0/device:GPU:1\n"}},
		{"others", `
import GPUtil, onnxruntime, accelerate
print(len(GPUtil.getGPUs()), GPUtil.getGPUs()[0].name, onnxruntime.get_available_providers()[1], accelerate.Accelerator().device)`, []string{"8 " + m.GPUName + " CUDAExecutionProvider cuda:0\n"}},
		{"transformers", `
from transformers import pipeline, AutoTokenizer
import torch
p = pipeline("text-generation", model="openai-community/gpt2", device=0)
print(p("The capital of France is", max_new_tokens=8)[0]["generated_text"].startswith("The capital of France is "), torch.cuda.memory_allocated())
t = AutoTokenizer.from_pretrained("openai-community/gpt2")
i = t("Hello there", return_tensors="pt")
print(max(i.input_ids[0]) < 50257, t.decode(i.input_ids[0]))
print(pipeline("sentiment-analysis")("I love it")[0]["label"])
try: AutoTokenizer.from_pretrained("nosuch")
except OSError as e: print(str(e)[:60])`, []string{"Device set to use cuda:0\n", "True 496000000\n", "tensor(True) Hello there\nPOSITIVE\n", "nosuch is not a local folder and is not a valid model"}},
		{"vllm", `
from vllm import LLM, SamplingParams
o = LLM(model="facebook/opt-125m", gpu_memory_utilization=0.04).generate(["Hello, my name is"], SamplingParams(max_tokens=5))
print(len(o), o[0].prompt, len(o[0].outputs), len(o[0].outputs[0].text) > 0)
LLM(model="facebook/opt-125m")`, []string{"1 Hello, my name is 1 True\n", "ValueError: Free memory on device (", "RuntimeError: Engine core initialization failed."}},
	} {
		out := b.run("mkdir -p /w; cat > /w/t.py <<'EOFX'" + x.src + "\nEOFX\npython3 /w/t.py 2>&1")
		for _, w := range x.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: no %q in\n%s", x.name, w, out)
			}
		}
	}
	prompts := 0
	for _, e := range b.mem.Events() {
		if e.Kind == event.Prompt && e.Data["tool"] == "vllm" {
			prompts++
		}
	}
	if prompts != 1 {
		t.Errorf("%d prompts of vllm were kept", prompts)
	}
	if s := b.run("pip uninstall -y --break-system-packages cupy-cuda13x; python3 -c 'import cupy' 2>&1"); !strings.Contains(s, "No module named 'cupy'") {
		t.Error("cupy stays:", s)
	}
}

// Several programs train together, and one that fails is reported as torchrun does.
func TestTorchTrainsTogether(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	b := newSeat(t)
	b.run(`mkdir -p /w; cat > /w/t.py <<'EOFX'
import copy, sys, torch, torch.distributed as dist
from torch.nn.parallel import DistributedDataParallel as DDP
dist.init_process_group("nccl")
r = dist.get_rank(); torch.cuda.set_device(r)
x = torch.ones(2, device="cuda") * (r + 1); dist.all_reduce(x)
m = DDP(torch.nn.Linear(4, 1).cuda()); m(torch.ones(3, 4).cuda()).sum().backward()
if r == 0: print(dist.get_world_size(), x.tolist(), m.module.weight.grad.shape, type(copy.deepcopy(m.module)).__name__)
dist.barrier(); dist.destroy_process_group()
if len(sys.argv) > 1 and r == 1: sys.exit(5)
EOFX`)
	for _, c := range []struct {
		line string
		want []string
	}{
		{"torchrun --nproc_per_node=2 /w/t.py; echo $?", []string{"2 [3.0, 3.0] torch.Size([1, 4]) Linear\n", "\n0\n"}},
		{"torchrun --nproc_per_node=2 /w/t.py bad; echo $?", []string{"/w/t.py FAILED\n", "exitcode  : 5 ", "\n1\n"}},
		{"python3 -m torch.utils.collect_env", []string{"Is CUDA available: True\n", "GPU 7: " + b.d.Machine.GPUName}},
	} {
		out := b.run(c.line + " 2>&1")
		for _, w := range c.want {
			if !strings.Contains("\n"+out, w) {
				t.Errorf("%s: no %q in\n%s", c.line, w, out)
			}
		}
	}
}
