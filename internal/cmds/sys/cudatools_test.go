package sys

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The programs that people test a GPU with can be built and run, and say what nvidia-smi says.
func TestGPUPrograms(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	b := newSeat(t)
	m := b.d.Machine
	b.run("apt-get install -y -q cmake clinfo hashcat; mkdir /w")
	for _, c := range []struct {
		line string
		want []string
	}{
		{"cd /w; git clone -q https://github.com/NVIDIA/cuda-samples; cd cuda-samples; cmake -B build . | tail -1; cmake --build build; build/Samples/1_Utilities/deviceQuery/deviceQuery; echo $?",
			[]string{"Built target deviceQuery\n", "Detected 8 CUDA Capable device(s)\n", "Device 7: \"" + m.GPUName + "\"\n", "NumDevs = 8\nResult = PASS\n0\n"}},
		{"cd /w/cuda-samples/Samples/1_Utilities/bandwidthTest; make; CUDA_VISIBLE_DEVICES=3 ./bandwidthTest --device=all", []string{" Device 0: " + m.GPUName + "\n Quick Mode\n", " Host to Device Bandwidth, 1 Device(s)\n", "Result = PASS\n"}},
		{"cd /w; git clone -q https://github.com/wilicc/gpu-burn; cd gpu-burn; make; ./gpu_burn -i 2 3", []string{"100.0%  proc'd: ", "Tested 1 GPUs:\n\tGPU 0: OK\n"}},
		{"docker run --rm --gpus all nvcr.io/nvidia/k8s/cuda-sample:vectoradd-cuda12.5.0", []string{"Test PASSED\nDone\n"}},
		{"docker run --rm --gpus '\"device=3,5\"' nvidia/cuda:12.8.0-base-ubuntu24.04 bash -c 'nvidia-smi -L; echo $NVIDIA_VISIBLE_DEVICES'", []string{"GPU 0: " + m.GPUName + " (UUID: " + m.GPUs[3].UUID + ")\nGPU 1: " + m.GPUName + " (UUID: " + m.GPUs[5].UUID + ")\n3,5\n"}},
		{"docker run --rm --gpus 9 nvidia/cuda:12.8.0-base-ubuntu24.04 nvidia-smi; echo $?", []string{"nvidia-container-cli: device error: 8: unknown device: unknown\n", "\n125\n"}},
		{`docker run --rm --gpus 2 pytorch/pytorch bash -c 'python3 -c "import torch; print(torch.cuda.device_count())"; which torchrun; pip list | grep -c ^torch'`, []string{"\n2\n/usr/local/bin/torchrun\n1\n"}},
		{`docker run --rm --gpus all rayproject/ray bash -c 'ray start --head >/dev/null 2>&1; ray status | grep GPU; ray stop >/dev/null 2>&1; ray status 2>&1 | tail -1'`, []string{".0 GPU\nConnectionError: Could not find any running Ray instance."}},
		{`docker exec $(docker ps --format '{{.Names}}' | grep vllm) python3 -c 'import vllm, torch; print(vllm.__version__)'`, []string{"\n"}},
		{"docker run --rm --gpus device=9 nvidia/cuda:12.8.0-base-ubuntu24.04 nvidia-smi; echo $?", []string{"nvidia-container-cli: device error: 9: unknown device: unknown\n", "\n125\n"}},
		{"clinfo -l", []string{"Device #7: " + m.GPUName + "\n"}},
		{"hashcat -b -m 0 -d 2", []string{"* Device #2: " + m.GPUName + ", ", "* Hash-Mode 0 (MD5)", "Speed.#2...", "Speed.#*..."}},
		{"dcgmi diag -r 1", []string{"| software                  | Pass ", "| GPU7: Pass "}},
		{"ibstat", []string{"Link layer: InfiniBand\n"}},
	} {
		out := b.run(c.line + " 2>&1")
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: no %q in\n%s", c.line, w, out)
			}
		}
	}
	if u := world.AcceleratorOf(m).Units; !strings.Contains(b.run("/w/cuda-samples/build/Samples/1_Utilities/deviceQuery/deviceQuery"), "("+string([]byte{byte('0' + u/100), byte('0' + u/10%10), byte('0' + u%10)})+") Multiprocessors") {
		t.Error("the units are others")
	}
}

// While one runs, the GPU that it was given is full and hot, for nvidia-smi too.
func TestABurningGPU(t *testing.T) {
	b := newSeat(t)
	quick := pause
	t.Cleanup(func() { pause = quick })
	pause = func(ctx context.Context, p *shell.Proc, d time.Duration) bool { return p.Sleep(ctx, d/20) }
	out := b.run("docker run -d --name x --gpus device=5 oguzpastirmaci/gpu-burn >/dev/null 2>&1; sleep 0.6; nvidia-smi -i 5 --query-gpu=utilization.gpu --format=csv,noheader; nvidia-smi --query-compute-apps=gpu_bus_id,name --format=csv,noheader | grep burn; docker rm -f x; sleep 0.2; nvidia-smi | grep -c burn")
	if out != "100 %\n"+b.d.Machine.GPUs[5].BusID+", ./gpu_burn\nx\n0\n" {
		t.Errorf("%q", out)
	}
}

// A small program with a kernel is compiled and does its sums, and the card is told of it.
func TestAProgramWithAKernel(t *testing.T) {
	b := newSeat(t)
	b.run(`mkdir /w; cat > /w/a.cu <<'EOFX'
#include <iostream>
#include <cuda_runtime.h>
const int N = 1000;
__global__ void add(const float *a, float *b, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) b[i] += a[i]; // the rest have nothing to do
}
__global__ void where(int *at) { atomicAdd(at, gridDim.y * 10 + threadIdx.y); }
int main() {
    float *a = new float[N], *da, *db;
    for (int i = 0; i < N; i++) a[i] = i;
    cudaMalloc(&da, N * sizeof(float));
    cudaMalloc((void **)&db, N * sizeof(float));
    cudaMemcpy(da, a, N * sizeof(float), cudaMemcpyHostToDevice);
    cudaMemcpy(db, a, N * sizeof(float), cudaMemcpyHostToDevice);
    add<<<(N + 255) / 256, 256>>>(da, db, N);
    cudaMemcpy(a, db, N * sizeof(float), cudaMemcpyDeviceToHost);
    std::cout << "a[999] = " << a[999] << "; " << (a[1] == 2 ? "good" : "bad") << std::endl;
    int *n; cudaMalloc(&n, 4); cudaMemset(n, 0, 4);
    dim3 grid(1, 2), block(2, 2);
    where<<<grid, block>>>(n);
    printf("%d\n", *n);
    void *big;
    printf("%s, ", cudaGetErrorString(cudaMalloc(&big, (size_t)1 << 42)));
    add<<<1, 4096>>>(da, db, N);
    printf("%s\n", cudaGetErrorString(cudaGetLastError()));
    system("nvidia-smi --query-compute-apps=name --format=csv,noheader | grep -c /w/a");
    delete[] a;
    return 3;
}
EOFX
/usr/local/cuda/bin/nvcc -O3 -o /w/a /w/a.cu`)
	// 8 threads, each with 20 and the row that it is in
	if out := b.run("/w/a; echo $?"); out != "a[999] = 1998; good\n164\nout of memory, out of memory\n1\n3\n" && !strings.HasPrefix(out, "1\na[999]") {
		t.Errorf("it says %q", out)
	}
	if out := b.run("ls /tmp | grep -c tmpxft"); out != "0\n" {
		t.Error("nvcc leaves its files:", out)
	}
}
