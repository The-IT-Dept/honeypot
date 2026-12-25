package sys

import (
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The sources of the programs that people build to test a GPU. The texts are ours, and short: nvcc here knows them, and
// makes of each the program that it is called after.

// sample is one of them: where it is in its repository, and the program that comes out.
type sample struct{ file, program string }

var samples = map[string][]sample{
	"nvidia/cuda-samples": {{"Samples/1_Utilities/deviceQuery/deviceQuery.cpp", "deviceQuery"}, {"Samples/1_Utilities/bandwidthTest/bandwidthTest.cu", "bandwidthTest"}, {"Samples/0_Introduction/vectorAdd/vectorAdd.cu", "vectorAdd"}, {"Samples/5_Domain_Specific/nbody/nbody.cpp", "nbody"}},
	"wilicc/gpu-burn":     {{"gpu_burn-drv.cpp", "gpu_burn"}},
	"nvidia/nvbandwidth":  {{"nvbandwidth.cpp", "nvbandwidth"}},
}

const compareText = `extern "C" __global__ void compare(float *C, int *faultyElems, size_t iters) {
    size_t at = (blockIdx.x * blockDim.x + threadIdx.x) + gridDim.x * blockDim.x * blockIdx.y;
    int wrong = 0;
    for (size_t i = 1; i < iters; ++i)
        wrong += fabsf(C[at] - C[at + i * gridDim.x * blockDim.x]) > 0.0001f;
    atomicAdd(faultyElems, wrong);
}
`

// sourceOfSample is the text of one.
func sourceOfSample(program string) string {
	body := map[string]string{
		"deviceQuery":   "    for (int i = 0; i < n; ++i) {\n        cudaDeviceProp prop;\n        check(cudaGetDeviceProperties(&prop, i), \"cudaGetDeviceProperties\");\n        report(i, prop);\n    }\n    return 0;\n",
		"bandwidthTest": "    for (Direction d : selected(argc, argv))\n        report(d, transfer(d, 32000000, pinned(argc, argv)));\n    return 0;\n",
		"vectorAdd":     "    Buffers b(50000);\n    launch(b, 256);\n    return verify(b) ? 0 : 1;\n",
		"nbody":         "    BodySystem system(option(argc, argv, \"numbodies\", 0), n);\n    return system.benchmark(10) ? 0 : 1;\n",
		"gpu_burn":      "    std::vector<std::thread> clients;\n    for (int i = 0; i < n; ++i)\n        clients.emplace_back(burn, i, seconds(argc, argv));\n    for (auto &c : clients)\n        c.join();\n    return faults() ? 1 : 0;\n",
		"nvbandwidth":   "    for (auto &t : selected(argc, argv, n))\n        output(t.name(), t.run(bufferSize, loopCount));\n    return 0;\n",
	}[program]
	return "#include <cuda_runtime.h>\n#include <cstdio>\n#include \"" + program + ".h\"\n\nint main(int argc, char **argv) {\n    int n = 0;\n    check(cudaGetDeviceCount(&n), \"cudaGetDeviceCount\");\n" + body + "}\n"
}

const headerOfSample = `#pragma once
#include <cstdlib>
#include <cuda_runtime.h>

inline void check(cudaError_t e, const char *what) {
    if (e != cudaSuccess) {
        fprintf(stderr, "%s returned %d (%s)\n", what, e, cudaGetErrorString(e));
        exit(EXIT_FAILURE);
    }
}
`

const makeOfSample = `CUDA_PATH ?= /usr/local/cuda
NVCC      := $(CUDA_PATH)/bin/nvcc
NVCCFLAGS := -m64 -O3 -std=c++17

all: %[1]s

%[1]s: %[2]s
	$(NVCC) $(NVCCFLAGS) -o $@ $<

run: all
	./%[1]s

clean:
	rm -f %[1]s
`

// filesOf is what a repository has besides its README, if it is one of those.
func filesOf(url string) map[string]string {
	url = strings.ToLower(strings.TrimSuffix(strings.TrimRight(url, "/"), ".git"))
	f := strings.FieldsFunc(url, func(r rune) bool { return r == '/' || r == ':' })
	if len(f) < 2 {
		return nil
	}
	return filesOfRepository(f[len(f)-2] + "/" + f[len(f)-1])
}

func filesOfRepository(name string) map[string]string {
	l := samples[name]
	if l == nil {
		return nil
	}
	out := map[string]string{}
	list := ""
	for _, s := range l {
		dir := path.Dir(s.file)
		out[s.file] = sourceOfSample(s.program)
		out[path.Join(dir, s.program+".h")] = headerOfSample
		out[path.Join(dir, "Makefile")] = fmt.Sprintf(makeOfSample, s.program, path.Base(s.file))
		list += "add_executable(" + s.program + " " + s.file + ")\n"
	}
	if name == "wilicc/gpu-burn" {
		out["compare.cu"] = compareText
		out["Makefile"] = "CUDAPATH ?= /usr/local/cuda\nNVCC     := $(CUDAPATH)/bin/nvcc\n\ngpu_burn: gpu_burn-drv.cpp compare.fatbin\n\t$(NVCC) -O3 -o $@ gpu_burn-drv.cpp -lcuda -lcublas\n\ncompare.fatbin: compare.cu\n\t$(NVCC) -fatbin compare.cu -o $@\n\nclean:\n\trm -f gpu_burn *.o *.fatbin\n"
		return out
	}
	project := path.Base(name)
	out["CMakeLists.txt"] = "cmake_minimum_required(VERSION 3.20)\nproject(" + project + " LANGUAGES C CXX CUDA)\n\n" + list
	if len(l) > 1 {
		dirs := ""
		for _, s := range l {
			dirs += " " + path.Dir(s.file)
		}
		out["Makefile"] = "PROJECTS :=" + dirs + "\n\nall:\n\t@for d in $(PROJECTS); do $(MAKE) -C $$d || exit 1; done\n\nclean:\n\t@for d in $(PROJECTS); do $(MAKE) -C $$d clean; done\n"
	}
	return out
}

// sampleOf is the program that a source makes, if it is one of those as it came.
func sampleOf(p *shell.Proc, file string) string {
	for _, l := range samples {
		for _, s := range l {
			if path.Base(s.file) == path.Base(file) {
				if b, err := p.FS.ReadFile(p.Path(file)); err == nil && string(b) == sourceOfSample(s.program) {
					return s.program
				}
			}
		}
	}
	return ""
}

// buildSample is nvcc with one of them. ok is false for anything else.
func buildSample(ctx context.Context, p *shell.Proc) (status int, ok bool) {
	out, program, fat := "a.out", "", false
	for i, a := range p.Args {
		switch {
		case (a == "-o" || a == "--output-file") && i+1 < len(p.Args):
			out = p.Args[i+1]
		case a == "-fatbin":
			fat = true
		case strings.HasSuffix(a, ".cpp") || strings.HasSuffix(a, ".cu"):
			program = sampleOf(p, a)
			if b, err := p.FS.ReadFile(p.Path(a)); fat && err == nil && string(b) == compareText {
				program = "compare"
			}
		}
	}
	if program == "" {
		return 0, false
	}
	if !pause(ctx, p, 1700*time.Millisecond) {
		return 130, true
	}
	if program == "compare" {
		_ = p.FS.WriteFile(p.Path(out), []byte("P\xedU\xba\x01\x00\x10\x00"+strings.Repeat(p.Deps.Machine.Seed.Hex("fatbin", 32)+"\x00\x00\x08", 97)), 0o644)
		return 0, true
	}
	world.InstallAt(p.Deps.Machine, p.FS, p.Path(out), program)
	return 0, true
}

// cmakeSample is cmake in a directory of one of the repositories, which has it make a Makefile.
func cmakeSample(ctx context.Context, p *shell.Proc, from string) (status int, ok bool) {
	b, err := p.FS.ReadFile(from + "/CMakeLists.txt")
	if err != nil {
		return 0, false
	}
	for _, name := range slices.Sorted(maps.Keys(samples)) {
		if filesOfRepository(name)["CMakeLists.txt"] != string(b) {
			continue
		}
		to := p.Dir
		if i := slices.Index(p.Args, "-B"); i >= 0 && i+1 < len(p.Args) {
			to = p.Path(p.Args[i+1])
			_ = p.FS.MkdirAll(to, 0o755)
		}
		put(p, "-- The C compiler identification is GNU 13.3.0\n-- The CXX compiler identification is GNU 13.3.0\n-- The CUDA compiler identification is NVIDIA 13.0.88 with host compiler GNU 13.3.0\n-- Detecting C compiler ABI info\n-- Detecting C compiler ABI info - done\n-- Check for working C compiler: /usr/bin/cc - skipped\n-- Detecting CXX compiler ABI info\n-- Detecting CXX compiler ABI info - done\n-- Check for working CXX compiler: /usr/bin/c++ - skipped\n-- Detecting CUDA compiler ABI info\n")
		if !pause(ctx, p, 2300*time.Millisecond) {
			return 130, true
		}
		text, all := "", "all:"
		flat := from == to
		for _, s := range samples[name] {
			target := pick(flat || len(samples[name]) == 1, s.program, path.Join(path.Dir(s.file), s.program))
			all += " " + target
			text += fmt.Sprintf("\n%s: %s\n\t@echo \"Building CXX object %s.dir/%s.o\"\n\t@mkdir -p %s\n\t@/usr/local/cuda/bin/nvcc -O3 -o $@ $<\n\t@echo \"Built target %[3]s\"\n", target, path.Join(from, s.file), s.program, path.Base(s.file), path.Dir(target))
		}
		if len(samples[name]) == 1 || !flat { // its own Makefile stays where cmake is called beside it
			_ = p.FS.WriteFile(to+"/Makefile", []byte("# CMAKE generated file: DO NOT EDIT!\n# Generated by \"Unix Makefiles\" Generator, CMake Version 3.28\n\n"+all+"\n"+text), 0o644)
		}
		_ = p.FS.WriteFile(to+"/CMakeCache.txt", []byte("# This is the CMakeCache file.\n# For build in directory: "+to+"\nCMAKE_BUILD_TYPE:STRING=\nCMAKE_HOME_DIRECTORY:INTERNAL="+from+"\n"), 0o644)
		say(p, "-- Detecting CUDA compiler ABI info - done\n-- Check for working CUDA compiler: /usr/local/cuda/bin/nvcc - skipped\n-- Detecting CUDA compile features\n-- Detecting CUDA compile features - done\n-- Configuring done (2.3s)\n-- Generating done (0.0s)\n-- Build files have been written to: %s\n", to)
		return 0, true
	}
	return 0, false
}
