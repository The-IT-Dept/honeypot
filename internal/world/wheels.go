package world

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// Wheel is a Python package that somebody put on the whole machine with pip, for the training.
type Wheel struct {
	Name, Version, Summary, Needs string
	Commands                      []string // what it brought, as name=module:function
	Home, Author, Email, License  string
}

// WheelDir is where pip keeps them.
const WheelDir = "/usr/local/lib/python3.12/dist-packages"

// Wheels are releases that were out before any machine was installed, that go together, and that suit its CUDA.
var Wheels = []Wheel{
	{"datasets", "4.8.5", "HuggingFace community-driven open-source library of datasets", "dill, filelock, fsspec, httpx, huggingface-hub, multiprocess, numpy, packaging, pandas, pyarrow, pyyaml, requests, tqdm, xxhash", nil, "https://github.com/huggingface/datasets", "HuggingFace Inc.", "thomas@huggingface.co", "Apache 2.0"},
	{"flash_attn", "2.8.3.post1", "Flash Attention: Fast and Memory-Efficient Exact Attention", "einops, torch", nil, "https://github.com/Dao-AILab/flash-attention", "Tri Dao", "tri@tridao.me", ""},
	{"huggingface_hub", "1.22.0", "Client library to download and publish models, datasets and other repos on the huggingface.co hub", "click, filelock, fsspec, hf-xet, httpx, packaging, pyyaml, tqdm, typing-extensions", []string{"hf=huggingface_hub.cli.hf:main"}, "https://github.com/huggingface/huggingface_hub", "Hugging Face, Inc.", "julien@huggingface.co", "Apache-2.0"},
	{"numpy", "2.4.6", "Fundamental package for array computing in Python", "", nil, "", "Travis E. Oliphant et al.", "", "BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0"},
	{"safetensors", "0.8.0", "", "", nil, "", "", "", ""},
	{"torch", "2.11.0", "Tensors and Dynamic neural networks in Python with strong GPU acceleration", "cuda-bindings, cuda-toolkit, filelock, fsspec, jinja2, networkx, nvidia-cudnn-cu13, nvidia-cusparselt-cu13, nvidia-nccl-cu13, nvidia-nvshmem-cu13, setuptools, sympy, triton, typing-extensions", []string{"torchrun=torch.distributed.run:main"}, "", "", "PyTorch Team <packages@pytorch.org>", "BSD-3-Clause"},
	{"tqdm", "4.68.4", "Fast, Extensible Progress Meter", "", nil, "", "", "", "MPL-2.0 AND MIT"},
	{"transformers", "5.13.0", "Transformers: the model-definition framework for state-of-the-art machine learning models in text, vision, audio, and multimodal models, for both inference and training.", "huggingface-hub, numpy, packaging, pyyaml, regex, safetensors, tokenizers, tqdm, typer", nil, "https://github.com/huggingface/transformers", "The Hugging Face team (past and future) with the help of all our contributors (https://github.com/huggingface/transformers/graphs/contributors)", "transformers@huggingface.co", "Apache 2.0 License"},
	{"wandb", "0.27.2", "A CLI and library for interacting with the Weights & Biases API.", "click, gitpython, packaging, platformdirs, protobuf, pydantic, pyyaml, requests, sentry-sdk, typing-extensions", []string{"wandb=wandb.cli.cli:cli", "wb=wandb.cli.cli:cli"}, "", "", "Weights & Biases <support@wandb.com>", "MIT License"},
}

// WheelVersion is the version of one of them, whichever way its name is written.
func WheelVersion(name string) string {
	w, _ := WheelOf(name)
	return w.Version
}

// WheelOf finds one by its name, whichever way that is written.
func WheelOf(name string) (Wheel, bool) {
	name = strings.ReplaceAll(strings.ToLower(name), "-", "_")
	i := slices.IndexFunc(Wheels, func(w Wheel) bool { return w.Name == name })
	if i < 0 {
		return Wheel{}, false
	}
	return Wheels[i], true
}

// requirements pins those the training names.
func requirements() (s string) {
	for _, n := range []string{"torch", "transformers", "datasets", "wandb", "safetensors", "flash-attn"} {
		s += n + "==" + WheelVersion(n) + "\n"
	}
	return s
}

// WheelsAt is when they were installed: some days after the machine was, in an afternoon.
func WheelsAt(m *identity.Machine) time.Time {
	return m.Installed.Truncate(24 * time.Hour).Add(time.Duration(50+m.Seed.Int("wheels", 60)) * time.Hour).Add(time.Duration(m.Seed.Int("wheels/s", 3600)) * time.Second)
}

func (b *builder) wheels() {
	at := WheelsAt(b.m)
	for i, w := range Wheels {
		at := at.Add(time.Duration(i) * 700 * time.Millisecond)
		info := WheelDir + "/" + w.Name + "-" + w.Version + ".dist-info/"
		b.t.File(WheelDir+"/"+w.Name+"/__init__.py", 0o644, at, "__version__ = \""+w.Version+"\"\n")
		b.t.File(info+"METADATA", 0o644, at, "Metadata-Version: 2.4\nName: "+w.Name+"\nVersion: "+w.Version+"\nSummary: "+w.Summary+"\nHome-page: "+w.Home+"\nAuthor: "+w.Author+"\nAuthor-email: "+w.Email+"\nLicense: "+w.License+"\nRequires-Python: >=3.10\n")
		b.t.File(info+"INSTALLER", 0o644, at, "pip\n")
		b.t.File(info+"WHEEL", 0o644, at, "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
		for _, c := range w.Commands {
			name, from, _ := strings.Cut(c, "=")
			mod, f, _ := strings.Cut(from, ":")
			b.t.File("/usr/local/bin/"+name, 0o755, at, fmt.Sprintf("#!/usr/bin/python3\nimport sys\nfrom %s import %s\nif __name__ == '__main__':\n    sys.argv[0] = sys.argv[0].removesuffix('.exe')\n    sys.exit(%[2]s())\n", mod, f))
		}
	}
}

// fromWheels reports whether one of them brought the program at p.
func fromWheels(p string) bool {
	return slices.ContainsFunc(Wheels, func(w Wheel) bool {
		return slices.ContainsFunc(w.Commands, func(c string) bool { n, _, _ := strings.Cut(c, "="); return p == "/usr/local/bin/"+n })
	})
}
