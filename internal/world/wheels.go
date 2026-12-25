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

// servers are the packages that services came in, by service. Their programs are among the daemons.
var servers = []struct {
	service string
	Wheel
}{
	{"litellm", Wheel{Name: "litellm", Version: "1.82.3", Summary: "Library to easily interface with LLM API providers", Needs: "aiohttp, click, httpx, importlib-metadata, jinja2, jsonschema, openai, pydantic, python-dotenv, tiktoken, tokenizers", Author: "BerriAI", License: "MIT"}},
	{"openwebui", Wheel{Name: "open_webui", Version: "0.14.3", Summary: "Open WebUI", Email: "Timothy Jaeryang Baek <tim@openwebui.com>"}},
	{"jupyter", Wheel{Name: "jupyterlab", Version: "4.7.0", Summary: "JupyterLab computational environment", Email: "Jupyter Development Team <jupyter@googlegroups.com>"}},
	{"jupyter", Wheel{Name: "jupyter_server", Version: "2.21.3", Summary: "The backend—i.e. core services, APIs, and REST endpoints—to Jupyter web applications.", Email: "Jupyter Development Team <jupyter@googlegroups.com>"}},
	{"ray", Wheel{Name: "ray", Summary: "Ray provides a simple, universal API for building distributed applications.", Needs: "click, filelock, jsonschema, msgpack, packaging, protobuf, pyyaml, requests", Home: "https://github.com/ray-project/ray", Author: "Ray Team", Email: "ray-dev@googlegroups.com", License: "Apache 2.0"}},
	{"langflow", Wheel{Name: "langflow", Version: "1.2.0", Summary: "A Python package with a built-in web application", License: "MIT"}},
	{"marimo", Wheel{Name: "marimo", Summary: "A library for making reactive notebooks and apps", Email: "Akshay Agrawal <akshay@marimo.io>", License: "Apache License"}},
	{"crawl4ai", Wheel{Name: "crawl4ai", Version: "0.7.8", Summary: "🚀🤖 Crawl4AI: Open-source LLM Friendly Web Crawler & scraper", Home: "https://github.com/unclecode/crawl4ai", Email: "Unclecode <unclecode@kidocode.com>", License: "Apache-2.0"}},
	{"sglang", Wheel{Name: "sglang", Version: "0.5.3.post1", Summary: "SGLang is a fast serving framework for large language models and vision language models.", Home: "https://github.com/sgl-project/sglang", Needs: "aiohttp, fastapi, numpy, orjson, pydantic, requests, torch, transformers, uvicorn, uvloop, xgrammar"}},
	{"lmdeploy", Wheel{Name: "lmdeploy", Version: "0.12.2", Summary: "A toolset for compressing, deploying and serving LLM", Author: "OpenMMLab", Email: "openmmlab@gmail.com", Needs: "accelerate, fastapi, fire, numpy, openai, peft, pillow, pydantic, sentencepiece, shortuuid, torch, transformers, uvicorn"}},
	{"gradio", Wheel{Name: "gradio", Version: "4.12.0", Summary: "Python library for easily interacting with trained machine learning models"}},
	{"mlflow", Wheel{Name: "mlflow", Version: "2.2.0", Summary: "MLflow: A Platform for ML Development and Productionization", Home: "https://mlflow.org/", Author: "Databricks", License: "Apache License 2.0"}},
	{"chroma", Wheel{Name: "chromadb", Version: "1.0.0", Summary: "Chroma.", Email: "Jeff Huber <jeff@trychroma.com>, Anton Troynikov <anton@trychroma.com>"}},
}

// WheelsOn are the packages that a machine may have, with those of the services that serves takes; nil takes all.
func WheelsOn(m *identity.Machine, serves func(service string) bool) []Wheel {
	l := slices.Clone(Wheels)
	for _, x := range servers {
		if serves != nil && !serves(x.service) {
			continue
		}
		if x.Version == "" {
			x.Version = m.Story.Release(x.service).Version
		}
		l = append(l, x.Wheel)
	}
	return l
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
	if i >= 0 {
		return Wheels[i], true
	}
	for _, x := range servers {
		if x.Name == name {
			return x.Wheel, true
		}
	}
	return Wheel{}, false
}

// requirements pins those the training names.
func requirements(m *identity.Machine) (s string) {
	l := []string{"torch", "transformers", "datasets", "wandb", "safetensors", "flash-attn"}
	r := m.Seed.Rand("requirements")
	r.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
	for _, n := range l[:4+r.IntN(3)] {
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
	for i, w := range WheelsOn(b.m, serving(nil).has) {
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
