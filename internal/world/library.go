package world

import (
	"cmp"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// The manifests that registry.ollama.ai serves for the models below, byte for byte: Ollama keeps them on the disk, and
// the digest it shows of a model is the sum of one.
//
//go:embed ollama/*.json
var ollamaManifests embed.FS

// OllamaModel is a model in Ollama's library with what its weights say of themselves.
type OllamaModel struct {
	Name           string
	Context, Width int
	Embeds         bool
	At             time.Time // when this machine pulled it
}

var ollamaLibrary = []OllamaModel{
	{Name: "gpt-oss:120b", Context: 131072, Width: 2880}, {Name: "gpt-oss:20b", Context: 131072, Width: 2880},
	{Name: "qwen3:235b", Context: 262144, Width: 4096}, {Name: "qwen3:32b", Context: 40960, Width: 5120},
	{Name: "qwen3:30b", Context: 262144, Width: 2048}, {Name: "qwen3-coder:30b", Context: 262144, Width: 2048},
	{Name: "llama3.3:70b", Context: 131072, Width: 8192}, {Name: "llama3.1:70b", Context: 131072, Width: 8192},
	{Name: "llama3.1:8b", Context: 131072, Width: 4096}, {Name: "deepseek-r1:70b", Context: 131072, Width: 8192},
	{Name: "deepseek-v3.1:671b", Context: 163840, Width: 7168}, {Name: "deepseek-r1:671b", Context: 163840, Width: 7168},
	{Name: "gemma3:27b", Context: 131072, Width: 5376}, {Name: "qwen2.5:72b", Context: 32768, Width: 8192},
	{Name: "qwen2.5-coder:32b", Context: 32768, Width: 5120}, {Name: "phi4:latest", Context: 16384, Width: 5120},
	{Name: "mistral:7b", Context: 32768, Width: 4096},
	{Name: "nomic-embed-text:latest", Context: 2048, Width: 768, Embeds: true}, {Name: "mxbai-embed-large:latest", Context: 512, Width: 1024, Embeds: true}, {Name: "bge-m3:latest", Context: 8192, Width: 1024, Embeds: true},
}

// OllamaKnows finds a model of the library.
func OllamaKnows(name string) (OllamaModel, bool) {
	i := slices.IndexFunc(ollamaLibrary, func(x OllamaModel) bool { return x.Name == name })
	if i < 0 {
		return OllamaModel{}, false
	}
	return ollamaLibrary[i], true
}

// OllamaModels is what somebody here pulled, the last one first, as Ollama lists them.
func OllamaModels(m *identity.Machine) []OllamaModel {
	r := m.Seed.Rand("ollama/models")
	talkers := len(ollamaLibrary) - 3
	want := []int{talkers + r.IntN(3)}
	want = append(want, r.Perm(talkers)[:3+r.IntN(3)]...)
	i := 1 + m.Seed.Int("ollama/embeds", len(want)-1) // who takes the first that is listed wants to talk to it
	want[0], want[i] = want[i], want[0]
	var l []OllamaModel
	age, step := time.Duration(0), int64(m.First.Sub(m.Installed))/8
	for _, i := range want {
		x := ollamaLibrary[i]
		age += time.Duration(r.Int64N(step) + step/20)
		x.At = m.First.Add(-age).UTC()
		l = append(l, x)
	}
	return l
}

// layer is a file that a manifest names.
type layer struct {
	Digest string
	Size   int64
}

func (x OllamaModel) manifest() (text []byte, blobs []layer) {
	text, _ = ollamaManifests.ReadFile("ollama/" + strings.Replace(x.Name, ":", "_", 1) + ".json")
	return text, layers(text)
}

// layers are the files that a manifest names, the weights first.
func layers(manifest []byte) []layer {
	var v struct {
		Config layer
		Layers []layer
	}
	if len(manifest) > 64<<10 || json.Unmarshal(manifest, &v) != nil {
		return nil
	}
	return append(v.Layers, v.Config)
}

// ollamaBytes is the room the models take on the disk.
func ollamaBytes(m *identity.Machine) (n int64) {
	for _, x := range OllamaModels(m) {
		_, l := x.manifest()
		for _, b := range l {
			n += b.Size
		}
	}
	return n
}

const ollamaHome = "/usr/share/ollama/.ollama/models/"

func ollamaFiles(t *vfs.Tree, m *identity.Machine, uid, gid int) {
	for _, dir := range []string{"", "blobs", "manifests", "manifests/registry.ollama.ai", "manifests/registry.ollama.ai/library"} {
		t.Add(path.Join(ollamaHome, dir), &vfs.Node{Mode: fs.ModeDir | 0o755, UID: uid, GID: gid, MTime: m.Installed})
	}
	for _, x := range OllamaModels(m) {
		text, blobs := x.manifest()
		name, tag, _ := strings.Cut(x.Name, ":")
		file := ollamaHome + "manifests/registry.ollama.ai/library/" + name + "/" + tag
		t.Add(path.Dir(file), &vfs.Node{Mode: fs.ModeDir | 0o755, UID: uid, GID: gid, MTime: x.At})
		t.Add(file, &vfs.Node{Mode: 0o644, UID: uid, GID: gid, MTime: x.At, Data: text})
		for i, b := range blobs {
			if p := ollamaHome + "blobs/" + strings.Replace(b.Digest, ":", "-", 1); !t.Has(p) {
				t.Add(p, &vfs.Node{Mode: 0o644, UID: uid, GID: gid, MTime: x.At.Add(time.Duration(i-len(blobs)) * time.Second), Size: b.Size, Data: pick(i == 0, []byte("GGUF\x03\x00\x00\x00"), nil)})
			}
		}
	}
}

// OllamaManifest is that of a model: the real one, or one with the weights that we make up for it.
func OllamaManifest(name, weights string, size int64) []byte {
	if x, ok := OllamaKnows(name); ok {
		text, _ := x.manifest()
		return text
	}
	other := func(kind string) string {
		h := sha256.Sum256([]byte(kind + name))
		return hex.EncodeToString(h[:])
	}
	return fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"sha256:%s","size":%d},"layers":[{"mediaType":"application/vnd.ollama.image.model","digest":"sha256:%s","size":%d},{"mediaType":"application/vnd.ollama.image.params","digest":"sha256:%s","size":%d}]}`,
		other("config"), 480+len(name), weights, size, other("params"), 60+len(name))
}

func ollamaFile(name string) string {
	name, tag, _ := strings.Cut(name, ":")
	switch host, _, _ := strings.Cut(name, "/"); {
	case !strings.Contains(name, "/"):
		name = "registry.ollama.ai/library/" + name
	case !strings.Contains(host, "."):
		name = "registry.ollama.ai/" + name
	}
	return ollamaHome + "manifests/" + name + "/" + cmp.Or(tag, "latest")
}

func ollamaBlob(digest string) string {
	return ollamaHome + "blobs/" + path.Base(strings.Replace(digest, ":", "-", 1))
}

// OllamaKeep puts a model that came to one visitor's machine where Ollama keeps them. No more than its first bytes are held.
func OllamaKeep(f *vfs.FS, name string, manifest []byte) error {
	i, err := f.Stat(ollamaHome)
	if err != nil || strings.Contains(name, "..") {
		return fs.ErrInvalid
	}
	own := *f
	own.UID, own.GID = i.UID, i.GID
	f = &own
	for i, b := range layers(manifest) {
		if p := ollamaBlob(b.Digest); !has(f, p) {
			if err := f.WriteSized(p, pick(i == 0, []byte("GGUF\x03\x00\x00\x00"), nil), b.Size, vfs.Made, 0o644); err != nil {
				return err
			}
		}
	}
	file := ollamaFile(name)
	if err := f.MkdirAll(path.Dir(file), 0o755); err != nil {
		return err
	}
	return f.WriteFile(file, manifest, 0o644)
}

func has(f *vfs.FS, p string) bool { _, err := f.Stat(p); return err == nil }

// OllamaDrop takes a model away, with the files that no other one has.
func OllamaDrop(f *vfs.FS, name string) {
	file := ollamaFile(name)
	b, err := f.ReadFile(file)
	if err != nil || f.Remove(file) != nil {
		return
	}
	_ = f.Remove(path.Dir(file)) // if it is empty
	used := map[string]bool{}
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		l, _ := f.ReadDir(dir)
		for _, i := range l {
			if p := dir + "/" + i.Name; i.Mode.IsDir() && depth < 6 {
				walk(p, depth+1)
			} else if text, err := f.ReadFile(p); err == nil && i.Mode.IsRegular() {
				for _, b := range layers(text) {
					used[b.Digest] = true
				}
			}
		}
	}
	walk(ollamaHome+"manifests", 0)
	for _, b := range layers(b) {
		if !used[b.Digest] {
			_ = f.Remove(ollamaBlob(b.Digest))
		}
	}
}

// Checkpoint is a model for pictures, with the sum and the size that huggingface.co gives for the file.
type Checkpoint struct {
	Name, SHA256 string
	Size         int64
}

var checkpoints = []Checkpoint{
	{"sd_xl_base_1.0", "31e35c80fc4829d14f90153f4c74cd59c90b779f6afe05a74cd6120b893f7e5b", 6938078334},
	{"sd_xl_refiner_1.0", "7440042bbdc8a24813002c09b6b69b64dc90fded4472613437b7f55f9b7d9c5f", 6075981930},
	{"sd_xl_turbo_1.0_fp16", "e869ac7d6942cb327d68d5ed83a40447aadf20e0c3358d98b2cc9e270db0da26", 6938081905},
	{"v1-5-pruned-emaonly", "6ce0161689b3853acaa03779ec93eafe75a02f4ced659bee03f50797806fa2fa", 4265146304},
	{"DreamShaper_8_pruned", "879db523c30d3b9017143d56705015e15a2cb5628762c11d086fed9538abd7fd", 2132625894},
	{"Juggernaut-XL_v9_RunDiffusionPhoto_v2", "c9e3e68f89b8e38689e1097d4be4573cf308de4e3fd044c64ca697bdb4aa8bca", 7105348188},
	{"RealVisXL_V5.0_fp16", "6a35a7855770ae9820a3c931d4964c3817b6d9e3c6f9c4dabb5b3a94e5643b80", 6938065488},
	{"RealVisXL_V4.0", "912c9dc74f5855175c31a7993f863a043ac8dcc31732b324cd05d75cd7e16844", 6938040706},
	{"animagine-xl-3.1", "e3c47aedb06418c6c331443cd89f2b3b3b34b7ed2102a3d4c4408a8d35aad6b0", 6938325776},
	{"animagine-xl-4.0", "1d5b43ff75b6ab598502d4c779d2fbfa3dceca51c60c3b609640a60772333916", 6938434056},
}

// CheckpointDir is where the web UI looks for them.
const CheckpointDir = "/opt/stable-diffusion-webui/models/Stable-diffusion/"

// Checkpoints are the three that somebody here downloaded, the one in use first.
func Checkpoints(m *identity.Machine) []Checkpoint {
	r := m.Seed.Rand("sd/models")
	var l []Checkpoint
	for _, i := range r.Perm(len(checkpoints))[:3] {
		l = append(l, checkpoints[i])
	}
	return l
}

// libraryBytes is the room that downloaded models take on the system's disk.
func libraryBytes(m *identity.Machine) (n int64) {
	if serving(m, nil).has("ollama") {
		n += ollamaBytes(m)
	}
	if serving(m, nil).has("sdwebui") {
		for _, x := range Checkpoints(m) {
			n += x.Size
		}
	}
	return n
}

func checkpointFiles(t *vfs.Tree, m *identity.Machine) {
	for i, x := range Checkpoints(m) {
		t.Add(CheckpointDir+x.Name+".safetensors", &vfs.Node{Mode: 0o644, MTime: m.Installed.Add(time.Duration(30+i) * time.Hour), Size: x.Size})
	}
}
