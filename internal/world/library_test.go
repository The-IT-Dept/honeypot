package world_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/world"
)

const ollamaDir = "/usr/share/ollama/.ollama/models/"

// What /api/tags calls the digest of a model is the SHA-256 of its manifest, and that names the files of the model.
func TestOllamaModelsAreOnTheDisk(t *testing.T) {
	list, err := os.ReadFile("../services/ai/ollama.txt")
	if err != nil {
		t.Fatal(err)
	}
	digest := map[string]string{}
	for l := range strings.Lines(string(list)) {
		if w := strings.Fields(l); len(w) > 1 {
			digest[w[0]] = w[1]
		}
	}
	defer world.Expose(world.Ports{TCP: map[uint16]string{11434: "ollama"}})()
	m := machine("library", "b300")
	f := view(t, m)
	for _, x := range world.OllamaModels(m) {
		name, tag, _ := strings.Cut(x.Name, ":")
		text := read(t, f, path.Join(ollamaDir, "manifests/registry.ollama.ai/library", name, tag))
		if sum := sha256.Sum256([]byte(text)); hex.EncodeToString(sum[:]) != digest[x.Name] {
			t.Errorf("%s: the manifest is %x, the service says %q", x.Name, sum, digest[x.Name])
		}
		var man struct {
			Layers []struct {
				Digest string
				Size   int64
			}
		}
		if err := json.Unmarshal([]byte(text), &man); err != nil || len(man.Layers) == 0 {
			t.Fatalf("%s: %v in %s", x.Name, err, text)
		}
		for _, l := range man.Layers {
			st, err := f.Stat(ollamaDir + "blobs/" + strings.Replace(l.Digest, ":", "-", 1))
			if err != nil || st.Len() != l.Size {
				t.Errorf("%s: layer %s of %d bytes: %v", x.Name, l.Digest, l.Size, err)
			}
		}
	}
}

// The disk holds what df says it does.
func TestTheRaidIsAsFullAsItsFiles(t *testing.T) {
	m := machine("full", "b300")
	var sum int64
	f := view(t, m)
	var walk func(dir string)
	walk = func(dir string) {
		l, err := f.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range l {
			if e.Mode.IsDir() {
				walk(path.Join(dir, e.Name))
			} else {
				sum += e.Len()
			}
		}
	}
	walk("/raid")
	for _, d := range world.Mounts(m) {
		if d.Target == "/raid" && (sum > d.Used<<10 || sum < d.Used<<10/100*98) {
			t.Errorf("the files of /raid are %d bytes, df says %d", sum, d.Used)
		}
	}
}

func TestInterruptsCountPerProcessor(t *testing.T) {
	m := machine("irq", "b200")
	l := strings.Split(strings.TrimSuffix(read(t, view(t, m), "/proc/interrupts"), "\n"), "\n")
	if n := len(strings.Fields(l[0])); n != m.CPUs {
		t.Errorf("%d columns for %d processors", n, m.CPUs)
	}
	for _, x := range l[1:] {
		if w := strings.Fields(x); w[0] != "ERR:" && w[0] != "MIS:" && len(w) < m.CPUs+1 {
			t.Errorf("%s has %d counters", w[0], len(w)-1)
		}
	}
}

// The journal counts microseconds; a log of whole milliseconds was written by a program that made it up.
func TestJournalCountsMicroseconds(t *testing.T) {
	m := machine("journal", "b300")
	whole, l := 0, world.JournalOf(m, nil, now.Add(-24*time.Hour), now)
	for _, x := range l {
		if x.At.Nanosecond()%1_000_000 == 0 {
			whole++
		}
	}
	if len(l) < 100 || whole > len(l)/20 {
		t.Errorf("%d of %d lines are at a whole millisecond", whole, len(l))
	}
}

// Wherever an install mounts its share, the top of the disk is the one every Ubuntu has.
func TestEveryInstallHasTheUsualTop(t *testing.T) {
	for i := range 12 {
		f := view(t, machine("top"+strconv.Itoa(i), "b300"))
		for _, d := range []string{"/mnt", "/media", "/srv", "/opt", "/bin.usr-is-merged", "/lib.usr-is-merged", "/sbin.usr-is-merged"} {
			if st, err := f.Stat(d); err != nil || !st.Mode.IsDir() {
				t.Errorf("install %d: %s: %v", i, d, err)
			}
		}
	}
}
