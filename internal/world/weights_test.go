package world

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Every big file is what its name says, and as long as its content is.
func TestBigFilesOpen(t *testing.T) {
	now := time.Date(2026, 12, 24, 3, 4, 5, 0, time.UTC)
	m := identity.New(identity.Seed("weights"), "b200", netip.MustParseAddr("203.0.113.10"), now.Add(-48*time.Hour))
	homes := vfs.NewHomes(Build(m, now), 4)
	homes.Mark = Marks(m)
	f := homes.For("192.0.2.7").As(0, 0)
	pl := placesOf(m)
	at := func(p string) *vfs.File {
		t.Helper()
		r, err := f.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	var state struct {
		Log []struct {
			Step int
			Loss float64
		} `json:"log_history"`
		Step int `json:"global_step"`
	}
	tune := TuningOf(m)
	dir := fmt.Sprint(pl.Ckpt, "/", tune.Dir, "/checkpoint-", tune.Steps)
	b, _ := f.ReadFile(dir + "/trainer_state.json")
	if err := json.Unmarshal(b, &state); err != nil || state.Step != tune.Steps || state.Log[len(state.Log)-1].Loss != tune.Loss(tune.Steps) {
		t.Errorf("trainer_state.json: %v %+v", err, state)
	}
	for _, p := range []string{pl.Ckpt + "/latest/model.pt", dir + "/optimizer.pt", dir + "/scheduler.pt"} {
		if _, err := zip.NewReader(at(p), at(p).Size()); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if r := at(pl.Share + "/" + shared(m)[0] + "/model.safetensors.index.json"); r.Mark() != 0 || at(dir+"/optimizer.pt").Mark() == 0 {
		t.Error("the marks that files are said to have are not in them")
	}
	for _, p := range []string{dir + "/adapter_model.safetensors", pl.Ckpt + "/" + DraftOf(m) + "/model.safetensors", pl.Share + "/" + shared(m)[0] + "/" + planOf(shared(m)[0]).names[3].path} {
		r := at(p)
		n := make([]byte, 8)
		_, _ = r.ReadAt(n, 0)
		h := make([]byte, binary.LittleEndian.Uint64(n))
		_, _ = r.ReadAt(h, 8)
		var l map[string]struct {
			Offsets []int64 `json:"data_offsets"`
		}
		if err := json.Unmarshal(h, &l); err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		var end int64
		for _, x := range l {
			if x.Offsets != nil {
				end = max(end, x.Offsets[1])
			}
		}
		if int64(8+len(h))+end != r.Size() {
			t.Errorf("%s: %d bytes, but the header says %d", p, r.Size(), int64(8+len(h))+end)
		}
	}
	var tok struct {
		Model struct {
			Vocab  map[string]int
			Merges [][2]string
		}
	}
	b, _ = f.ReadFile(pl.Ckpt + "/" + DraftOf(m) + "/tokenizer.json")
	if err := json.Unmarshal(b, &tok); err != nil || len(tok.Model.Vocab)%64 != 0 || len(tok.Model.Merges)+259 != len(tok.Model.Vocab) {
		t.Errorf("tokenizer: %v, %d words from %d pairs", err, len(tok.Model.Vocab), len(tok.Model.Merges))
	}
	for _, x := range tok.Model.Merges {
		if tok.Model.Vocab[x[0]+x[1]] == 0 || tok.Model.Vocab[x[0]] == 0 || tok.Model.Vocab[x[1]] == 0 {
			t.Fatal("no words for", x)
		}
	}
	// A copy on the file server is a copy.
	one, two := make([]byte, 1<<16), make([]byte, 1<<16)
	p := fmt.Sprint(RunOf(m), "/step-", trained(m).last, "/model.pt")
	_, _ = at(pl.Ckpt+"/"+p).ReadAt(one, 9e9)
	_, _ = at(pl.Share+"/ckpt/"+m.Hostname+"/"+p).ReadAt(two, 9e9)
	if !bytes.Equal(one, two) {
		t.Error("the copy differs")
	}
}
