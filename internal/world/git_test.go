package world_test

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/git"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// TestPretrainIsARepository reads ~/pretrain/.git as git does: every commit is there, and the last one is what lies in
// the directory. GIT_DUMP names a directory to write it to, for a real git to check.
func TestPretrainIsARepository(t *testing.T) {
	for _, seed := range []string{"a", "b"} {
		m := machine(seed, "b300")
		top := "/home/" + world.Staff(m)[1] + "/pretrain/"
		disk, work := git.Memory{}, map[string]*vfs.Node{}
		world.Build(m, now).Each(func(p string, n *vfs.Node) {
			f, ok := strings.CutPrefix(p, top)
			if !ok || n.Mode.IsDir() {
				return
			}
			if g, ok := strings.CutPrefix(f, ".git/"); ok {
				disk[g] = n.Data
			} else {
				work[f] = n
			}
			if d := os.Getenv("GIT_DUMP"); d != "" && n.Mode.IsRegular() {
				full := filepath.Join(d, seed, f)
				_ = os.MkdirAll(filepath.Dir(full), 0o700)
				_ = os.WriteFile(full, n.Data, n.Mode.Perm()|0o200)
				_ = os.Chtimes(full, n.MTime, n.MTime)
			}
		})
		r := git.Repo{Disk: disk}
		_, head := r.Head()
		l := r.Walk([]string{head}, nil)
		if len(l) != 8 || len(r.Log("HEAD")) != len(l) || r.Ref("refs/remotes/origin/main") != head {
			t.Fatalf("%s: %d commits, %d in the log", seed, len(l), len(r.Log("HEAD")))
		}
		for i, c := range l {
			if c.Author.At.Before(m.Installed) || i > 0 && !c.Author.At.Before(l[i-1].Author.At) || c.Author.At.After(now) {
				t.Errorf("%s: %q was made at %s, installed %s", seed, c.Subject(), c.Author.At, m.Installed)
			}
			if i+1 < len(l) && maps.Equal(r.Files(c.Tree), r.Files(l[i+1].Tree)) {
				t.Errorf("%s: %q changed nothing", seed, c.Subject())
			}
		}
		files := r.Files(l[0].Tree)
		for f, n := range work {
			if f == ".env" || strings.HasPrefix(f, "wandb/") {
				if files[f].ID != "" {
					t.Errorf("%s is in the repository", f)
				}
				continue
			}
			mode := git.Plain
			if n.Mode&fs.FileMode(0o100) != 0 {
				mode = git.Exec
			}
			i := slices.IndexFunc(r.Index(), func(e git.Staged) bool { return e.Path == f })
			if files[f] != (git.File{Mode: mode, ID: git.ID("blob", n.Data)}) || i < 0 || !r.Index()[i].At.Equal(n.MTime) {
				t.Errorf("%s: %s is not as it was committed", seed, f)
			}
			delete(files, f)
		}
		if len(files) > 0 {
			t.Errorf("%s: not in the directory: %v", seed, files)
		}
	}
}
