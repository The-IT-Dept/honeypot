package git

import (
	"bytes"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

var by = Person{"A B", "a@b.c", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}

func made(t testing.TB) (Repo, []string) {
	t.Helper()
	r := Repo{Disk: Memory{}}
	if err := Create(r.Disk, "main", ""); err != nil {
		t.Fatal(err)
	}
	var ids, parents []string
	for _, files := range []map[string]string{{"f": "x\n"}, {"f": "x\ny\n", "d/a": "a\n", "d.txt": "", "run": "#!/bin/sh\n"}} {
		tree := map[string]File{}
		for p, s := range files {
			id, _ := r.Put("blob", []byte(s))
			tree[p] = File{Plain, id}
		}
		id, _ := r.PutTree(tree)
		id, err := r.PutCommit(Commit{Tree: id, Parents: parents, Author: by, Committer: by, Message: "one\n\nbody\n"})
		if err != nil || r.SetRef("refs/heads/main", id, by, "commit: one") != nil {
			t.Fatal(err)
		}
		if !maps.Equal(r.Files(must(r.Commit(id)).Tree), tree) {
			t.Errorf("the tree reads as %v", r.Files(id))
		}
		ids, parents = append(ids, id), []string{id}
	}
	return r, ids
}

func must[T any](x T, err error) T {
	if err != nil {
		panic(err)
	}
	return x
}

func TestNames(t *testing.T) { // that a real git gives to the same
	if id := ID("blob", []byte("x\n")); id != "587be6b4c3f93f93c489c0111bba5596147a26cb" {
		t.Error(id)
	}
	if ID("tree", nil) != EmptyTree {
		t.Error("the empty tree has another name")
	}
}

func TestRevisions(t *testing.T) {
	r, ids := made(t)
	tag, _ := r.Put("tag", []byte("object "+ids[0]+"\ntype commit\ntag v1\ntagger "+by.String()+"\n\nv1\n"))
	_ = r.SetRef("refs/tags/v1", tag, by, "")
	first := must(r.Commit(ids[0]))
	for rev, want := range map[string]string{
		"HEAD": ids[1], "@": ids[1], "main~1": ids[0], "HEAD^": ids[0], "HEAD^^": "", "HEAD~2": "", "main@{1}": ids[0], "@{0}": ids[1], "@{9}": "", ids[0][:7]: ids[0], "v1": tag, "v1^{}": ids[0], "v1^0": ids[0], "v1^{tree}": first.Tree,
		"HEAD~1:f": ID("blob", []byte("x\n")), "HEAD:d/a": ID("blob", []byte("a\n")), "HEAD:": must(r.Commit(ids[1])).Tree, "HEAD:nope": "", "nope": "", "": "", "../HEAD": "", "HEAD^{blob}": "", "HEAD~99999999999": "",
	} {
		if id, err := r.Resolve(rev); id != want && (want != "" || err == nil) {
			t.Errorf("%s is %s, %v; want %s", rev, id, err, want)
		}
	}
	if l := r.Log("HEAD"); len(l) != 2 || l[0].ID != ids[1] || l[1].Old != Zero || l[0].By.String() != by.String() {
		t.Errorf("%v", l)
	}
	if r.Base(ids[0], ids[1]) != ids[0] {
		t.Error("the older is not the base")
	}
	_ = r.Pack(map[string]string{"refs/remotes/o/x": ids[0]})
	if r.Refs("refs/remotes")["refs/remotes/o/x"] != ids[0] || r.Full("o/x") != "refs/remotes/o/x" {
		t.Error("a packed ref is not found")
	}
	if r.DropRef("refs/remotes/o/x"); r.Ref("refs/remotes/o/x") != "" {
		t.Error("a packed ref does not go")
	}
}

func TestIndex(t *testing.T) {
	r, _ := made(t)
	l := []Staged{{Path: "a", File: File{Plain, strings.Repeat("ab", 20)}, Size: 3, At: time.Unix(1700000000, 123), Dev: 7, Inode: 9, UID: 1, GID: 2}, {Path: "dir/with a long name", File: File{Exec, strings.Repeat("0f", 20)}, At: time.Unix(1700000001, 0), Dev: 7}}
	if err := r.SetIndex(slices.Clone(l)); err != nil {
		t.Fatal(err)
	}
	if got := r.Index(); !slices.EqualFunc(got, l, func(a, b Staged) bool {
		return a.At.Equal(b.At) && a.Path == b.Path && a.File == b.File && a.Size == b.Size && a.Inode == b.Inode && a.UID == b.UID
	}) {
		t.Errorf("%v", got)
	}
}

func TestSettings(t *testing.T) {
	b, _ := SetSetting(nil, "remote.origin.url", "https://x/y", false)
	b, _ = SetSetting(b, "user.name", "A B", false)
	b, _ = SetSetting(b, "remote.origin.url", "u", false)
	if string(b) != "[remote \"origin\"]\n\turl = u\n[user]\n\tname = A B\n" {
		t.Errorf("%q", b)
	}
	if l := Settings(b); !slices.Equal(l, []Setting{{"remote.origin.url", "u"}, {"user.name", "A B"}}) {
		t.Errorf("%v", l)
	}
	if _, ok := SetSetting(b, "user.email", "", true); ok {
		t.Error("what is not there went")
	}
}

func FuzzReading(f *testing.F) {
	r, ids := made(f)
	disk := r.Disk.(Memory)
	for _, n := range []string{"HEAD", "config", "logs/HEAD", "objects/" + ids[0][:2] + "/" + ids[0][2:]} {
		f.Add(disk[n], "HEAD~1^{tree}:d")
	}
	_ = r.SetIndex([]Staged{{Path: "a", File: File{Plain, strings.Repeat("ab", 20)}}})
	f.Add(disk["index"], "@{1}")
	f.Add([]byte("tree "+EmptyTree+"\nparent "+ids[0]+"\nauthor a <b> 99999999999999999999 +9999\n\n"), "x..y")
	f.Fuzz(func(_ *testing.T, b []byte, rev string) {
		m := maps.Clone(disk)
		r := Repo{Disk: m}
		_, _ = r.Resolve(rev)
		id, _ := r.Put("commit", b)
		id2, _ := r.Put("tree", b)
		m["index"], m["packed-refs"], m["logs/HEAD"], m["config"] = b, b, b, b
		m["objects/aa/"+strings.Repeat("a", 38)] = b
		_, _, _ = r.Object(strings.Repeat("a", 40))
		r.Index()
		r.Files(id2)
		r.Log("HEAD")
		r.Refs("refs")
		for _, c := range r.Walk([]string{id}, nil) {
			_ = c.Author.String()
		}
		for _, s := range Settings(b) {
			_, _ = SetSetting(b, s.Key, "v", false)
		}
		m["HEAD"] = b
		_, _ = r.Resolve(rev)
		c := Change{Path: "p", Old: File{Plain, "1"}, New: File{Plain, "2"}, A: b, B: bytes.ToUpper(b)}
		c.Hunks(3)
	})
}
