package git

import (
	"testing"
	"time"
)

func TestPacks(t *testing.T) {
	a, b := Repo{Disk: Memory{}}, Repo{Disk: Memory{}}
	by := Person{Name: "x", Email: "x@example.com", At: time.Unix(1700000000, 0)}
	commit := func(text string, parents ...string) string {
		blob, _ := a.Put("blob", []byte(text))
		same, _ := a.Put("blob", []byte("same"))
		tree, _ := a.PutTree(map[string]File{"d/f": {Plain, blob}, "g": {Plain, same}})
		id, _ := a.PutCommit(Commit{Tree: tree, Parents: parents, Author: by, Committer: by, Message: text + "\n"})
		return id
	}
	one := commit("one")
	two := commit("two", one)
	for _, x := range []struct {
		from, not []string
		n         int
	}{{[]string{one}, nil, 5}, {[]string{two}, []string{one}, 4}} {
		p, err := a.Bundle(a.Reach(x.from, x.not))
		if err != nil {
			t.Fatal(err)
		}
		if n, err := b.Unbundle(p, 1<<20); n != x.n || err != nil {
			t.Errorf("%d objects, want %d: %v", n, x.n, err)
		}
		if _, err := b.Unbundle(p, 10); err == nil {
			t.Error("a pack that is too large is taken")
		}
		for i := range p {
			q := append([]byte{}, p...)
			q[i] ^= 0x55
			_, _ = Repo{Disk: Memory{}}.Unbundle(q[:len(q)-i%3], 1<<16) // must not panic
		}
	}
	if c, err := b.Commit(two); err != nil || len(b.Files(c.Tree)) != 2 {
		t.Errorf("%v %v", c, err)
	}
	made, err := apply([]byte("hello world"), []byte("\x0b\x0b\x90\x06\x05there"), 1<<10, func(int) bool { return true })
	if err != nil || string(made) != "hello there" {
		t.Errorf("%q %v", made, err)
	}
	if l, rest, ok := Packets([]byte(Line("a\n") + Line("b") + Flush + "PACK")); !ok || len(l) != 2 || l[0] != "a" || string(rest) != "PACK" {
		t.Errorf("%q %q %v", l, rest, ok)
	}
}
