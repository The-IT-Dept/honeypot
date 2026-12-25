package git

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// held is a repository whose command may have 64 MB.
func held() (Repo, *int) {
	n := 0
	return Repo{Disk: Memory{}, Room: func(more int) bool { n += more; return n <= 64<<20 }}, &n
}

func grew(t *testing.T, what string, f func()) {
	t.Helper()
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	if n := (b.TotalAlloc - a.TotalAlloc) >> 20; n > 300 {
		t.Errorf("%s made %d MB", what, n)
	}
}

// Few bytes of a repository may stand for gigabytes: names below a directory with a long one, a history that names the
// same large object again and again, lines that are nothing but their ends.
func TestWhatIsReadIsPaidFor(t *testing.T) {
	r, held := held()
	blob, _ := r.Put("blob", []byte("a"))
	var many []byte
	for i := range 20000 {
		many = append(append(many, fmt.Sprintf("100644 f%d\x00", i)...), make([]byte, 20)...)
	}
	leaves, _ := r.Put("tree", many)
	id := strings.Repeat("\x11", 20)
	long := []byte("40000 " + strings.Repeat("d", 8<<20) + "\x00" + id)
	tree, _ := r.Put("tree", long)
	b, _ := r.Disk.Read("objects/" + leaves[:2] + "/" + leaves[2:])
	_ = r.Disk.Write("objects/11/"+strings.Repeat("11", 19), b)
	*held = 0
	grew(t, "a long name before many", func() { _ = r.Files(tree) })

	kids := map[string]File{}
	for i := range 40 {
		one, err := r.Put("blob", []byte(strings.Repeat("a", maxObject-i)))
		if err != nil {
			t.Fatal(err)
		}
		kids[fmt.Sprint(i)] = File{Plain, one}
	}
	*held = 0
	var l []Change
	grew(t, "forty files of 16 MB", func() {
		l = r.Between(nil, kids, func(_ string, f File, _ bool) []byte { _, b, _ := r.Object(f.ID); return b })
	})
	if *held < 64<<20 || len(l) != 40 {
		t.Error("nobody paid for", len(l), *held)
	}
	*held = 0
	grew(t, "ends of lines", func() { r.Versions([]byte(strings.Repeat("\n", maxObject)), []byte("a")).Hunks(3) })

	*held = 0
	from := make([]string, 40)
	for i := range from {
		from[i], _ = r.PutCommit(Commit{Tree: EmptyTree, Message: fmt.Sprint(i, strings.Repeat("m", maxObject/2))})
	}
	*held = 0
	grew(t, "messages", func() { r.Walk(from, nil) })
	if _, _, err := (Repo{Disk: r.Disk}).Object(blob); err != nil {
		t.Error(err) // nobody to ask is not a no
	}
}

func TestGraphIsBounded(t *testing.T) {
	parents := make([]string, 60)
	grew(t, "a graph", func() {
		g := &Graph{}
		for i := range 100 {
			for k := range parents {
				parents[k] = fmt.Sprint(i, "-", k)
			}
			g.Draw(Commit{ID: fmt.Sprint("c", i), Parents: parents}, "a", true, false, false)
		}
		if n := len(g.Draw(Commit{ID: "x"}, strings.Repeat("\n", 1<<20), true, false, true)); n > maxDrawn+1<<20 {
			t.Error(n)
		}
	})
}

// Two files whose lines are all alike but for the first and last cost the most to compare.
func TestCompareLooksUp(t *testing.T) {
	a, b := []byte("b\n"+strings.Repeat("a\n", 3000000)+"c\n"), []byte("d\n"+strings.Repeat("a\n", 2900000)+"e\n")
	began, over := time.Now(), errors.New("over")
	r := Repo{Rest: func() error {
		if time.Since(began) > 300*time.Millisecond {
			return over
		}
		return nil
	}}
	c := r.Versions(a, b)
	at := time.Now()
	began = at
	c.Edits()
	if d := time.Since(at); d > 2*time.Second {
		t.Error("it went on for", d)
	}
}
