package unix

import (
	"slices"
	"sync"
	"testing"
)

type nothing struct{ kind }

func (nothing) close() {}

// TestEveryFileItsNumber opens files in many threads at once: no two may get the same descriptor.
func TestEveryFileItsNumber(t *testing.T) {
	for range 200 {
		p := &Proc{fds: map[int]*File{}, keep: map[int]bool{}}
		got := make([]int, 32)
		var all sync.WaitGroup
		for i := range got {
			all.Go(func() {
				fd, err := p.Add(&File{kind: nothing{}}, 3)
				if err != nil {
					t.Error(err)
				}
				got[i] = fd
			})
		}
		all.Wait()
		slices.Sort(got)
		for i, fd := range got {
			if fd != i+3 {
				t.Fatalf("descriptors %v", got)
			}
		}
	}
}
