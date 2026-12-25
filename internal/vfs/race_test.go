package vfs

import (
	"fmt"
	"sync"
	"testing"
)

// A visitor may go on writing while so many others come that its overlay retires.
func TestWritesWhileRetiring(t *testing.T) {
	h := NewHomes(NewTree(at).Freeze(), 1)
	h.OnKeys = func(string, string, []byte) {}
	for i := range 50 {
		var both sync.WaitGroup
		f := h.For(fmt.Sprint(i)).As(0, 0)
		both.Go(func() {
			for range 20 {
				_ = f.WriteFile("/authorized_keys", []byte("ssh-rsa A"), 0o600)
			}
		})
		both.Go(func() { h.For(fmt.Sprint(i + 1)) })
		both.Wait()
	}
}
