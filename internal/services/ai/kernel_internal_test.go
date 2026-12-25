package ai

import (
	"slices"
	"testing"

	"github.com/the-it-dept/honeypot/internal/cmds/core"
)

// TestKernelsThatWait has a kernel pushed out while its cell waits. It is counted once it has run, or nothing would ever
// empty it.
func TestKernelsThatWait(t *testing.T) {
	k := &core.Kernel{}
	whileLive(k, func() {
		for range maxLiveKernels {
			whileLive(&core.Kernel{}, func() {})
		}
	})
	if n := len(liveKernels.l); n != maxLiveKernels || !slices.Contains(liveKernels.l, k) {
		t.Errorf("%d kernels are counted, and the one that waited: %v", n, slices.Contains(liveKernels.l, k))
	}
}
