package longsum

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

type counting struct{ calls *int }

func (c counting) Fill(b []byte, off int64, mark uint64) {
	*c.calls++
	for i := range b {
		b[i] = byte(uint64(off)+uint64(i)) ^ byte(mark)
	}
}

// The sum is the right one, two who ask at once share the work, and what is done of it stays when somebody leaves.
func TestOf(t *testing.T) {
	calls, size := 0, int64(piece*5+77)
	body := vfs.NewBody("/x", counting{&calls}, size)
	base := vfs.NewTree(time.Now())
	base.Freeze()
	h := vfs.NewHomes(base, 4)
	f := h.For("a").As(0, 0).View(body, "/x")
	want := sha256.New()
	b := make([]byte, size)
	_, _ = f.ReadAt(b, 0)
	want.Write(b)
	calls = 0
	ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
	Of(ctx, f, sha256.New(), nil)
	cancel()
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if got := Of(t.Context(), f, sha256.New(), nil); got != hex.EncodeToString(want.Sum(nil)) {
				t.Errorf("%s", got)
			}
		})
	}
	wg.Wait()
	if most := int(size/(256<<10)) + 1; calls > most {
		t.Errorf("read %d pieces of %d", calls, most)
	}
}
