package bomb

import (
	"context"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

type verdict struct {
	testing.TB
	failed bool
}

func (*verdict) Helper()                 {}
func (v *verdict) Errorf(string, ...any) { v.failed = true }

// What the other packages rely on: that it tells too much, and too long, from what is merely thrown away.
func TestRun(t *testing.T) {
	if raced.On {
		t.Skip("it measures memory and time")
	}
	var sink []byte
	for name, c := range map[string]struct {
		f   func(context.Context)
		bad bool
	}{
		"little": {func(context.Context) {}, false},
		"held": {func(ctx context.Context) {
			sink = make([]byte, 2*most)
			for i := 0; i < len(sink); i += 4096 {
				sink[i] = 1
			}
			<-ctx.Done()
			sink = nil
		}, true},
		"late": {func(ctx context.Context) { <-ctx.Done(); time.Sleep(raced.Limit(afterit) + 100*time.Millisecond) }, true},
	} {
		v := &verdict{TB: t}
		if Run(v, name, c.f); v.failed != c.bad {
			t.Errorf("%s: failed is %v", name, v.failed)
		}
	}
	_ = sink
}
