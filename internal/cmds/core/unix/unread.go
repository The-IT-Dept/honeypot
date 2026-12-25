package unix

import (
	"context"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// unread is the memory of what was sent and waits to be read. It has a holding of its own, since those who sent it may be
// gone by then, and whoever made the pipe as well. Its owner's lock guards it, and it is ready with whose it is.
type unread struct {
	of    *shell.Proc
	hold  *budget.Hold
	taken int64
	still func() bool
	over  bool
}

// free is what may wait without a charge, so that a pipe that carries a few words costs nothing.
const free = 512

// is says that n bytes wait now, and is false when there is no memory for so many.
func (u *unread) is(n int, lose func()) bool {
	if n <= free && u.taken == 0 || u.of == nil {
		return true
	}
	need := (int64(n) + 4095) &^ 4095
	if need <= u.taken {
		u.hold.Release(u.taken - need)
		u.taken = need
		return true
	}
	if u.over {
		return false
	}
	if u.hold == nil {
		var ctx context.Context
		ctx, u.hold = u.of.Deps.Budget.Open(context.Background(), u.of.Sess.Src.Addr())
		if !u.of.Sess.Inside() {
			u.hold.Guest()
		}
		u.still = context.AfterFunc(ctx, lose) // when the memory is wanted back
	}
	if u.hold.Charge(need-u.taken) != nil {
		return false
	}
	u.taken = need
	return true
}

// end gives it all back: nothing will wait any more.
func (u *unread) end() {
	if u.over = true; u.hold != nil {
		u.still()
		u.hold.Close()
		u.hold, u.taken = nil, 0
	}
}
