package cc

import (
	"context"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// toll is what the compiler, and the memory of a program, ask before they make anything whose size follows from what a
// visitor wrote. They count bytes rather than words: a macro makes a megabyte out of a letter. A nil toll is for the C
// library, which is ours.
type toll struct {
	ctx  context.Context
	hold *budget.Hold
	out  func(err error) // ends the work: it panics
	left int64           // of what was charged
	took int64
	mark int64 // what the lists of the macro that is being expanded took
	toil int
}

const (
	tollStep = 256 << 10 // charged at a time, so that not each token asks the account
	stint    = 1 << 18   // steps of a few nanoseconds between two looks at whether anybody still waits
	maxWord  = 64 << 10  // of a name, or of what a message says
)

func newToll(ctx context.Context, out func(err error)) *toll {
	if ctx == nil {
		return nil
	}
	return &toll{ctx: ctx, hold: budget.From(ctx), out: out}
}

// take counts n bytes that are about to be made.
func (o *toll) take(n int) {
	if o == nil {
		return
	}
	if o.left -= int64(n); o.left >= 0 {
		return
	}
	more := max(tollStep, -o.left)
	if err := o.hold.Charge(more); err != nil {
		o.out(err)
	}
	o.left += more
	o.took += more
}

// give is for n bytes that nothing refers to any more.
func (o *toll) give(n int) {
	if o == nil {
		return
	}
	if o.left += int64(n); o.left > 4*tollStep {
		back := min(o.left-tollStep, o.took)
		o.hold.Release(back)
		o.left -= back
		o.took -= back
	}
}

// done gives everything back but keep bytes.
func (o *toll) done(keep int) {
	if o == nil {
		return
	}
	if back := o.took - int64(keep); back > 0 {
		o.hold.Release(back)
		o.took -= back
	}
	o.left = 0
}

// close gives everything back for good: a thread that is still on its way out pays no more.
func (o *toll) close() {
	o.done(0)
	o.hold = nil
}

// step counts work, and lets others run after some of it.
func (o *toll) step(n int) {
	if o == nil {
		return
	}
	if o.toil += n; o.toil < stint && !budget.Tight() {
		return
	}
	o.toil = 0
	if err := budget.Rest(o.ctx); err != nil {
		o.out(err)
	}
}

// text is one that the compiler makes of at most most bytes. What is kept of it is to be taken.
func (o *toll) text(most int) *budget.Text {
	if o == nil {
		return budget.NewText(context.Background(), most, func(error) { panic(errTooLarge) })
	}
	return budget.NewText(o.ctx, most, o.out)
}

// kept ends a text that stays.
func (o *toll) kept(t *budget.Text) string {
	o.take(t.Len())
	return t.String()
}
