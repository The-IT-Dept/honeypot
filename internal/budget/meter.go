package budget

import "context"

// Meter charges for a program that takes its memory in small pieces, such as an interpreter: a piece of meterStep at a
// time, so that not each of them asks the account. The program gives nothing back before its holding is closed.
type Meter struct{ left int64 }

const meterStep = 1 << 20

// Take counts n more bytes against the holding of ctx, and reports whether there was room.
func (m *Meter) Take(ctx context.Context, n int) bool {
	if m.left -= int64(n); m.left >= 0 || ctx == nil {
		return true
	}
	more := meterStep - m.left
	if From(ctx).Charge(more) != nil {
		return false
	}
	m.left += more
	return true
}
