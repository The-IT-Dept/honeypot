// Package textdiff finds what differs between two texts, for diff and for git.
package textdiff

import "slices"

// Slide moves insertions and deletions that could stand in more than one place to the last of them, as GNU diff does.
func Slide(a, b []string, edits []Edit) []Edit {
	var out []Edit
	for i := len(edits) - 1; i >= 0; i-- {
		e := edits[i]
		endA, endB := len(a), len(b)
		if len(out) > 0 {
			endA, endB = out[len(out)-1].A1, out[len(out)-1].B1
		}
		for e.B1 == e.B2 && e.A2 < endA && a[e.A1] == a[e.A2] {
			e = Edit{e.A1 + 1, e.A2 + 1, e.B1 + 1, e.B2 + 1}
		}
		for e.A1 == e.A2 && e.B2 < endB && b[e.B1] == b[e.B2] {
			e = Edit{e.A1 + 1, e.A2 + 1, e.B1 + 1, e.B2 + 1}
		}
		if n := len(out) - 1; n >= 0 && e.A2 == endA && e.B2 == endB {
			out[n].A1, out[n].B1 = e.A1, e.B1
			continue
		}
		out = append(out, e)
	}
	slices.Reverse(out)
	return out
}

// Edit replaces lines A1 to A2 with B1 to B2.
type Edit struct{ A1, A2, B1, B2 int }

const (
	maxEdits = 1500    // beyond this many differences the rest counts as one change
	maxLooks = 1 << 28 // and so it does after this many looks at a pair of lines: a second or so
)

// Compare finds the differences between two lists by Myers' method. It calls rest, if that is not nil, while it is at
// it, and is done at once when that gives an error.
func Compare(rest func() error, a, b []string) []Edit {
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	na, nb := len(a), len(b)
	for na > pre && nb > pre && a[na-1] == b[nb-1] {
		na--
		nb--
	}
	x, y := a[pre:na], b[pre:nb]
	if len(x) == 0 && len(y) == 0 {
		return nil
	}
	whole := []Edit{{pre, na, pre, nb}}
	if len(x) == 0 || len(y) == 0 {
		return whole
	}
	n, m := len(x), len(y)
	v := make([]int32, 2*min(n+m, maxEdits)+3)
	mid := len(v) / 2
	var trail [][]int32
	found, looks := false, 0
	over := func() bool { return rest != nil && rest() != nil }
	for d := 0; d <= min(n+m, maxEdits) && !found; d++ {
		if over() {
			return whole
		}
		trail = append(trail, append([]int32(nil), v[mid-d:mid+d+1]...))
		for k := -d; k <= d; k += 2 {
			var i int
			if k == -d || k != d && v[mid+k-1] < v[mid+k+1] {
				i = int(v[mid+k+1])
			} else {
				i = int(v[mid+k-1]) + 1
			}
			j := i - k
			for i < n && j < m && x[i] == y[j] {
				if looks += 1 + len(x[i])/16; (i&(1<<13-1) == 0 || len(x[i]) > 1<<16) && over() {
					return whole
				}
				i++
				j++
			}
			if looks++; looks > maxLooks {
				return whole
			}
			v[mid+k] = int32(i)
			if i >= n && j >= m {
				found = true
				break
			}
		}
	}
	if !found {
		return whole
	}
	// Walk back, joining neighbouring insertions and deletions.
	var out []Edit
	add := func(e Edit) {
		if n := len(out); n > 0 && out[n-1].A1 == e.A2 && out[n-1].B1 == e.B2 {
			out[n-1].A1, out[n-1].B1 = e.A1, e.B1
			return
		}
		out = append(out, e)
	}
	i, j := n, m
	for d := len(trail) - 1; d > 0; d-- {
		w := trail[d]
		at := func(k int) int32 {
			if k < -d || k > d {
				return -1
			}
			return w[k+d]
		}
		k := i - j
		down := k == -d || k != d && at(k-1) < at(k+1)
		var pi int
		if down {
			pi = int(at(k + 1))
		} else {
			pi = int(at(k - 1))
		}
		pk := k - 1
		if down {
			pk = k + 1
		}
		pj := pi - pk
		if down {
			add(Edit{pre + pi, pre + pi, pre + pj, pre + pj + 1})
		} else {
			add(Edit{pre + pi, pre + pi + 1, pre + pj, pre + pj})
		}
		i, j = pi, pj
	}
	for l, r := 0, len(out)-1; l < r; l, r = l+1, r-1 {
		out[l], out[r] = out[r], out[l]
	}
	return out
}
