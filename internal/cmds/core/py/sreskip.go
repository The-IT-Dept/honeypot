package py

// ahead is how many characters of a place a filter looks at.
const ahead = 4

// filter tells at a glance most of the places where a pattern cannot match, so that a search through a large file does not
// run the pattern at each of its bytes. The ways to begin a match are dealt out over eight classes, and at says for each of
// the first characters, by its number, which classes may have that one there. A place is worth a try if some class may have
// all of them. It never says no to one that matches.
type filter struct {
	at [ahead][256]uint8
}

// may reports whether a match may begin with these.
func (f *filter) may(a, b, c, d byte) bool {
	return f.at[0][a]&f.at[1][b]&f.at[2][c]&f.at[3][d] != 0
}

// near is may for characters that may have larger numbers, which any class may have.
func (f *filter) near(l []rune) bool {
	m := uint8(0xff)
	for i, c := range l[:ahead] {
		if c < 256 {
			m &= f.at[i][c]
		}
	}
	return m != 0
}

// here is may for a place in a text.
func (f *filter) here(s *subject, pos int) bool {
	if s.r != nil {
		return f.near(s.r[pos:])
	}
	return f.may(s.s[pos], s.s[pos+1], s.s[pos+2], s.s[pos+3])
}

// skip is the first place from pos on that is worth a try. The last few are, as a short match may end there.
func (f *filter) skip(r *rxRun, pos int) int {
	for last := r.end - ahead; pos <= last; {
		from, stop := pos, min(last, pos+4096)
		if s := r.s.s; r.s.r == nil {
			for pos <= stop && !f.may(s[pos], s[pos+1], s[pos+2], s[pos+3]) {
				pos++
			}
		} else {
			for pos <= stop && !f.near(r.s.r[pos:]) {
				pos++
			}
		}
		if r.step((pos - from) / 4); pos <= stop {
			break
		}
	}
	return pos
}

// filterer goes through the beginnings of a pattern.
type filterer struct {
	f     *filter
	p     []rxIns
	seen  map[[3]int]bool
	class int
}

// filterOf makes the filter of a pattern, or nil if there is none that would tell anything.
func filterOf(p []rxIns) *filter {
	m := &filterer{f: &filter{}, p: p, seen: map[[3]int]bool{}}
	if !m.from(0, 0, 0) {
		return nil
	}
	for i := range m.f.at {
		few := 0
		for _, c := range m.f.at[i] {
			if c == 0 {
				few++
			}
		}
		if few >= 64 {
			return m.f
		}
	}
	return nil
}

// from follows the pattern from pc on, where k characters have been taken. It gives up on a pattern that branches a lot.
func (m *filterer) from(pc, k, class int) bool {
	for k < ahead {
		at := [3]int{pc, k, class}
		if m.seen[at] {
			return true
		}
		if m.seen[at] = true; len(m.seen) > 2000 {
			return false
		}
		switch x := &m.p[pc]; x.kind {
		case rxChar, rxNot, rxAny, rxAll, rxSet, rxCat:
			m.takes(x, k, class)
			k++
			pc++
		case rxAt, rxMark, rxInit:
			pc++
		case rxJump:
			pc = x.a
		case rxSplit:
			other := class
			if k == 0 && m.class < 7 {
				m.class++
				other = m.class
			}
			if !m.from(x.b, k, other) {
				return false
			}
			pc = x.a
		case rxLoop:
			if !m.from(x.b, k, class) { // though it may have to do the body first: that may be empty
				return false
			}
			pc++
		case rxOne:
			for n := 0; k+n < ahead; n++ {
				if n >= x.lo && !m.from(pc+1, k+n, class) {
					return false
				}
				if n >= x.hi {
					break
				}
				m.takes(x.unit, k+n, class)
			}
			return true
		case rxSub:
			if !x.look {
				m.anything(k, class)
				return true
			}
			pc++ // it can only say no
		default:
			m.anything(k, class)
			return true
		}
	}
	return true
}

func (m *filterer) takes(x *rxIns, k, class int) {
	for c := range 256 {
		if x.fits(rune(c)) {
			m.f.at[k][c] |= 1 << class
		}
	}
}

func (m *filterer) anything(k, class int) {
	for ; k < ahead; k++ {
		for c := range m.f.at[k] {
			m.f.at[k][c] |= 1 << class
		}
	}
}
