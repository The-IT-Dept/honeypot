package git

import (
	"slices"
	"strings"
)

// Lined puts commits in the order in which --graph draws them: each line of history in one piece.
func Lined(l []Commit) (out []Commit) {
	all := map[string]Commit{}
	kids := map[string]int{}
	for _, c := range l {
		all[c.ID] = c
		for _, p := range c.Parents {
			kids[p]++
		}
	}
	var ready []Commit
	for _, c := range slices.Backward(l) {
		if kids[c.ID] == 0 {
			ready = append(ready, c)
		}
	}
	for len(ready) > 0 {
		c := ready[len(ready)-1]
		ready = ready[:len(ready)-1]
		out = append(out, c)
		for _, p := range c.Parents {
			if kids[p]--; kids[p] == 0 {
				if x, ok := all[p]; ok {
					ready = append(ready, x)
				}
			}
		}
	}
	return out
}

const (
	maxCols  = 1000     // lines of history beside each other
	maxDrawn = 16 << 20 // bytes of one commit with its lines
)

// Graph draws the lines of history beside a log. It keeps the commit that each column waits for.
type Graph struct{ cols []string }

// Draw puts text, what the log says of c, beside its star. A log of one line for each commit bends its lines between
// them; a long one has a gap before each but the first, and room to bend beside the text.
func (g *Graph) Draw(c Commit, text string, long, first, last bool) string {
	bars := func(n int) string { return strings.Repeat("| ", max(0, n)) }
	gap := bars(len(g.cols))
	at := slices.Index(g.cols, c.ID)
	if at < 0 {
		at = len(g.cols)
		g.cols = append(g.cols, c.ID)
	}
	parents := c.Parents[:min(len(c.Parents), max(0, maxCols-len(g.cols)))]
	right := len(g.cols) - at - 1
	width := 2 * (len(g.cols) - 1 + max(1, len(parents)))
	head := bars(at) + "* " + bars(right)
	var next []string // the lines below the star that bend
	switch n := len(parents); {
	case n == 2 && at > 0 && g.cols[at-1] == parents[0]: // the line that it joins is beside it
		next = append(next, bars(at-1)+"|/| "+bars(right))
		parents = parents[1:]
		width -= 2
	case n > 1:
		next = append(next, bars(at)+"|"+strings.Repeat("\\ ", n-1+right))
	case n == 0 && right > 0:
		next = append(next, bars(at)+strings.Repeat(" /", right))
	}
	g.cols = slices.Concat(g.cols[:at:at], parents, g.cols[at+1:])
	for j := 1; j < len(g.cols); {
		i := slices.Index(g.cols, g.cols[j])
		if i == j {
			j++
			continue
		}
		rest := len(g.cols) - j - 1
		if j-i == 1 {
			next = append(next, bars(i)+"|/"+strings.Repeat(" /", rest))
		} else {
			next = append(next, bars(i+1)+strings.Repeat("|_", j-i-2)+"|/"+strings.Repeat(" /", rest), bars(i)+"|/"+strings.TrimSuffix(bars(j-i-1+rest), " "))
		}
		g.cols = slices.Delete(g.cols, j, j+1)
	}
	pad := func(s string) string { return s + strings.Repeat(" ", max(0, width-len(s))) }
	var b strings.Builder
	if long && !first {
		b.WriteString(pad(gap) + "\n")
	}
	bend := func() {
		for _, l := range next {
			b.WriteString(pad(l) + "\n")
		}
		next = nil
	}
	b.WriteString(pad(head))
	i := -1
	for l := range strings.SplitAfterSeq(strings.TrimSuffix(text, "\n"), "\n") {
		i++
		if b.Len()+2*len(l)+width > maxDrawn {
			break
		}
		if i == 1 && !long {
			bend()
		}
		if i > 0 && len(next) > 0 {
			b.WriteString(pad(next[0]))
			next = next[1:]
		} else if i > 0 {
			b.WriteString(pad(bars(len(g.cols))))
		}
		b.WriteString(l)
	}
	b.WriteByte('\n')
	if !last {
		bend()
	}
	return b.String()
}
