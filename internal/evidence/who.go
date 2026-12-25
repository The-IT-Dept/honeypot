package evidence

import (
	"net/netip"
	"slices"
	"time"

	"github.com/the-it-dept/honeypot/internal/source"
)

// Judge puts into a party who was at its keyboard: the verdict of the visit of its addresses in which most was done, and
// what any of them said of itself.
func (c *Casebook) Judge(p *Party) {
	from := map[string]bool{}
	for _, a := range slices.Concat(p.From, []netip.Addr{p.Address}) {
		from[source.Of(a).Addr().String()] = true
	}
	for _, s := range p.Trail {
		from[source.Of(s.From).Addr().String()] = true
	}
	l := c.visitsOf(from, p.First)
	var best *Visit
	tool := ""
	for i := range l {
		v := &l[i]
		if v.Start.After(p.Last) {
			continue
		}
		if tool == "" {
			tool = v.Tool
		}
		// Many commands say more of a hand than few, and one that gave its name says most.
		if best == nil || len(v.Said) > len(best.Said) || len(v.Said) == len(best.Said) && v.Commands > best.Commands {
			best = v
		}
	}
	if best == nil {
		return
	}
	x := best.Verdict
	x.Reasons = slices.Clone(x.Reasons)
	if x.Tool == "" {
		x.Tool = tool
	}
	p.Judged = &x
}

// visitsOf are the visits of some sources since a time, latest first. Only theirs are judged: there may be a thousand.
func (c *Casebook) visitsOf(from map[string]bool, since time.Time) (l []Visit) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, v := range c.visits {
		if from[v.Source] && v.Line != "" && !v.Last.Before(since) {
			x := v.Visit
			x.Verdict = v.verdict()
			l = append(l, x)
		}
	}
	for _, v := range c.past {
		if from[v.Source] && !v.Last.Before(since) {
			l = append(l, v)
		}
	}
	slices.SortFunc(l, func(a, b Visit) int { return b.Last.Compare(a.Last) })
	return l
}
