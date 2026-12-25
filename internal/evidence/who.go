package evidence

import (
	"net/netip"
	"slices"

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
	l, _ := c.Visits(p.First)
	var best *Visit
	tool := ""
	for i := range l {
		v := &l[i]
		if !from[v.Source] || v.Start.After(p.Last) {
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
