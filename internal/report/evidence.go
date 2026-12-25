package report

import (
	"cmp"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/evidence"
	"github.com/the-it-dept/honeypot/internal/store"
)

// kindTitles are the names of the kinds of mark for people.
var kindTitles = map[string]string{evidence.Key: "SSH key", evidence.Wallet: "wallet", evidence.Drop: "sends loot to", evidence.File: "file", evidence.URL: "address to fetch from", evidence.Host: "server", evidence.Script: "the same commands",
	evidence.Target: "tunnel to", evidence.Command: "command", evidence.Path: "web path", evidence.Agent: "user agent", evidence.Client: "client", evidence.IP: "address", evidence.Pool: "mining pool", evidence.Mail: "mail address"}

// KindTitle is a kind of mark for people.
func KindTitle(kind string) string { return cmp.Or(kindTitles[kind], kind) }

// Add puts into the report what the evidence says about the time since from: at most n of each list.
func (x *Summary) Add(c *evidence.Casebook, from time.Time, n int) {
	x.Known = c.Since()
	x.New = c.New(from, n)
	x.Campaigns = c.Campaigns(from)
	x.Campaigns = x.Campaigns[:min(n, len(x.Campaigns))]
	if x.Story != nil {
		for i := range x.Story.Parties {
			c.Judge(&x.Story.Parties[i])
		}
		for i := range x.Story.Parties {
			for _, id := range x.Story.Parties[i].Sessions {
				if y := &x.Story.Parties[i]; y.Campaign == "" {
					y.Campaign = c.Of(id)
				}
			}
		}
	}
	l, who := c.Visits(from)
	x.Who = who
	for _, v := range l { // scripts are nearly everybody
		if v.Who != evidence.Program && len(x.Visitors) < n {
			x.Visitors = append(x.Visitors, v)
		}
	}
}

// evidence writes that part of the report.
func (x *Summary) evidence(p *printer) {
	if len(x.New) > 0 {
		p.f("\nNew: never seen here before\n")
		if x.New[0].At.Sub(x.Known) < 24*time.Hour { // the latest of the first kind is as good as any
			p.f("  This sensor began to remember on %s, so for the first days much is new.\n", x.Known.UTC().Format("2006-01-02 15:04"))
		}
		for _, s := range x.New {
			p.f("  %s  %-21s  %s  %s\n", s.At.UTC().Format("01-02 15:04"), KindTitle(s.Kind), store.Show(s.Text), store.Show(s.Source))
		}
	}
	told := map[string]bool{}
	if x.Story != nil {
		for _, y := range x.Story.Parties {
			told[y.Campaign] = true
		}
	}
	for i, c := range slices.DeleteFunc(slices.Clone(x.Campaigns), func(c evidence.Campaign) bool { return told[c.ID] }) {
		if i == 0 {
			p.f("\nOther campaigns: sessions with a key, file, address, wallet or script in common\n")
		}
		p.f("  %s\n", CampaignLine(c))
	}
	if len(x.Visitors) > 0 {
		p.f("\nNot scripts, as far as one can tell (%d of the latest %d visits that did something)\n", total(x.Who)-x.Who[evidence.Program], total(x.Who))
		for _, v := range x.Visitors {
			p.f("  %s  %-8s %3d%%  %s  %-15s  %3d commands  %s\n", v.Last.UTC().Format("01-02 15:04"), v.Who, v.Score, store.Show(v.Session), store.Show(v.Source), v.Commands, store.Show(v.Line))
			if v.Tool != "" {
				p.f("               by its looks %s\n", store.Show(v.Tool))
			}
			for _, s := range v.Said {
				p.f("               said at %s\n", SaidLine(s))
			}
		}
	}
}

func total(m map[string]int) (n int) {
	for _, x := range m {
		n += x
	}
	return n
}

// CampaignLine says what a campaign is in one line of safe text.
func CampaignLine(c evidence.Campaign) string {
	var kinds []string
	for _, m := range c.Marks {
		if t := KindTitle(m.Kind); !slices.Contains(kinds, t) {
			kinds = append(kinds, t)
		}
	}
	p := &printer{w: &strings.Builder{}}
	p.f("%s  last %s  %s from %s  by %s  %s", c.ID, c.Last.UTC().Format("01-02 15:04"), evidence.Many(c.Sessions, "session"), evidence.Many(c.Networks, "network"), strings.Join(kinds, ", "), store.Show(c.About()))
	return p.w.(*strings.Builder).String()
}

// Campaigns prints a list of them, latest first.
func Campaigns(w io.Writer, l []evidence.Campaign, asJSON bool) error {
	if asJSON {
		if l == nil {
			l = []evidence.Campaign{}
		}
		return JSON(w, l)
	}
	p := &printer{w: w}
	for _, c := range l {
		p.f("%s\n", CampaignLine(c))
	}
	return p.err
}

// Campaign prints all that is known of one.
func Campaign(w io.Writer, c evidence.Campaign, asJSON bool) error {
	if asJSON {
		return JSON(w, c)
	}
	const day = "2006-01-02 15:04"
	p := &printer{w: w}
	p.f("Campaign %s\n%s to %s\n%s from %s, through %s\n", c.ID, c.First.UTC().Format(day), c.Last.UTC().Format(day+" UTC"), evidence.Many(c.Sessions, "session"), evidence.Many(c.Networks, "network"), store.Show(strings.Join(c.Services, ", ")))
	if len(c.Tags) > 0 {
		p.f("Tags: %s\n", store.Show(strings.Join(c.Tags, ", ")))
	}
	p.f("\nWhat they have in common\n")
	for _, m := range c.Marks {
		p.f("  %6d  %-21s  %s\n", m.N, KindTitle(m.Kind), store.Show(cmp.Or(m.Text, m.Value)))
	}
	p.f("\nNetworks\n")
	for _, o := range slices.Backward(c.From) {
		p.f("  %s  %s\n", o.Last.UTC().Format(day), store.Show(strings.TrimSuffix(o.Net.String(), "/32")))
	}
	p.f("\nLatest sessions\n")
	for _, s := range slices.Backward(c.Latest) {
		p.f("  %s\n", store.Show(s))
	}
	if len(c.Related) > 0 {
		p.f("\nSomebody had marks of these as well: %s\n", strings.Join(c.Related, ", "))
	}
	return p.err
}
