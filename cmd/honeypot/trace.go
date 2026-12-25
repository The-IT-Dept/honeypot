package main

import (
	"bufio"
	"cmp"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/big"
	"github.com/the-it-dept/honeypot/internal/config"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/report"
	"github.com/the-it-dept/honeypot/internal/store"
	"github.com/the-it-dept/honeypot/internal/taken"
)

// copyOf is what is known of a file that somebody has brought.
type copyOf struct {
	File    string        `json:"file"`
	Mark    string        `json:"mark,omitempty"`
	Sure    bool          `json:"sure"`             // the whole mark was read, and not only enough of it to tell it from others
	Source  *netip.Prefix `json:"source,omitempty"` // that the copy was made for
	Visits  []visit       `json:"visits,omitempty"` // in which such copies were taken
	Linked  []string      `json:"linked,omitempty"` // addresses that are known to be the same visitor's
	comment string
}

// visit is a file that was taken with the mark in it.
type visit struct {
	taken.Sum
	Session string    `json:"session"`
	Service string    `json:"service"`
	Time    time.Time `json:"time"`
}

// trace says whom a file was given to, by the mark that is in it: see internal/big.
func (c *cli) trace(args []string) error {
	state := c.stateDir()
	asJSON := c.fs.Bool("json", false, "write JSON")
	files, err := c.parse(args, 50)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		c.fs.Usage()
		return errUsage
	}
	dir, err := state()
	if err != nil {
		return err
	}
	seed, err := c.seed(dir)
	if err != nil {
		return err
	}
	key := big.NewKey(seed)
	var out []copyOf
	for _, name := range files {
		x := copyOf{File: name}
		r, err := readMark(key, name)
		if err != nil {
			return err
		}
		if err := c.whose(filepath.Join(dir, eventDir), key, r, &x); err != nil {
			return err
		}
		out = append(out, x)
	}
	if *asJSON {
		return report.JSON(c.out, out)
	}
	for _, x := range out {
		if err := x.tell(c.out); err != nil {
			return err
		}
	}
	return nil
}

// seed is that of the honeypot whose state is in dir.
func (c *cli) seed(dir string) ([]byte, error) {
	id, err := readIdentity(dir)
	if err != nil {
		return nil, err
	}
	if id.Seed == "" {
		if cfg, err := config.Load(c.fs.Lookup("config").Value.String()); err == nil {
			id.Seed = cfg.Seed
		}
	}
	if id.Seed == "" {
		return nil, fmt.Errorf("no seed in %s: the mark can be read only with that of the honeypot which the file is from", dir)
	}
	return []byte(id.Seed), nil
}

// readMark reads the mark of a file, packed with gzip or not.
func readMark(key *big.Key, name string) (big.Reading, error) {
	in := io.Reader(os.Stdin)
	if name != "-" {
		f, err := os.Open(name) //nolint:gosec // the operator names it
		if err != nil {
			return big.Reading{}, err
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	b := bufio.NewReaderSize(in, 64<<10)
	if head, _ := b.Peek(2); string(head) == "\x1f\x8b" {
		z, err := gzip.NewReader(b)
		if err != nil {
			return big.Reading{}, fmt.Errorf("%s: %w", name, err)
		}
		r, err := key.Read(z)
		if err != nil && r.Seen == 0 {
			return r, fmt.Errorf("%s: %w", name, err)
		}
		return r, nil // of one that is cut off, what there is
	}
	return key.Read(b)
}

// whose finds the visits that a mark is from. The mark says itself for which address the copy was made; the log says
// what was taken with it, and who else is that visitor.
func (c *cli) whose(dir string, key *big.Key, r big.Reading, x *copyOf) error {
	last := map[string]visit{} // by mark and path
	linked := map[string][]string{}
	_, err := store.Scan(c.ctx, dir, time.Time{}, func(e event.Event) error {
		if e.Kind == event.Linked {
			if to, _ := e.Data["to"].(string); to != "" && len(linked) < 10_000 && !slices.Contains(linked[to], e.SrcIP.String()) {
				linked[to] = append(linked[to], e.SrcIP.String())
			}
			return nil
		}
		if s, ok := taken.Of(&e); ok && s.Mark != "" && len(last) < 100_000 {
			last[s.Mark+" "+s.Path] = visit{s, e.Session, e.Service, e.Time.UTC()}
		}
		return nil
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var fits []string
	for _, v := range last {
		if m, ok := taken.ReadMark(v.Mark); ok && !slices.Contains(fits, v.Mark) && (r.Sure() && m == r.Mark || !r.Sure() && r.Fits(m)) {
			fits = append(fits, v.Mark)
		}
	}
	switch {
	case r.Sure():
		x.Mark, x.Sure = taken.MarkText(r.Mark), true
	case len(fits) == 1:
		x.Mark = fits[0]
	case len(fits) > 1:
		x.comment = fmt.Sprintf("the piece is too small: it could be from the copies of %d visitors", len(fits))
		return nil
	default:
		x.comment = "no mark of this honeypot in it, or too little of the file to tell: some 20 KB of numbers are needed"
		return nil
	}
	m, _ := taken.ReadMark(x.Mark)
	p := key.Source(m)
	x.Source = &p
	for _, v := range last {
		if v.Mark == x.Mark {
			x.Visits = append(x.Visits, v)
		}
	}
	slices.SortFunc(x.Visits, func(a, b visit) int { return cmp.Or(b.Time.Compare(a.Time), strings.Compare(a.Path, b.Path)) })
	for to, l := range linked {
		if o, err := netip.ParsePrefix(to); err == nil && o.Overlaps(p) {
			x.Linked = append(x.Linked, l...)
		}
	}
	slices.Sort(x.Linked)
	x.Linked = slices.Compact(x.Linked)
	return nil
}

func (x *copyOf) tell(w io.Writer) error {
	var b strings.Builder
	b.WriteString(store.Show(x.File) + ": ")
	if x.Source == nil {
		b.WriteString(x.comment + ".\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	who := x.Source.String()
	if x.Source.IsSingleIP() {
		who = x.Source.Addr().String()
	}
	fmt.Fprintf(&b, "the copy that was made for %s (mark %s)\n", who, x.Mark)
	if len(x.Linked) > 0 {
		fmt.Fprintf(&b, "  who also came from %s\n", store.Show(strings.Join(x.Linked, ", ")))
	}
	for i, v := range x.Visits {
		if i == 20 {
			fmt.Fprintf(&b, "  and %d more files\n", len(x.Visits)-i)
			break
		}
		fmt.Fprintf(&b, "  %s  %s, from %s over %s: honeypot sessions %s\n", v.Time.Format("2006-01-02 15:04"), store.Show(v.String()), store.Show(strings.Join(v.From, ", ")), store.Show(v.Service), store.Show(v.Session))
	}
	if len(x.Visits) == 0 {
		b.WriteString("  The logs that are kept tell of nothing that was taken with it.\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
