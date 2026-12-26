// Command honeypot pretends to be a GPU server and records what is done to it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/the-it-dept/honeypot/deploy"
	"github.com/the-it-dept/honeypot/internal/config"
	"github.com/the-it-dept/honeypot/internal/evidence"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/record"
	"github.com/the-it-dept/honeypot/internal/report"
	"github.com/the-it-dept/honeypot/internal/source"
	"github.com/the-it-dept/honeypot/internal/store"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// version is set by the release build.
var version = ""

const defaultConfig = "/etc/honeypot/honeypot.yaml"

type command struct {
	name, args, about string
	run               func(c *cli, args []string) error
}

var commands = []command{
	{"run", "", "listen, answer and record", (*cli).serve},
	{"check", "", "check a configuration, and that every address in it is free", (*cli).check},
	{"init", "[file]", "write a starter configuration with a seed of its own; - is the standard output", (*cli).init},
	{"services", "", "list the services and the ports they usually have", (*cli).services},
	{"report", "", "tell what happened, and count what the logs hold", (*cli).report},
	{"sessions", "[session]", "list sessions, or show the events of one", (*cli).sessions},
	{"replay", "session", "play the recording of a terminal session", (*cli).replay},
	{"tail", "", "show events as they happen", (*cli).tail},
	{"campaigns", "[campaign]", "list the sessions that are the work of one hand, or show all that is known of one", (*cli).campaigns},
	{"export", "", "write what others can block or look for", (*cli).export},
	{"trace", "file...", "say who took a file, or a piece of one, by the mark that is in it; - is the standard input", (*cli).trace},
	{"version", "", "print the version", (*cli).version},
}

// cli is where a command reads and writes, so that tests can call one.
type cli struct {
	ctx      context.Context
	out, err io.Writer
	fs       *flag.FlagSet
}

var errUsage = errors.New("usage")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop) // a second signal ends the process at once
	err := (&cli{ctx: ctx, out: os.Stdout, err: os.Stderr}).main(os.Args[1:])
	switch {
	case errors.Is(err, errUsage):
		os.Exit(2)
	case err != nil && !errors.Is(err, flag.ErrHelp) && !errors.Is(err, syscall.EPIPE): // the last is | head
		fmt.Fprintln(os.Stderr, "honeypot:", err)
		os.Exit(1)
	}
}

func (c *cli) main(args []string) error {
	if len(args) > 0 {
		for _, x := range commands {
			if x.name == args[0] {
				c.fs = flag.NewFlagSet(x.name, flag.ContinueOnError)
				c.fs.SetOutput(c.err)
				c.fs.Usage = func() {
					_, _ = fmt.Fprintf(c.err, "honeypot %s: %s\n\nusage: honeypot %s\n", x.name, x.about, strings.TrimSpace(x.name+" [flags] "+x.args))
					c.fs.PrintDefaults()
				}
				return x.run(c, args[1:])
			}
		}
	}
	w := c.err
	asked := len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "-help" || args[0] == "--help")
	if asked {
		w = c.out
	}
	_, _ = fmt.Fprintln(w, "honeypot pretends to be a GPU server and records what is done to it.\n\nusage: honeypot command [flags]")
	t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, x := range commands {
		_, _ = fmt.Fprintf(t, "  %s\t%s\n", strings.TrimSpace(x.name+" "+x.args), x.about)
	}
	_ = t.Flush()
	_, _ = fmt.Fprintln(w, "\nhoneypot command -h lists the flags of one.")
	if asked {
		return nil
	}
	return errUsage
}

// parse reads the flags, which may come before or after the arguments, and wants at most max of those.
func (c *cli) parse(args []string, max int) ([]string, error) {
	var rest []string
	for {
		if err := c.fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, flag.ErrHelp
			}
			return nil, errUsage
		}
		if c.fs.NArg() == 0 {
			break
		}
		rest = append(rest, c.fs.Arg(0))
		args = c.fs.Args()[1:]
	}
	if len(rest) > max {
		c.fs.Usage()
		return nil, errUsage
	}
	return rest, nil
}

func (c *cli) configFlag() *string {
	return c.fs.String("config", defaultConfig, "the configuration `file`")
}

func (c *cli) serve(args []string) error {
	path := c.configFlag()
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return fmt.Errorf("%s: %w", *path, err)
	}
	tune()
	log := slog.New(slog.NewTextHandler(c.err, nil))
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	return run(c.ctx, cfg, log, hup, nil)
}

func (c *cli) check(args []string) error {
	path := c.configFlag()
	bind := c.fs.Bool("bind", true, "try to listen on every address too, which fails while the honeypot runs")
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return fmt.Errorf("%s: %w", *path, err)
	}
	warnings, err := check(cfg, *bind)
	for _, w := range warnings {
		_, _ = fmt.Fprintln(c.err, "warning:", w)
	}
	if err != nil {
		return err
	}
	word := "good"
	if len(warnings) > 0 {
		word = "usable"
	}
	_, err = fmt.Fprintf(c.out, "%s is %s: %d listeners\n", *path, word, len(cfg.Listeners))
	return err
}

func (c *cli) init(args []string) error {
	force := c.fs.Bool("force", false, "write over a file that is there")
	about := "the `groups` of listeners to turn on, with commas between them:\n" + deploy.Default + " for a few of what a GPU server has open, chosen by the seed, " + deploy.Node + " for " + deploy.Profiles()[0].About + ", " + deploy.Wide + " for " + deploy.Profiles()[1].About + ", " + deploy.Everything + " for collectors, or some of"
	for _, g := range deploy.Groups() {
		about += "\n  " + g.Name + ": " + g.About
	}
	profile := c.fs.String("profile", deploy.Default, about+"\n")
	rest, err := c.parse(args, 1)
	if err != nil {
		return err
	}
	path := "honeypot.yaml"
	if len(rest) > 0 {
		path = rest[0]
	}
	seed := newSeed()
	b, err := deploy.Config(*profile, identity.Seed(seed).Int)
	if err != nil {
		return err
	}
	b = strings.Replace(b, "\nseed: \"\"\n", "\nseed: \""+seed+"\"\n", 1)
	s := story.New(identity.Seed(seed), story.Options{})
	for _, n := range [][2]string{{"hostname", s.Hostname}, {"domain", s.Domain}, {"windows_hostname", s.WinHostname}, {"windows_domain", s.WinDNSDomain}, {"organisation", s.Organisation}} {
		b = strings.Replace(b, "\n"+n[0]+": \"\"", "\n#"+n[0]+": \""+n[1]+"\"    # what the seed picked\n"+n[0]+": \"\"", 1)
	}
	if path == "-" {
		_, err := io.WriteString(c.out, b)
		return err
	}
	mode := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if *force {
		mode = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, mode, 0o600) //nolint:gosec // the operator's own path
	if err != nil {
		return err
	}
	_, err = f.WriteString(b)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.out, "Wrote %s. Set public_ip in it, then: honeypot check -config %[1]s\n", path)
	return err
}

func (c *cli) services(args []string) error {
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	usual, err := usualPorts()
	if err != nil {
		return err
	}
	t := tabwriter.NewWriter(c.out, 0, 0, 2, ' ', 0)
	for _, n := range svc.Names() {
		_, _ = fmt.Fprintf(t, "%s\t%s\n", n, strings.Join(usual[n], ", "))
	}
	return t.Flush()
}

// stateDir adds the flags that say where the logs are.
func (c *cli) stateDir() func() (string, error) {
	path := c.configFlag()
	dir := c.fs.String("state", "", "the state `directory`, instead of the one in the configuration")
	return func() (string, error) {
		if *dir != "" {
			return *dir, nil
		}
		cfg, err := config.Load(*path)
		if err != nil {
			return "", fmt.Errorf("%s: %w (or give the directory with -state)", *path, err)
		}
		return cfg.StateDir, nil
	}
}

// filter adds the flags that pick events.
func (c *cli) filter() func() (store.Filter, error) {
	var f store.Filter
	c.fs.StringVar(&f.Service, "service", "", "only this `service`")
	c.fs.StringVar(&f.Kind, "kind", "", "only this `kind` of event, such as login, or persistence for all of persistence.*")
	c.fs.StringVar(&f.Text, "grep", "", "only what has this `text` anywhere in it: a command, address, file name, password, hash")
	c.fs.StringVar(&f.Machine, "machine", "", "only what was on this `machine` of the pretend site, by its name; "+store.First+" is the one that visitors reach first, and "+store.Others+" are all but that")
	from := c.fs.String("source", "", "only this `address`, or a network such as 198.51.100.0/24")
	return func() (_ store.Filter, err error) {
		if *from != "" {
			f.Source, err = source.Parse(*from)
		}
		return f, err
	}
}

func (c *cli) report(args []string) error {
	state, filter := c.stateDir(), c.filter()
	since := c.fs.String("since", "24h", "count from this `time` on: 24h or 7d ago, or 2026-12-24; empty for everything")
	top := c.fs.Int("top", 20, "how many values of each kind")
	asJSON := c.fs.Bool("json", false, "write JSON")
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	from, err := report.Since(*since, time.Now())
	if err != nil {
		return err
	}
	dir, err := state()
	if err != nil {
		return err
	}
	f, err := filter()
	if err != nil {
		return err
	}
	if os.Getenv("GOGC") == "" { // the honeypot itself is most likely on the same small machine
		debug.SetGCPercent(40)
	}
	n := min(max(*top, 1), 10_000)
	var j *evidence.Journal
	if f.Kind == "" && f.Text == "" && f.Machine == "" { // of some of the events there is no story
		j = evidence.NewJournal()
		j.Own = c.own(dir)
	}
	x, err := report.Summarise(c.ctx, filepath.Join(dir, eventDir), from, f, n, j)
	if err != nil {
		return err
	}
	x.Recorded = (&record.Dir{Path: filepath.Join(dir, recordingDir)}).Of
	if f == (store.Filter{}) { // it knows nothing of the service or the kind of event that somebody asks for
		book, err := casebook(dir)
		if err != nil {
			_, _ = fmt.Fprintf(c.err, "%s cannot be read, so campaigns and what is new are left out: %v\n", evidenceFile, err)
		}
		x.Add(book, from, n)
	}
	if *asJSON {
		return report.JSON(c.out, x)
	}
	return x.Text(c.out, n)
}

// maxVisit is how many events of a visit are shown if nobody asks for more.
const maxVisit = 10_000

func (c *cli) sessions(args []string) error {
	state, filter := c.stateDir(), c.filter()
	since := c.fs.String("since", "7d", "look from this `time` on: 24h or 7d ago, or 2026-12-24; empty for everything, as is the default for one session")
	n := c.fs.Int("n", 50, "how many to list")
	whole := c.fs.Bool("visit", false, "of one session, all that its source did in the same visit, on every machine and over every service, in the order in which it happened")
	all := c.fs.Bool("all", false, "list those that only connected too")
	asJSON := c.fs.Bool("json", false, "write JSON")
	rest, err := c.parse(args, 1)
	if err != nil {
		return err
	}
	from, err := report.Since(*since, time.Now())
	if err != nil {
		return err
	}
	dir, err := state()
	if err != nil {
		return err
	}
	f, err := filter()
	if err != nil {
		return err
	}
	dir = filepath.Join(dir, eventDir)
	if len(rest) == 1 {
		asked := false
		c.fs.Visit(func(f *flag.Flag) { asked = asked || f.Name == "since" })
		if !asked {
			from = time.Time{}
		}
		if *whole {
			most := maxVisit
			c.fs.Visit(func(f *flag.Flag) {
				if f.Name == "n" {
					most = max(*n, 1)
				}
			})
			return report.Visit(c.ctx, c.out, c.err, dir, from, rest[0], most, *asJSON)
		}
		return report.Session(c.ctx, c.out, dir, from, rest[0], *asJSON)
	}
	if *whole {
		return errors.New("-visit wants the ID of a session of the visit")
	}
	return report.Sessions(c.ctx, c.out, c.err, dir, from, f, max(*n, 1), *all, *asJSON)
}

func (c *cli) replay(args []string) error {
	state := c.stateDir()
	speed := c.fs.Float64("speed", 1, "how many times faster than life")
	idle := c.fs.Duration("idle", 2*time.Second, "the longest pause")
	rest, err := c.parse(args, 1)
	if err != nil {
		return err
	}
	dir, err := state()
	if err != nil {
		return err
	}
	d := &record.Dir{Path: filepath.Join(dir, recordingDir)}
	if len(rest) == 0 {
		l, err := d.List()
		if err != nil {
			return err
		}
		for _, i := range l {
			on := ""
			if m := d.Machine(i.ID); m != "" {
				on = "  on " + store.Show(m)
			}
			if _, err := fmt.Fprintf(c.out, "%s  %s  %d bytes%s\n", i.ID, i.Time.UTC().Format("2006-01-02 15:04"), i.Size, on); err != nil {
				return err
			}
		}
		return nil
	}
	f, err := d.Open(rest[0])
	if err != nil {
		return fmt.Errorf("no recording of session %q: honeypot replay lists those there are", rest[0])
	}
	defer func() { _ = f.Close() }()
	if err := record.Play(c.ctx, c.out, f, *speed, *idle); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

func (c *cli) tail(args []string) error {
	state, filter := c.stateDir(), c.filter()
	n := c.fs.Int("n", 20, "how many of the latest to begin with")
	asJSON := c.fs.Bool("json", false, "write JSON Lines")
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	dir, err := state()
	if err != nil {
		return err
	}
	f, err := filter()
	if err != nil {
		return err
	}
	return report.Tail(c.ctx, c.out, filepath.Join(dir, eventDir), min(max(*n, 0), 10_000), f, *asJSON)
}

func (c *cli) version(args []string) error {
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	_, err := fmt.Fprintln(c.out, "honeypot", versionString())
	return err
}

func versionString() string {
	if version != "" {
		return version
	}
	if i, ok := debug.ReadBuildInfo(); ok && i.Main.Version != "" {
		return i.Main.Version
	}
	return "unknown"
}

// usualPorts are the addresses that the example configuration gives each service.
func usualPorts() (map[string][]string, error) {
	out := map[string][]string{}
	all, err := deploy.Config(deploy.Everything, nil)
	if err != nil {
		return nil, err
	}
	cfg, err := config.Parse([]byte(all))
	if err != nil {
		return nil, err
	}
	for _, l := range cfg.Listeners {
		p := strings.TrimPrefix(l.Addr, ":")
		switch l.Proto {
		case "udp":
			p += "/udp"
		case "both":
			p += " and " + p + "/udp"
		}
		out[l.Service] = append(out[l.Service], p)
	}
	return out, nil
}
