// Package taken keeps account of the files that visitors carry off. One file is one record, whatever it was taken with
// and over however many connections: a thief of weights asks for hundreds of pieces of them. The log hears of it when it
// begins, at big steps, when all of it has gone, and when no more has gone for a while.
package taken

import (
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// Part is a piece of a file that a visitor has been sent.
type Part struct {
	Path string // or another name for it: "registry: team/image"
	Size int64  // of all of the file, 0 if nobody knows
	Off  int64  // of the piece
	N    int64  // of its bytes
	How  string // the program, or the protocol
	Mark uint64 // that is in what was sent; 0 if none is
	Own  bool   // the visitor has made it: it may be a copy or a pack of what is ours, or no more than its name says
}

const (
	small      = 1 << 20         // a file that is no longer is told of only if somebody would look for it
	least      = 64 << 10        // less of a big one is a look at it
	firstStep  = 1 << 30         // and then at eight times that
	quiet      = 2 * time.Minute // without a piece, after which it is over
	maxFiles   = 4096
	maxPerHome = 512
	maxSpans   = 128
	maxNames   = 8
	maxConns   = 256
)

// Ledger is safe for concurrent use. A nil one takes no notes.
type Ledger struct {
	Emit func(event.Event) // what no session is there for any more
	Now  func() time.Time

	mu    sync.Mutex
	files map[string]map[string]*file // by the home of the source, and path
	n     int
	timer *time.Timer
}

type span struct{ from, to int64 }

type file struct {
	Part
	home        string
	got         []span
	sent        int64 // with what was sent twice
	begun, last time.Time
	how         []string
	from        []netip.Addr
	conns       map[string]time.Time // sessions, and when each last had a piece
	most        int                  // that had some at once
	step        int64                // of which the log hears next
	told        string               // the state that the log has
	toldAt      int64
	at          event.Event // the session of the last piece
}

// New makes one that hands what it has to say later to emit.
func New(emit func(event.Event)) *Ledger {
	return &Ledger{Emit: emit, Now: time.Now, files: map[string]map[string]*file{}}
}

// precious are the files that somebody is looking for in every machine.
var precious = regexp.MustCompile(`(?i)(^|[/._-])(id_(rsa|dsa|ecdsa|ed25519)|\.?env|\.netrc|\.pgpass|\.my\.cnf|\.?git-credentials|credentials?|secrets?|tokens?|shadow|passwd-?|kubeconfig|authorized_keys|wallet|seed|passwords?|backups?|dumps?)([._-][^/]*)?$|\.(pem|key|p12|pfx|jks|kdbx|sql|sql\.gz|dump|rdb|bak|env|ovpn)$|/\.(kube|docker)/config|/\.aws/|/keystore/UTC--|/solana/id\.json$|\.keys(\.txt)?$|/Local Extension Settings/|^database `)

// words are files about the tokens of a language model, which are no secret.
var words = regexp.MustCompile(`(?:special|added)_tokens|tokenizer`)

// public are certificates, which everybody is shown.
var public = regexp.MustCompile(`(?i)^/etc/ssl/certs/|(^|[/._-])(ca|certs?|(full)?chain|ca-?bundle)[0-9]*\.pem$|\.pub$`)

// Precious reports whether a file is one of those that matter more than its size: keys, credentials, copies of databases.
func Precious(p string) bool {
	return precious.MatchString(p) && !words.MatchString(path.Base(p)) && !public.MatchString(p) && !strings.HasPrefix(p, "/usr/") && !strings.HasPrefix(p, "/proc/") && p != "/etc/passwd"
}

// Moves reports whether a file is so big that whoever takes it may stay as long as that goes on.
func (p Part) Moves() bool { return p.Size >= small }

// Took notes a piece for a session, which at describes. ok says that there is something to log of it: e, for that
// session.
func (l *Ledger) Took(at event.Event, p Part) (e event.Event, ok bool) {
	if l == nil || p.N <= 0 || p.Path == "" || p.Size < small && !Precious(p.Path) {
		return e, false
	}
	p.Size = max(p.Size, p.Off+p.N)
	now := l.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.find(source.Key(at.SrcIP), p, now)
	f.at, f.last, f.Mark, f.Own, f.Size = at, now, p.Mark, p.Own, max(f.Size, p.Size)
	f.sent += p.N
	f.add(span{p.Off, p.Off + p.N})
	if !slices.Contains(f.how, p.How) && p.How != "" && len(f.how) < maxNames {
		f.how = append(f.how, event.Cut(p.How, 40))
	}
	if !slices.Contains(f.from, at.SrcIP) && len(f.from) < maxNames {
		f.from = append(f.from, at.SrcIP)
	}
	if _, had := f.conns[at.Session]; !had || now.Sub(f.conns[at.Session]) > time.Second {
		if had || len(f.conns) < maxConns {
			f.conns[at.Session] = now
		}
		live := 0
		for s, t := range f.conns {
			if now.Sub(t) < 10*time.Second {
				live++
			} else if now.Sub(t) > quiet {
				delete(f.conns, s)
			}
		}
		f.most = max(f.most, live)
	}
	have := f.have()
	switch {
	case have >= f.Size && f.told != "whole":
		return f.say("whole"), true
	case have < f.Size && f.told == "" && have >= max(least, min(small, f.Size/2)):
		return f.say("begun"), true
	case have >= f.step && have < f.Size:
		for have >= f.step {
			f.step *= 8
		}
		return f.say("going on"), true
	}
	return e, false
}

func (l *Ledger) find(home string, p Part, now time.Time) *file {
	of := l.files[home]
	if of == nil {
		of = map[string]*file{}
		l.files[home] = of
	}
	if f := of[p.Path]; f != nil && f.Size == max(f.Size, p.Size) {
		if len(f.got) > 0 && f.told != "" && now.Sub(f.last) > 24*time.Hour { // it is taken again
			f.got, f.sent, f.told, f.begun, f.step, f.how, f.most = nil, 0, "", now, firstStep, nil, 0
		}
		return f
	}
	if len(of) >= maxPerHome || l.n >= maxFiles {
		l.drop(of)
	}
	f := &file{Part: p, home: home, begun: now, step: firstStep, conns: map[string]time.Time{}}
	if of[p.Path] == nil {
		l.n++
	}
	of[p.Path] = f
	if l.timer == nil && l.Emit != nil {
		l.timer = time.AfterFunc(quiet/4, l.sweep)
	}
	return f
}

// drop makes room: the file that has been left alone longest goes, of this source or, if it has none, of any.
func (l *Ledger) drop(of map[string]*file) {
	var old *file
	look := func(of map[string]*file) {
		for _, f := range of {
			if old == nil || f.last.Before(old.last) {
				old = f
			}
		}
	}
	if look(of); old == nil {
		for _, of := range l.files {
			look(of)
		}
	}
	if old != nil {
		l.forget(old)
	}
}

func (l *Ledger) forget(f *file) {
	delete(l.files[f.home], f.Path)
	if len(l.files[f.home]) == 0 {
		delete(l.files, f.home)
	}
	l.n--
}

// sweep tells of what has stopped.
func (l *Ledger) sweep() {
	var out []event.Event
	now := l.Now()
	l.mu.Lock()
	for _, of := range l.files {
		for _, f := range of {
			if now.Sub(f.last) > quiet {
				if f.told != "" && f.told != "whole" && f.have() != f.toldAt || f.told == "begun" || f.told == "going on" {
					out = append(out, f.say("stopped"))
				}
				if now.Sub(f.last) > 48*time.Hour {
					l.forget(f)
				}
			}
		}
	}
	if l.timer = nil; l.n > 0 {
		l.timer = time.AfterFunc(quiet/4, l.sweep)
	}
	l.mu.Unlock()
	for _, e := range out {
		l.Emit(e)
	}
}

// Close tells of all that was going on.
func (l *Ledger) Close() {
	if l == nil {
		return
	}
	var out []event.Event
	l.mu.Lock()
	for _, of := range l.files {
		for _, f := range of {
			if f.told != "" && f.told != "whole" && f.told != "stopped" {
				out = append(out, f.say("stopped"))
			}
		}
	}
	if l.timer != nil {
		l.timer.Stop()
	}
	l.mu.Unlock()
	for _, e := range out {
		l.Emit(e)
	}
}

func (f *file) have() (n int64) {
	for _, s := range f.got {
		n += s.to - s.from
	}
	return n
}

// add notes a span. When there are too many holes the smallest is taken for filled.
func (f *file) add(s span) {
	i, _ := slices.BinarySearchFunc(f.got, s, func(a, b span) int {
		if a.to < b.from {
			return -1
		}
		return 1
	})
	j := i
	for ; j < len(f.got) && f.got[j].from <= s.to; j++ {
		s.from, s.to = min(s.from, f.got[j].from), max(s.to, f.got[j].to)
	}
	f.got = slices.Replace(f.got, i, j, s)
	if len(f.got) > maxSpans {
		at := 1
		for k := 2; k < len(f.got); k++ {
			if f.got[k].from-f.got[k-1].to < f.got[at].from-f.got[at-1].to {
				at = k
			}
		}
		f.got[at-1].to = f.got[at].to
		f.got = slices.Delete(f.got, at, at+1)
	}
}

func (f *file) say(state string) event.Event {
	have := f.have()
	f.told, f.toldAt = state, have
	from := make([]string, len(f.from))
	for i, a := range f.from {
		from[i] = a.String()
	}
	d := map[string]any{"state": state, "sent": have, "how": strings.Join(f.how, ", "), "connections": max(1, f.most), "from": from}
	if f.sent > have {
		d["repeated"] = f.sent - have
	}
	if f.Mark != 0 {
		d["mark"] = MarkText(f.Mark)
	}
	k := Kind(f.Path)
	switch {
	case f.Own && Precious(f.Path): // its name was their idea
		k = theirs
		d["own"] = true
	case f.Own:
		d["own"] = true
	case Precious(f.Path):
		d["precious"] = true
	}
	if k != "" {
		d["what"] = k
	}
	e := f.at
	e.Kind, e.File, e.Size, e.Data = event.FileTaken, f.Path, f.Size, d
	e.Duration = f.last.Sub(f.begun).Round(time.Millisecond).Seconds()
	e.Time = f.last.UTC()
	return e
}

// MarkText is how the log and "honeypot trace" write a mark.
func MarkText(m uint64) string {
	const hex = "0123456789abcdef"
	b := make([]byte, 16)
	for i := range b {
		b[i] = hex[m>>(60-4*i)&15]
	}
	return string(b)
}

// secret is what Kind says of a precious file.
const secret = "a secret"

// theirs is what it says of one that they have made.
const theirs = "a file of their own"

// Kind says in a few words what a file is, by its name: "the checkpoint run-2897".
func Kind(p string) string {
	base, dir := path.Base(p), path.Base(path.Dir(p))
	switch ext := path.Ext(p); {
	case Precious(p):
		return secret
	case strings.HasPrefix(dir, "step-") || strings.HasPrefix(dir, "checkpoint-"):
		return "the checkpoint " + path.Base(path.Dir(path.Dir(p))) + "/" + dir
	case ext == ".safetensors" || ext == ".pt" || ext == ".pth" || ext == ".gguf" || ext == ".ckpt":
		return "the model " + dir
	case strings.HasPrefix(base, "shard_") || ext == ".bin" || ext == ".parquet" || ext == ".arrow":
		return "the dataset " + dir
	}
	return ""
}
