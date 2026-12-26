package box

import (
	"bytes"
	"container/list"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// What each source asked of the web server, as its log has it. Most that ask never see the machine from within, so it is
// only written to a file for those who log in. It is in memory alone: a source that did nothing but ask has nothing that
// is worth a file in the state directory.
var asking = struct {
	mu   sync.Mutex
	at   map[string]*list.Element
	l    list.List // of *asked, the last to ask first
	size int
}{at: map[string]*list.Element{}}

type asked struct {
	key   string
	lines []string
	size  int
}

const (
	askedMax = 128 << 10 // of one source
	askedAll = 8 << 20
	lineCost = 24 // of each line, besides what is in it
)

// Asked keeps a line for the source's own access.log. The oldest lines go first, and the sources that asked longest ago.
func Asked(from netip.Addr, line string) {
	if len(line) > askedMax/4 {
		return
	}
	a, key := &asking, shell.HomeKey(from)
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.at[key]
	if e == nil {
		e = a.l.PushFront(&asked{key: key})
		a.at[key] = e
	}
	a.l.MoveToFront(e)
	x := e.Value.(*asked)                          //nolint:forcetypeassert // nothing else goes in
	x.lines = append(x.lines, strings.Clone(line)) // with no room to spare, of which whoever made it may have left as much again
	x.size, a.size = x.size+len(line)+lineCost, a.size+len(line)+lineCost
	for x.size > askedMax {
		n := len(x.lines[0]) + lineCost
		x.size, a.size, x.lines[0] = x.size-n, a.size-n, ""
		x.lines = x.lines[1:]
	}
	for a.size > askedAll {
		old := a.l.Remove(a.l.Back()).(*asked) //nolint:forcetypeassert // as above
		delete(a.at, old.key)
		a.size -= old.size
	}
}

// taken are the lines for a source, which are forgotten here.
func taken(key string) []string {
	a := &asking
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.at[key]
	if e == nil {
		return nil
	}
	x := a.l.Remove(e).(*asked) //nolint:forcetypeassert // as above
	delete(a.at, key)
	a.size -= x.size
	return x.lines
}

// Accesslog is Authlog for the web server's log: a source that asked it for something finds that among the visits of
// strangers. from is the source; its files are o. Only its own lines are kept, as the others are much more than a
// megabyte: the file is put together when it is read, until somebody changes it.
func Accesslog(d svc.Deps, from netip.Addr, o *vfs.Overlay, now time.Time) {
	own := taken(shell.HomeKey(from))
	if len(own) == 0 && o.State(ownLog) == nil {
		return
	}
	defer lock(o)()
	var all []string
	Load(o, ownLog, &all)
	all = append(all, own...)
	n := 0
	for k, l := range slices.Backward(all) {
		if n += len(l); n > askedMax {
			all = all[k+1:]
			break
		}
	}
	if o.Derive(world.CaddyLog, func(was []byte) []byte { return amid(was, all) }) {
		if len(own) > 0 {
			Store(o, ownLog, all)
			Store(o, "access.log", authState{})
		}
		return
	}
	f := o.As(0, 0)
	f.Now = func() time.Time { return now }
	i, err := f.Lstat(world.CaddyLog)
	if err != nil || !i.Mode.IsRegular() {
		return // it was removed, and what Caddy writes goes to the file that has no name any more
	}
	var st authState
	Load(o, "access.log", &st)
	if len(own) == 0 {
		return
	}
	if st.To.IsZero() { // it was all there when somebody made another file of it
		st.To = i.MTime
	}
	l := make([]string, 0, len(own))
	for _, x := range world.Handled(d.Machine, st.To, now) {
		l = append(l, x.Line)
	}
	if f.AppendFile(world.CaddyLog, amid([]byte(strings.Join(l, "")), own), 0o600) == nil {
		Store(o, "access.log", authState{To: now})
	}
}

// ownLog is where a source's own lines are.
const ownLog = "access.own"

// amid puts lines among those of a log, by their time.
func amid(log []byte, lines []string) []byte {
	b, k := make([]byte, 0, len(log)+askedMax/8), 0
	for l := range bytes.Lines(log) {
		for at := world.LoggedAt(string(l)); k < len(lines) && world.LoggedAt(lines[k]).Before(at); k++ {
			b = append(b, lines[k]...)
		}
		b = append(b, l...)
	}
	for ; k < len(lines); k++ {
		b = append(b, lines[k]...)
	}
	return b
}
