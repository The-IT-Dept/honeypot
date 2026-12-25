package box

import (
	"container/list"
	"net/netip"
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
	askedAll = 16 << 20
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
	x := e.Value.(*asked) //nolint:forcetypeassert // nothing else goes in
	x.lines, x.size, a.size = append(x.lines, line), x.size+len(line), a.size+len(line)
	for x.size > askedMax {
		x.size, a.size = x.size-len(x.lines[0]), a.size-len(x.lines[0])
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
// strangers. from is the source; its files are o.
func Accesslog(d svc.Deps, from netip.Addr, o *vfs.Overlay, now time.Time) {
	own := taken(shell.HomeKey(from))
	if len(own) == 0 {
		return
	}
	defer lock(o)()
	f := o.As(0, 0)
	f.Now = func() time.Time { return now }
	i, err := f.Lstat(world.CaddyLog)
	if err != nil || !i.Mode.IsRegular() {
		return // it was removed, and what Caddy writes goes to the file that has no name any more
	}
	var st authState
	Load(o, "access.log", &st)
	first := i.Node == o.Original(world.CaddyLog) || i.Gen != nil
	if first {
		st.To = time.Time{}
	}
	var b strings.Builder
	k := 0
	for _, l := range world.Handled(d.Machine, st.To, now) {
		for at := world.LoggedAt(l); k < len(own) && world.LoggedAt(own[k]).Before(at); k++ {
			b.WriteString(own[k])
		}
		b.WriteString(l)
	}
	for ; k < len(own); k++ {
		b.WriteString(own[k])
	}
	if first {
		err = f.WriteFile(world.CaddyLog, []byte(b.String()), 0o600)
	} else {
		err = f.AppendFile(world.CaddyLog, []byte(b.String()), 0o600)
	}
	if err == nil {
		Store(o, "access.log", authState{To: now})
	}
}
