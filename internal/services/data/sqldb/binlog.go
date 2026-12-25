package sqldb

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// MySQL writes what changes into its binary logs, and whoever empties a server wipes them too, so that nobody can put the
// data back from them. A source finds two, which grow by what the application does and by what the source does.

// binlogs are the logs that are left. Used is what the application had written when the last of them began.
type binlogs struct {
	First int     // the number of the oldest
	Sizes []int64 // each at least a header
	Used  int64
}

const (
	logHeader = 157 // of a log with nothing in it
	logEnd    = 44  // what says where the next begins
	logStop   = 23  // and that the server stopped
	maxLogs   = 1000
	maxLog    = 100 << 20 // max_binlog_size
)

func (s *Session) appLogged() int64 {
	return s.Deps.Machine.Story.Counter("mysql/binlog", 90, time.Now())
}

// logs are the source's, as they are now.
func (s *Session) logs() *binlogs {
	now := s.appLogged()
	l := &s.Store.logs
	if len(l.Sizes) == 0 { // what the application has filled since the server began, less what is older than 30 days
		n := int(now / maxLog)
		l.Sizes = []int64{logHeader + now%maxLog}
		for i := range min(n, int(90*30*24*3600/maxLog)+1) {
			l.Sizes = append([]int64{maxLog + int64(s.Deps.Machine.Seed.Int(fmt.Sprint("mysql/binlog/", n-i), 4000))}, l.Sizes...)
		}
		l.First = n + 3 - len(l.Sizes) // the first was that of the installation
		l.Used = now
	}
	for more := max(0, now-l.Used); more > 0; {
		last := &l.Sizes[len(l.Sizes)-1]
		part := min(more, max(0, maxLog-*last))
		*last += part
		if more -= part; more > 0 {
			l.next(logEnd)
		}
	}
	l.Used = max(l.Used, now)
	return l
}

// next closes the last log with so many bytes and begins another.
func (l *binlogs) next(end int64) {
	l.Sizes[len(l.Sizes)-1] += end
	if l.Sizes = append(l.Sizes, logHeader); len(l.Sizes) > maxLogs {
		l.Sizes = l.Sizes[1:]
		l.First++
	}
}

func (l *binlogs) name(i int) string { return fmt.Sprintf("binlog.%06d", l.First+i) }

// wrote notes a statement that changed something. The sizes are those of the events around it.
func (s *Session) wrote(st statement, r Result) {
	n := int64(0)
	switch t := st.toks[0]; {
	case t.is("insert", "replace", "update", "delete", "load"):
		if r.Affected == 0 {
			return
		}
		n = 275 + int64(len(st.src))
		if s.tx != nil {
			n -= 79 + 75 + 31
		}
	case t.is("create", "drop", "alter", "truncate", "rename", "grant", "revoke"):
		n = 159 + int64(len(st.src)) + int64(len(s.DB))
		if st.toks[1].is("database", "schema") {
			n += 2 - int64(len(s.DB))
		}
	default:
		return
	}
	s.Store.changes++
	if s.tx != nil {
		s.tx.changes++
	}
	if l := s.logs(); l.Sizes[len(l.Sizes)-1]+n > maxLog {
		l.next(n + logEnd)
	} else {
		l.Sizes[len(l.Sizes)-1] += n
	}
}

// Ended tells what the server's end did to the logs and the settings: another log begins, and what was SET is forgotten.
// The server is up again at the time given.
func (s *Session) Ended(up time.Time) {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	s.logs().next(logStop)
	clear(s.Store.globals)
	s.Store.started = up
}

// up is how long the server has run.
func (s *Session) up() int {
	at := s.Deps.Machine.Boot.Add(41 * time.Second)
	if s.Store.started.After(at) {
		at = s.Store.started
	}
	return max(0, int(time.Since(at).Seconds()))
}

// shutdown is the statement, or RESTART. Whoever serves the session carries it out, when the client has its answer.
func (s *Session) shutdown(p *parser) Result {
	again := p.next().is("restart")
	p.done()
	if a, ok := s.Store.Accounts.Get(s.User); ok && !a.Is("all") && !strings.Contains(string(a.Attr["g:*.*"]), "SHUTDOWN") && !strings.Contains(string(a.Attr["g:*.*"]), "ALL PRIVILEGES") {
		s.fail(fault(1227, "42000", "Access denied; you need (at least one of) the SHUTDOWN privilege(s) for this operation", ""))
	}
	s.Halt, s.Again = true, again
	return Result{}
}

// binaryLogs are the statements about them: RESET MASTER, FLUSH LOGS and PURGE BINARY LOGS.
func (s *Session) binaryLogs(p *parser) bool {
	switch {
	case p.has("reset", "master"), p.has("reset", "binary", "logs", "and", "gtids"):
		s.ends()
		first := 1
		if p.has("to") {
			t := p.peek()
			if t.kind != num {
				p.fail()
			}
			n, err := strconv.Atoi(p.next().s)
			if first = n; err != nil || n < 1 || n > 2e9 {
				s.fail(fault(3567, "HY000", "The requested value '"+t.s+"' for the next binary log index is out of range. Please use a value between '1' and '2000000000'.", ""))
			}
		}
		p.done()
		s.Store.logs = binlogs{First: first, Sizes: []int64{logHeader}, Used: s.appLogged()}
	case p.has("flush"):
		_ = p.has("local") || p.has("no_write_to_binlog")
		if !p.has("logs") && !p.has("binary", "logs") {
			return false
		}
		s.ends()
		s.logs().next(logEnd)
	case p.has("purge"):
		if !p.has("binary", "logs") && !p.has("master", "logs") {
			p.fail()
		}
		s.ends()
		l := s.logs()
		keep := -1
		switch {
		case p.has("to"):
			name := s.eval(p.primary(), nil).S
			for i := range l.Sizes {
				if l.name(i) == strings.TrimPrefix(name, "./") {
					keep = i
				}
			}
			if keep < 0 {
				s.fail(fault(1373, "HY000", "Target log not found in binlog index", ""))
			}
		case p.has("before"):
			keep = 0
			if before := s.eval(p.expr(), nil).S; before >= time.Now().UTC().Format("2006-01-02") {
				keep = len(l.Sizes) - 1
			}
		default:
			p.fail()
		}
		l.First, l.Sizes = l.First+keep, append([]int64(nil), l.Sizes[keep:]...)
	default:
		return false
	}
	return true
}

func (s *Session) showLogs() [][]string {
	var out [][]string
	l := s.logs()
	for i, n := range l.Sizes {
		out = append(out, []string{l.name(i), fmt.Sprint(n), "No"})
	}
	return out
}

// showEvents is SHOW BINLOG EVENTS, of which only what every log begins with is kept.
func (s *Session) showEvents(p *parser) [][]string {
	l, name := s.logs(), ""
	if p.has("in") {
		name = s.eval(p.primary(), nil).S
	}
	for i := range l.Sizes {
		if n := l.name(i); name == "" || name == n {
			version, _, _ := strings.Cut(s.Version, "-")
			return [][]string{{n, "4", "Format_desc", "1", "126", "Server ver: " + version + ", Binlog ver: 4"}, {n, "126", "Previous_gtids", "1", "157", ""}}
		}
	}
	s.fail(fault(1220, "HY000", "Error when executing command SHOW BINLOG EVENTS: Could not find target log", ""))
	return nil
}

func (s *Session) showLog() []string {
	l := s.logs()
	i := len(l.Sizes) - 1
	return []string{l.name(i), fmt.Sprint(l.Sizes[i]), "", "", ""}
}
