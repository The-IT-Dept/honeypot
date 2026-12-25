package mysql

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// SHUTDOWN and RESTART end the server, and systemd starts it again. Only the source that said so sees that: the others, whose server
// this is as well, notice nothing.

// runs is what one source knows of the server's starts.
type runs struct {
	mu   sync.Mutex
	n    int                // how often it was told to end and came back
	last uint32             // the number of the last connection since
	now  map[*conn]net.Conn // open
}

// firstID is the number of the first connection to a server that has just started.
const firstID = 8

// enter counts a connection in and gives it its number. next is for a server that nobody has ended.
func (r *runs) enter(x *conn, next func() uint32) uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.now == nil {
		r.now = map[*conn]net.Conn{}
	}
	r.now[x], x.run = x.c.Conn, r.n
	if r.n == 0 {
		return next()
	}
	r.last++
	return r.last
}

func (r *runs) leave(x *conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.now, x)
}

// over reports whether the server that x talks to has ended.
func (r *runs) over(x *conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n != x.run
}

// halt carries out either, once the client has its answer: every connection of the source ends, and nobody answers it
// until the server is up again.
func (x *conn) halt() {
	const least, spread = 4000, 4000 // milliseconds, of which it takes the last to come up
	who := x.c.Sess.Src.Addr()
	away := time.Duration(least+x.d.Machine.Seed.Int("mysql/away/"+shell.HomeKey(who), spread)) * time.Millisecond
	r := &x.src.runs
	r.mu.Lock()
	var cut []net.Conn
	for o, nc := range r.now {
		if o != x {
			cut = append(cut, nc)
		}
	}
	r.n, r.last = r.n+1, firstID-1
	r.mu.Unlock()
	x.d.Stop(who, x.c.Sess.Service, time.Now().Add(away))
	x.sql.Ended(time.Now().Add(away - time.Second))
	for _, nc := range cut {
		_ = nc.Close()
	}
	version := world.MySQL.Version
	log := func(thread uint32, code, f string, a ...any) {
		line := fmt.Sprintf("%s %d [System] [%s] [Server] %s\n", time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"), thread, code, fmt.Sprintf(f, a...))
		_ = wire.FS(x.d, x.c.Sess).AppendFile("/var/log/mysql/error.log", []byte(line), 0o640)
	}
	code, id, what := 0, "MY-013172", "SHUTDOWN from user %s. Shutting down"
	if x.sql.Again {
		code, id, what = 16, "MY-011086", "RESTART from user %s.  Restarting" // by which systemd sees that it failed
	}
	log(uint32(x.sql.ID), id, "Received "+what+" mysqld (Version: %s).", x.sql.User[:min(len(x.sql.User), 32)], version)
	log(0, "MY-010910", "/usr/sbin/mysqld: Shutdown complete (mysqld %s)  (Ubuntu).", version)
	if shell.Bounce != nil {
		shell.Bounce(x.d, x.c.Sess, "mysql", code, away-time.Second, func(pid int) {
			log(0, "MY-010116", "/usr/sbin/mysqld (mysqld %s) starting as process %d", version, pid)
			log(0, "MY-010931", "/usr/sbin/mysqld: ready for connections. Version: '%s'  socket: '/var/run/mysqld/mysqld.sock'  port: %d  (Ubuntu).", version, x.c.Sess.DstPort)
		})
	}
}
