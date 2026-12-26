package miner

import (
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// Reach is the way of a miner to its pool, as far as the network goes: it can be reached. Whoever knows of a firewall or
// a hosts file on the way asks those first. This is the only place that decides it, and nothing is ever contacted.
func Reach(d svc.Deps, host string, port int) Way {
	host = strings.ToLower(strings.Trim(strings.TrimSuffix(host, "."), "[]"))
	a, err := names.Lookup(d, nil, "", host)
	at := a.First()
	switch {
	case port < 1 || port > 65535 || errors.Is(err, names.ErrNotFound):
		return Way{Trouble: NoName}
	case err != nil: // nobody here can say what address it has, so it gets one
		at = names.StandIn(d, host)
	case at.IsLoopback() || at.IsUnspecified() || at.IsPrivate():
		return Way{Addr: at, Trouble: Refused}
	}
	return Way{Addr: at, Trip: 8*time.Millisecond + names.Trip(d.Machine.Seed, host)}
}

// Started is the kind of the event of a miner that was started.
const Started event.Kind = "miner.start"

// Event says what the miner is and for whom it works. sum is the SHA-256 of its file and typed its command line.
func (r *Run) Event(sum, typed string) event.Event {
	data := map[string]any{"program": r.Program}
	set := func(k, v string) {
		if v != "" {
			data[k] = event.Cut(v, 1024)
		}
	}
	set("version", r.Version)
	if r.Version != "" && !r.Known {
		data["version_guessed"] = true
	}
	set("algorithm", r.Algo)
	set("config", r.Config)
	set("log", r.Log)
	set("token", r.Token)
	set("rig", r.Rig)
	if r.API.Port() != 0 {
		set("api", r.API.String())
	}
	if r.Ended() {
		s, _, _ := strings.Cut(strings.TrimSpace(plain(r.Says)), "\n")
		set("outcome", event.Cut(s, 200))
	} else if len(r.Pools) > 0 {
		set("outcome", map[Trouble]string{Fine: "seems to mine", NoName: "no such pool", Refused: "refused", TimedOut: "blocked"}[r.way.Trouble])
	}
	e := event.Event{Kind: Started, File: r.host.Exe, SHA256: sum, Command: event.Cut(typed, 4096), Data: data}
	var more []string
	for i, p := range r.Pools {
		if i > 0 {
			more = append(more, event.Cut(p.Addr()+" "+p.User, 1024))
			continue
		}
		e.Host = event.Cut(p.Host, 256)
		set("pool", p.Addr())
		set("wallet", p.Wallet)
		set("worker", p.Worker)
		set("user", p.User)
		set("password", p.Pass)
		set("proxy", p.Proxy)
		set("coin", p.Coin)
		if p.Algo != "" {
			set("algorithm", p.Algo)
		}
		if p.TLS {
			data["tls"] = true
		}
	}
	if len(more) > 0 {
		data["more_pools"] = more
	}
	return e
}

// Asked reports whether it was only asked what it is or how it is used.
func (r *Run) Asked() bool { return r.version || r.help }

// Pool is the address of the pool that it is connected with, which is not valid if it is with none.
func (r *Run) Pool() netip.AddrPort {
	if len(r.Pools) == 0 || r.Ended() || r.way.Trouble != Fine || !r.way.Addr.IsValid() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(r.way.Addr, uint16(r.Pools[0].Port)) //nolint:gosec // Reach has checked it
}

// Works reports whether it computes, once it is ready.
func (r *Run) Works() bool { return r.Ready > 0 && !r.Ended() }
