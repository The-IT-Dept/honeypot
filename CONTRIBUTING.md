# Contributing

## The rules that matter

1. **Nothing an attacker sends may reach the host.** No package may import `os/exec`, `plugin` or `unsafe`. Only a few may import `os` or open connections, and none of those parses a protocol. `internal/safety` checks the source, and its lists are not to be widened to make a feature easier.
2. **Never help an attack on somebody else.** Tunnels, mail relays, proxies and callbacks are recorded, never made. Datagram replies are no larger than the request. The one exception is `internal/fetch`, which is off by default and strict.
3. **Everything is bounded.** Memory, output, time, open files, log size: all have limits, and no allocation is sized by a number that came off the wire without checking it first.
4. **A panic must not end the process.** Start goroutines with `Session.Go`.
5. **Attacker text is hostile to operators too.** Terminals get `event.Safe`, web pages get escaped text and a strict CSP.
6. **No two installs look alike.** Host names, serials, UUIDs, tokens and the like come from `identity.Seed`, never from constants. Words come from `Machine.Story`: the names of people, projects, indices, buckets and topics, page titles, rates of counters, versions. A string that is neither from there nor the text of a real product is a search that finds every install; `test/fingerprint` lists those.
7. **Bait is fake.** Credentials left for attackers to find must be made from the seed and must not work anywhere.

## Layout

| Package | What it holds |
| --- | --- |
| `internal/svc` | Listeners, limits, sessions, and the `Service` interface |
| `internal/event` | The event record and bus |
| `internal/identity` | Who the machine claims to be, derived from the seed |
| `internal/story` | The organisation it belongs to: its words, names, titles, products and counters |
| `internal/access` | Which credentials get in. Every service that takes one asks it |
| `internal/budget` | What visitors may hold in memory, each and together |
| `internal/names` | The resolver of the pretend clients. It asks nobody |
| `internal/vfs` | The in-memory file system and each attacker's overlay |
| `internal/world` | The files, processes and hardware of the pretend GPU server |
| `internal/shell`, `internal/cmds/…` | The Unix shell and its commands |
| `internal/winshell` | cmd.exe and PowerShell |
| `internal/httpx` | An HTTP server that does not look like Go's |
| `internal/services/…` | One package for each fake service |
| `internal/store`, `internal/admin`, `internal/report` | What operators use |

A service registers itself with `svc.Register` in `init`, and a file in `internal/services` imports it. A command registers itself with `shell.Register`.

## Before a pull request

```
gofmt -l . ; go vet ./... ; go test -race ./... ; golangci-lint run ./...
```

If you changed what a visitor can make the process hold or compute, also run `test/hostile/run.sh BINARY`. It replays attacks on memory, processor, log and connections against a copy on one CPU with 1600 MB, and checks that somebody else can still log in and is recorded. It needs Docker.
