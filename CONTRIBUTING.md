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
| `internal/bait` | Who was shown which pretend credential, and who came back with one. A package that leaves credentials about registers them here, and a service that encrypts or packs what it sends tells `Session.Sent` of the text |
| `internal/pace` | How fast each source is sent things, over all of its connections, and what a day may cost |
| `internal/taken` | One record for each file that a visitor takes, whatever with. A service that sends a file tells `Session.Sends` of each piece, or uses `httpx.Response.File`; a command only has to read it through the shell |
| `internal/big` | The content of weights, checkpoints and datasets, made at any offset from the seed, and the mark in it that says who took it |
| `internal/longsum` | Checksums of files that nobody could read as fast as they are asked for: one at a time for the whole process, slowly, and remembered |
| `internal/budget` | What visitors may hold in memory, each and together, and whose turn it is to compute. A text made from what they send is a `budget.Text`. `Watch` stops the program that the memory of the process grew by, for what was not asked for |
| `internal/testkit/bomb`, `asked` | For whoever changes an interpreter: `asked.First` reads its source for what makes a text or a list without asking for the memory, and `bomb.Lang` runs every function of it on megabytes and keeps the results. `go test -bomb=` does that for longer and with all arguments |
| `internal/yamlsize`, `jsonsize`, `rxsize`, `elfsize` | YAML, JSON, regular expressions and programs that visitors send are counted here before they are read |
| `internal/names` | The resolver of the pretend clients. It asks nobody |
| `internal/vfs` | The in-memory file system and each attacker's overlay |
| `internal/world` | The files, processes and hardware of the pretend GPU server |
| `internal/shell`, `internal/cmds/…` | The Unix shell and its commands |
| `internal/winshell` | cmd.exe and PowerShell |
| `internal/httpx` | An HTTP server that does not look like Go's |
| `internal/services/…` | One package for each fake service |
| `internal/store`, `internal/admin`, `internal/report` | What operators use |
| `internal/evidence` | What is new, which sessions belong together, who it was, the story of the last day (`journal.go`; what commands are for is in `steps.go`, attacks with a name in `families.go`, what somebody was after in `goal.go`, and who it was in `judge.go`), and the lists that `honeypot export` writes. It opens nothing. What `-public` lets through is tested with every value of the bait: whoever adds a service adds its words to that test by registering it |
| `internal/notify` | Tells the owner of the few things that matter, at one address from the configuration. No text of a visitor's goes there, and nothing that a visitor does can change where it goes |

A service registers itself with `svc.Register` in `init`, and a file in `internal/services` imports it. A command registers itself with `shell.Register`.

## Before a pull request

```
gofmt -l . ; go vet ./... ; go test -race ./... ; golangci-lint run ./...
```

If you changed what a visitor can make the process hold or compute, also run `test/hostile/run.sh BINARY`. It replays attacks on memory, processor, log and connections against a copy on one CPU with 1600 MB, and checks that somebody else can still log in and is recorded. It needs Docker.

If you changed what a service says, `go test ./test/fingerprint` compares twenty installs and names every text, number and ratio they have in common. What a real product says belongs in `product.txt` there; make sure first that it says it. A real server also has only two or three holes, so before a release start three installs of different seeds and point the public scanner at each: `nuclei -u http://TARGET -u https://TARGET -u http://TARGET:8080 -t http/exposures -t http/misconfiguration -t http/exposed-panels -t http/cves -hpd` must end with `honeypot-detected hosts: 0`.
