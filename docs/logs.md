# Logs, reports and the dashboard

## The state directory

| Path | What it holds |
| --- | --- |
| `identity.json` | The seed and the time of the first start. Keep it private |
| `events/events-2026-12-24-0001.jsonl` | Events, one JSON object to a line. A new file each day (UTC) and at 64 MB; finished ones are compressed to `.jsonl.gz` |
| `recordings/<session>.cast` | Terminal sessions, as asciicast v2 |
| `samples/<sha256>` | Files attackers left, named by their hash, without execute permission |
| `stats.json.gz` | Counts for the dashboard, saved each minute |
| `certs/` | Certificates and their keys |

Limits are in the configuration under `log`. When events or recordings reach theirs, the oldest go. When samples do, new ones are only hashed. When the disk has less than 1 GB free, events and recordings stop until there is room, and the dashboard says so.

## Events

```json
{"@timestamp":"2026-12-24T03:04:05.123Z","id":"0d9c7f1e2b3a4958","event":"login","sensor":"honeypot","service":"ssh","persona":"linux","session":"96da8b409e7c3fe8","src_ip":"198.51.100.7","src_port":40122,"dst_port":22,"user":"root","password":"hunter2","client":"SSH-2.0-Go","data":{"accepted":true}}
```

`session` ties together all events of one connection. These kinds are common to all services:

| `event` | Meaning, and the fields that matter |
| --- | --- |
| `conn.open`, `conn.close` | A connection began or ended: `duration_s`, `data.bytes_in`, `data.bytes_out`, and `tags` for the whole session |
| `login` | Something was offered to get in: `user`, `password` or `key`, `data.accepted` |
| `command` | A shell or protocol command: `command` |
| `http.request` | `method`, `host`, `path`, `user_agent`, `data.headers`, `data.body` |
| `dns.query` | `host`, `data.qtype`. From a source that asks a lot only some are recorded, and `data.sampled` says how many one stands for |
| `file.upload` | `file`, `sha256`, `size` |
| `file.download` | The attacker asked for `url` to be fetched; `data.outcome` says what came of it |
| `forward` | The attacker asked for a tunnel to `data.target`. None is ever made |
| `prompt` | Text sent to a pretend model: `command` |
| `payload` | Bytes that were not the service's protocol, in `data.raw` |
| `cert.issued` | A certificate was issued for `host` |
| `internal` | The honeypot's own notices |

Services add kinds of their own, such as `ssh.kex`, `persistence.cron` and `redis.*`. Every text field may hold anything at all, cut at 8 KB. Control and formatting characters are written as `\u` escapes, so the raw files are safe to look at. `jq -r` turns them back into the real thing: do not send its output to a terminal.

```sh
zcat -f events-*.jsonl* | jq -c 'select(.event == "login") | [.src_ip, .user, .password]' | sort | uniq -c | sort -rn | head
```

## Commands

They read the files, so they work while the honeypot runs, and on a copy elsewhere with `-state DIRECTORY`. Text from attackers is made safe for the terminal, and web addresses are written `hxxp://`. `-json` gives what was really sent.

```sh
sudo honeypot report                       # the last 24 hours
sudo honeypot report -since 7d -top 50
sudo honeypot report -since 2026-12-01 -json > december.json
sudo honeypot sessions                     # the latest 50 that did something
sudo honeypot sessions 96da8b409e7c3fe8    # every event of one
sudo honeypot replay 96da8b409e7c3fe8      # its terminal; -speed 4, -idle 1s
sudo honeypot tail                         # as it happens; -kind login, -service ssh
```

`replay` lets through text, colours and cursor movement, and takes out every sequence that could set a title, write to your clipboard or make your terminal type. Players such as asciinema do not, so do not open the recordings with one.

The top lists use a fixed amount of memory. Counts of frequent values are right; a `~` in front marks one that may be too high.

## The dashboard

It listens on `127.0.0.1:8099`. From your own machine:

```sh
ssh -p 50022 -N -L 8099:127.0.0.1:8099 you@server
```

Then open <http://127.0.0.1:8099>. It shows the counts of the last day, events as they arrive, sessions with their terminals, passwords, commands and samples. The latest sessions are kept in memory and read back from the log after a restart. Older ones are in the logs, for `honeypot sessions`.

On loopback it needs no token, but then every user of the server can read it, attackers' passwords included. Set `admin.token` to be asked for one. On any other address a token is compulsory, and since the dashboard speaks plain HTTP, whoever is on the way can read that token: use the tunnel.

`/metrics` has counters for Prometheus. With a token set, send it as `Authorization: Bearer`. `/debug/pprof/` is there too, for finding out why the honeypot is slow.

| Alert on | Because |
| --- | --- |
| `honeypot_disk_full == 1`, `increase(honeypot_log_lost_total[10m]) > 0` | Events are being lost |
| `increase(honeypot_events_total{event="internal"}[1h]) > 2` | A service may have panicked: `honeypot tail -kind internal` |
| `increase(honeypot_events_total[1h]) == 0` | Nothing arrives. That never happens on the open internet |

## Samples

The dashboard shows samples only as hex. That is on purpose: a browser would put a live file in your downloads folder, where it can be opened by accident, scanned, uploaded or synchronised. When you want the file itself, fetch it on purpose, to a machine meant for that:

```sh
sudo install -m 0400 -o you /var/lib/honeypot/samples/HASH /home/you/HASH    # on the server
scp -P 50022 you@server:HASH .                                                 # on the analysis machine
```

Looking a hash up somewhere is quiet. Uploading the file tells whoever wrote it, if they watch for it, and may publish somebody's stolen data.

## Keeping less

What attackers type can be about real people, so keep it no longer than you need. The limits in the configuration are by size. For one by age, 90 days here, run this each day from cron or a timer:

```sh
find /var/lib/honeypot/events /var/lib/honeypot/recordings /var/lib/honeypot/samples -type f -mtime +90 -delete
```

Files may be deleted by hand while the honeypot runs, except the day's event log.
