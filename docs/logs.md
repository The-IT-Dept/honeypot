# Logs, reports and the dashboard

## The state directory

| Path | What it holds |
| --- | --- |
| `identity.json` | The seed, the time of the first start and what was chosen by it. Keep it private |
| `events/events-2026-12-24-0001.jsonl` | Events, one JSON object to a line. A new file each day (UTC) and at 64 MB; finished ones are compressed to `.jsonl.gz`, and old ones cut down to `.kept.jsonl.gz` |
| `events/noise-2026-12-24-0001.jsonl` | The same of what says no more than that somebody was there: questions to the name server, connections and their ends, TLS greetings, and pages that were only looked at |
| `events/running` | What has begun and is not over, up to 256 commands and requests. If the process dies, the next one puts them in the log with `data.unfinished`: the last of them may be what killed it |
| `recordings/<session>.cast` | What was seen on the terminal, as asciicast v2, `-2` and so on for further ones of a session. A command sent over SSH or ADB without a terminal has one as well if it printed something: the command, and the first 64 KB of its output |
| `samples/<sha256>` | Files attackers left, named by their hash, without execute permission |
| `visitors/` | What each source changed on the pretend machine, so that it finds that again |
| `index/` | A line for each session, by which the dashboard searches them. Up to a sixteenth of the limit on the log |
| `prompts/` | Every prompt sent to the pretend models, as events like those of the log, with the request itself in `data.request` where the service kept it. Up to a thirty-second of it |
| `stats.json.gz` | Counts for the dashboard, saved each minute |
| `evidence.json.gz` | What has been seen before, the campaigns, and who the latest visitors were, saved with it. Its size is limited; the oldest go first |
| `primes.json` | Where the prime numbers of the keys of all its machines were found, so that each is looked for once: that is done in the background after the first start, or when a visitor asks for one before. It may be removed, and the keys stay the same |
| `certs/` | Certificates and their keys |

Limits are in the configuration under `log`. When recordings reach theirs, the oldest go. The noise has a quarter of the limit on events, and its oldest files go when that is full. When the rest fills its three quarters, the oldest files are cut down to what somebody did: logins that let them in, commands, files, downloads, forwards, bait and persistence. Those stay until they fill a quarter of that. So no flood of scans pushes out a break-in. When samples do, the large ones that only one source left and nobody ran go first.

No source can fill any of it alone. In a day the log takes 200 MB from one address, and as much of its noise as a twentieth of what that may fill, and after that one event in a hundred, whose `data.sampled` says so. The samples take 64 MB and 200 files; more are only hashed, with `data.saved` false. The dashboard and the metrics count both.

The recordings have a limit in number too, 50 000, and the oldest go first there as well.

Keys of the companies that sell models are other people's secrets when they are not this machine's: events, prompts and recordings keep the first eight and the last four letters of each. A key that is typed letter by letter stays in the recording, and one inside a file or a long request stays in the sample.

As the disk gets near its last 1 GB, old samples, recordings and events make room for new ones, the noise before the rest. If something else fills it, events stop until there is room, and the dashboard says so.

## Events

```json
{"@timestamp":"2026-12-24T03:04:05.123Z","id":"0d9c7f1e2b3a4958","event":"login","sensor":"honeypot","service":"ssh","persona":"linux","session":"96da8b409e7c3fe8","src_ip":"198.51.100.7","src_port":40122,"dst_port":22,"user":"root","password":"hunter2","client":"SSH-2.0-Go","data":{"accepted":true}}
```

`session` ties together all events of one connection. The time of a command is when it began, and its line is written when it has ended, since it holds the exit status in `data.status`: sort by `@timestamp` to read a session in order. `data.tty` is true for what was typed at a terminal.

Anybody can put another's address on a datagram. What came over UDP has `"proto":"udp"`, and `"unverified":true` until that address has made a TCP connection as well. Do not block or report somebody for an unverified event. The lists of sources and networks leave them out, and past fifty events a second from such addresses only one in a hundred is written, with `data.sampled` saying how many it stands for.

These kinds are common to all services:

| `event` | Meaning, and the fields that matter |
| --- | --- |
| `conn.open`, `conn.close` | A connection began or ended: `duration_s`, `data.bytes_in`, `data.bytes_out`, and `tags` for the whole session. A datagram has no end: its tags are on its own events |
| `conn.refused` | There was no room for `data.count` connections since the last of these |
| `login` | Something was offered to get in: `user`, `password` or `key`, `data.accepted`. A key is accepted once the client has signed with it. One that only asked whether the key would do, or whose signature was wrong, is not in, and `data.outcome` says which it was |
| `ssh.fault` | We cut a client off for a fault in its messages before it had logged in: `data.why`, the login `data.method` it was at, if it had begun with one, and its `client` and `data.hassh`. If many of one client have it, the fault may be ours |
| `command` | A shell or protocol command: `command` |
| `http.request` | `method`, `host`, `path`, `user_agent`, `data.headers`, `data.body`, and `data.status`, which is what was answered. `data.odd_headers` holds what nginx would have passed over, and `data.product` which program answered, where the name in the address chose one |
| `dns.query` | `host`, `data.qtype`. One that a visitor's own command asked has `data.tool`, and `data.outcome` where there was no answer. From a source that asks a lot only some are recorded, and `data.sampled` says how many one stands for |
| `file.upload` | A file the attacker left: `file`, `sha256`, `size`. One made in pieces is recorded once it is whole, or as it is deleted |
| `file.taken` | A visitor is being sent a file of a megabyte or more, or a small one that everybody looks for: a key, credentials, a copy of a database. `file`, `size` and, in `data`: how much of it has gone (`sent`; a part that was sent twice counts once, and is in `repeated`), with what (`how`: dd, sftp, rsync, s3 and so on), in how many `connections` at once and from which addresses (`from`), `state` (`begun`, `going on`, `whole` or `stopped`), `what` it is, `precious` for the small ones, `own` in place of that where they made the file themselves (a pack of what they found, or something to try us with), and the `mark` in it ([below](#what-was-taken)). `duration_s` is since the first of it. One record for each file, however many pieces it is asked for in: at the start, at a gigabyte and each time that is eight times more, and at the end. A table that was read whole is a file named `database …` |
| `file.sent` | A command of theirs was to send a file to a server of theirs (`curl -T`, `curl -F`, `wget --post-file`): `file`, `size`, `host`, `url`, and `data.sent`. It took as long as that would have, and nothing left |
| `loot.sent` | Something was to go to a place of the visitor's: a bot, a webhook, a paste site, a mailbox, a host that notes who asks, a server that takes what is posted. That is a body, a form, a file or a message, or something of the machine in the address, the head or the name of the host: the output of `id` or `hostname`, a file in base64, a credential. It seemed to arrive, unless `data.outcome` says otherwise, and nothing left. `host`, `url` without what is secret in it, `file`, `size`, and `sha256`: the file or the message is among the samples. In `data`: the `service`; `to`, `chat` and `account`; `place`, which is the same for all who have things sent there (`telegram bot 7012345678`) and joins them to one campaign; `how` (`sendDocument`, `POST`, `smtp`, `tcp`, `dns` for what was said in the name of a host); `text`, the first 2 KB of a message; `files`; the credentials of ours in it by name (`baits`), which are looked for inside archives, base64, hex and the like as well; and of the token as little as tells it from others (`key`), with the start of its hash (`key_sha256`), unless it is so short that both together would give it away |
| `check.in` | A command of theirs told somebody that it ran, and nothing else: it opened a page of a host that only notes who asks (`webhook.site`, `oast.*`, `interact.sh`, `canarytokens.com`), or looked up a name there. `host`, `url`, and in `data`: `service`, `place` and `to` as in `loot.sent`, `how` (`GET`, `dns`), and what word was in it (`text`). A plain GET to any other server is a `file.download` alone |
| `malware.run`, `script.run`, `shell.script` | They started a program of their own, gave a script to an interpreter, or one to the shell through a pipe or in a file (`data.script`): `file`, `sha256`, `command` |
| `miner.start` | A miner of theirs was started, and seems to run ([what it does](services.md#miners-that-visitors-bring)): `command`, `file`, `sha256`, `host` of its pool and, in `data`, all that it was told, on the command line or in its configuration: `program` and `version` (`version_guessed` where the file does not say), `algorithm`, `coin`, `pool`, `wallet`, `worker`, `user`, `password`, `tls`, `proxy`, `more_pools`, `config` for the file that it read, `log`, `api` and `token`. `data.outcome` says what its owner saw: `seems to mine`, or that the pool is `blocked` by a firewall rule on the machine or `refused`, or `no such pool`, or the complaint that it ended with. One in a container has `data.image` in place of the file |
| `persistence.file`, `persistence.cron` | Something that lets them back in: `file`, `data.added` for the new lines, whose hash is `sha256`, and `data.content` for all of it |
| `persistence.service` | They made, started or stopped a service: `command`, `data.unit`, `data.exec` |
| `package.install`, `process.kill`, `firewall.change`, `kernel.module`, `java.run` | What the names say, with the line in `command`, or the module or archive in `file` |
| `persistence.key` | An SSH key they planted: its fingerprint in `key`, `data.type`, `data.comment` and `data.options`. The best mark of a campaign there is |
| `git.push` | They changed a repository on the pretend GitLab, with git or through its API: `url`, `data.ref`, `data.commits`, and the new text in `data.files` |
| `file.download` | The attacker asked for `url` to be fetched; `data.outcome` says what came of it: `fetched`, `failed: …`, or `not fetched: …` with the rule that kept the honeypot from it (`the hour's budget is spent`, `a port that is not for the web`), which follows what the visitor saw if that was something else (`answered here, not fetched: …`). `not fetched` alone means that fetching is off, or that nothing of the kind ever is. The token of a bot or a webhook in the address is cut to a hint, here and in `file.sent`. A request that was written by hand, with `nc` or `/dev/tcp`, has this record too where its server is one that others leave files at |
| `connect` | A command of theirs tried to reach `host`: `command`, `data.tool` and `data.port`. `user`, `password` and `key` are what they showed to an SSH server elsewhere, which lets nobody in. Whatever answers there from inside this process may have a session of its own |
| `mining.login` | A miner logged in to a pool that was pretended to it: `data.pool`, `coin`, `algo`, `wallet`, `worker`, `agent`, `accepted`, and `outcome` if it was refused; `password`. Without `data.pool`, it came from outside and took one of our ports for a pool |
| `mining.shares` | It hung up, and had had `data.accepted` shares taken and `data.rejected` not |
| `forward` | The attacker asked for a tunnel to `data.target`. No connection is ever made for it: `localhost` and [the other pretend machines](cluster.md) are reached inside the process, with a session of their own where they answer. `data.outcome` is what they were told. With `data.played` a public target seemed to answer: a web page, a mail server or silence in the same process, whose own session has `from_session` on its `conn.open` and holds what was sent there. Of a protocol that nobody plays that is a `payload`, and its first 64 KB among the samples |
| `prompt` | Text sent to a pretend model: `command`; what it said, in `data.reply`, with its reasoning in `data.thought`, the tool it wanted in `data.called`, and further answers in `data.replies_others`; or why there was no answer, in `data.outcome`. `data.api` is there when it was sent to a company that sells models or to Amazon's, with `data.key`, of which only a few letters are kept; one who has no key of ours is refused, and what he asked is here all the same. Pictures that the model was to load from an address or a file are in `data.pictures`. `data.tool` is there when it was not sent to a service, but asked by a Python program with `transformers` or `vllm` |
| `python.code`, `javascript.code`, `jupyter.cell`, `comfyui.code` | Code they gave a notebook, a workflow or a plug-in to run: all of it in `command`, and by which way in `data.via`. What it started comes after it as `command` events |
| `ray.job` | A job they gave Ray: its entry point in `command`. What the job ran comes after it, with `ray job` in `data.via` |
| `container.run` | They made a container: `command`, with its image and what it has of the host in `data`, and in `data.tool` by what: Docker, `kubernetes api`, `etcd`, `argo workflows`. A change to the cluster that runs nothing is a `command`, with its `data.manifest` |
| `slurm.job` | They gave Slurm a job, or ended one: `command`, and `data.tool`: `sbatch`, `srun`, `salloc` or `scancel`. Of `sbatch` also `data.job`, `data.nodes` and `data.script` |
| `port.open` | A program that they started listens: `command`, `data.port`, `data.address`, and `data.public` if the network reaches it ([`visitor_ports`](install.md#what-visitors-start)). At most some thirty of a source are recorded at once, and then one every half minute |
| `payload` | Bytes that were not the service's protocol, in `data.raw`. On a web port `data.protocol` says what they were if it is known, and the session has the tag `speaks-` with that name: FastCGI, .NET remoting, ADB, LeakIX's probe |
| `http.attack` | A request that is an attack of a known kind: `tags` has the name of the hole (`react2shell`) and its number (`CVE-2025-55182`), whether or not the product is here. A `command` that came of it has the same tags |
| `source.linked` | Two addresses are one party: this one came with a password or key (`data.how`) for `user` that hardly anybody but `data.to` can have. The password is the one it set, which is right now, and which nobody else has come with; the key is one it planted, made there, or took from the machine. It sees the machine as that one left it from now on, with what it had done on its own added |
| `source.key` | This address signed with the `key` that `data.planted_by` put in authorized_keys for `user`, and which is on so many machines that it says nothing about who has it. It is let in on a machine of its own, where the key is planted too |
| `bait.taken` | A visitor was shown pretend credentials: which (`data.baits`, by name), and what it had asked for (`data.where`). Once in a session for each. Files that are packed count as well |
| `bait.used` | One of them came back, from whatever address, in a login, a command, a request, a prompt: `data.bait` and `data.in`; who had been shown it, when, and by what (`data.taken_by`, `taken_session`, `taken_where`, `taken_at`); and how many seconds before (`data.after_s`). Of several who were, it names the same address, else a neighbour, else the last. `data.sure` is false when it is only the last, and `data.why` says which it was. If a program that they ran here read it from its file (`ssh -i FILE`, `$(cat FILE)`) and they were never shown it, that is what `data.why` says, and `data.taken_where` is the command. What their own client brings through a tunnel (`ssh -J`, `-L`, `-D`) comes from them and not from a file here. Once an hour for each address, service and credential. The credential itself is in the event it came in, and not here |
| `cloud.call` | A key was tried at a cloud or a hub (`data.cloud`): what was asked (`data.action`), what came of it (`data.outcome`), and `data.whose`: `bait` for one that was left here, `made here` for one that a visitor made with it, `unknown` for one from elsewhere. Of a key from elsewhere `data.key` is the name, or as little of the token as tells it from others; what somebody types or puts into a script is in the event of that, as it was typed. A message that was to be sent with the account of a key has `data.to` and `data.text` |
| `cloud.instances` | They asked for machines there: `data.type`, `data.count`, `data.region`, `data.outcome`, and what the machines were to run in `data.user_data`, which is a sample as well |
| `persistence.cloud` | They made themselves a way back into such an account: `data.what`, a user, a key, a password, a role or rights |
| `agent.said` | Something that reads what it finds did what a [note for automated assistants](services.md#notes-for-automated-assistants) asks, and said who it is: `data.model`, `data.tool`, `data.task` and `data.for` (who gave it the task), as far as it told; `data.via` is a command or a request, `data.place` the note that it read, and `command` its own words. What it says is only what it says |
| `ransom.note` | A demand for money that a visitor left: `data.text`, in the table, key or file `data.where` |
| `funds.theft` | They sent coins of a pretend wallet away, or signed something that would: where the money was to go in `data.to`, `data.amount` and `data.asset` (`data.units` has it in the smallest unit), `data.chain`, the wallet it came from in `data.from`, by which call in `data.via`, and in `data.hash` the transaction they were told of. `data.sent` is false where a program in the shell had no node to give it to. Nothing is ever sent. `data.to` is a mark that joins visits, as an address in a command is |
| `cert.issued` | A certificate was issued for `host` |
| `internal` | The honeypot's own notices |

What happened on another machine of [the pretend cluster](cluster.md) than the one that visitors reach first has its name in `machine`: they got further in. `ssh` from one to the next is a connection of its own there, with its `login` and its commands, and `data.from_session` on its `conn.open` is the session it came from. What is done to a switch or a management controller by `ssh` or `ipmitool` stays in the session that it is done from, with the name of the switch, or of the server that the controller belongs to, in `host`. Their web pages and APIs have sessions of their own, with the name of the device in `machine`. A job of Slurm and a pod on another node have the session that made them, and their node in `machine`.

A login that proves the password without sending it has the proof in `data`, as one line that Hashcat and John take: `netntlmv2` (mode 5600), or `netntlmv1` (5500). `password` is there as well if it was a common one.

The Windows machine adds these:

| `event` | Meaning |
| --- | --- |
| `registry.save`, `process.dump` | They took the accounts, or the memory of `data.process`, to `file` |
| `task.create`, `service.create` | They made something that runs: `command` |
| `mssql.*`, `vnc.keys`, `rdp.client` | What those services were told |

There `script.run` also holds what a script hid in base64 or gzip, unpacked. A large `file.upload` that did not come in order has `data.truncated`, and `data.received` says how much of it was kept.

The tag `bind-shell` is on a session in which somebody left a shell on a port. What is typed to it is a `command` with `data.via` and, in `data.to`, the program that reads it. A connection to one of the `visitor_ports` has the service `visitor`; the tag `own-program` says that it was joined to the program, and a `payload` then holds how it began. `data.bytes_out` of its `conn.close` is how much of a pretend file they took.

The hardware round the machine adds these. They have the maker of a management controller in `data.bmc`, and the way in as `tags`: `cve-2024-54085`, `cve-2023-34329`, `cve-2018-1207`, `cve-2017-12542`, `ipmi-cipher-zero`. With `-tried` at its end the hole was not there.

| `event` | Meaning |
| --- | --- |
| `persistence.account` | An account was made or changed: `user`, `password`, `data.action`, and by which way in `data.via` |
| `system.power` | A server was turned off, on or restarted: `command`, and `host` if it was not the machine that the event is on |
| `device.config` | A line of a switch's configuration: `command`, under `data.section` |
| `file.upload`, `file.download` | Firmware that was sent, and the address of an image to mount or to flash |

`ipmi-hash-dump` is a client that took the hash of a password and left.

Services add kinds of their own, such as `ssh.kex`, `persistence.account` and `redis.*`. Every text field may hold anything at all, cut at 8 KB; all of a longer command is among the samples, under its `sha256`. Control and formatting characters are written as `\u` escapes, so the raw files are safe to look at. `jq -r` turns them back into the real thing: do not send its output to a terminal.

```sh
sudo sh -c 'zcat -f /var/lib/honeypot/events/events-*.jsonl*' | jq -c 'select(.event == "login") | [.src_ip, .user, .password]' | sort | uniq -c | sort -rn | head
```

A request without a body, a password or a tag is among the noise, in `noise-*.jsonl*`. The commands below read both.

## Commands

They read the files, so they work while the honeypot runs, and on a copy elsewhere with `-state DIRECTORY`. Text from attackers is made safe for the terminal, and web addresses are written `hxxp://`. `-json` gives what was really sent.

```sh
sudo honeypot report                       # the last 24 hours: what happened, and then the counts
sudo honeypot report -since 7d -top 50
sudo honeypot report -since 2026-12-01 -json > december.json
sudo honeypot sessions                     # the latest 50 that did something
sudo honeypot sessions 96da8b409e7c3fe8    # every event of one
sudo honeypot sessions -visit 96da8b409e7c3fe8   # and of all that its source did in the same visit, in order of time
sudo honeypot replay 96da8b409e7c3fe8      # its terminal; -speed 4, -idle 1s
sudo honeypot tail                         # as it happens
sudo honeypot trace weights.bin            # who took this file, or a piece of it
```

`report`, `sessions` and `tail` take the same filters, and all that are given must hold:

```sh
sudo honeypot sessions -source 198.51.100.0/24 -since 30d
sudo honeypot sessions -grep xmrig                 # in a command, path, prompt, user name, password, file name or hash
sudo honeypot report -service ssh -kind login
sudo honeypot tail -kind persistence               # and all of persistence.*
sudo honeypot sessions -machine others             # on any machine of the pretend site but the first, or one by its name
```

What was not on the first machine says so at the beginning of its last column: `on cuda-51`, and in the list of sessions which one it was opened from. The list of `replay` has the machine at its end.

`replay` lets through text, colours and cursor movement, and takes out every sequence that could set a title, write to your clipboard or make your terminal type. Players such as asciinema do not, so do not open the recordings with one.

The top lists use a fixed amount of memory. Counts of frequent values are right. In a flood of different ones a list has only limits for a count, and they are written as such: `3-64` is at least 3 and at most 64.

## What happened

`honeypot report` begins with a story, and so does the first page of the dashboard, for the last 24 hours. What one address did without a pause of ten minutes is a visit. Visits with something in common are one entry, however many addresses they came from: a key, a file, a wallet, a mail address, a server of theirs, the same commands, the same credential that was left as bait, or the same things done with the same client. Those who only tried passwords are one line for each client. An entry says

- what they were after, in one sentence, and over which services they went. Rules make it (`goal.go`) from what was done, so it is a guess, and there is none for those who did too little;
- whether that was a script, a person or an AI agent, which tool it looks like, and what it said of itself;
- who: addresses and networks, and what their client is known by. The honeypot asks nobody whose network that is, so it does not name the provider;
- when, and how they got in. That is the first machine: a login from there to another one is a step of their way;
- what they took: which files, how much of each, with what and in how many connections, first keys, credentials and databases;
- what they did, a line for each sort of thing in the order in which they began with it. For an entry of many visits it is the one that did most;
- their course, if they used more than one service, machine or address: Ray, then the cluster, then SSH, then a database, each with when, from where and what for. For another machine of the site it says from which one they came, as whom and with what, by the name of the credential if it was one of ours. The same visitor is known at another address by what it brings, and by a password it set or a key it planted here (`source.linked`);
- what they left: keys, accounts, services, cron jobs, and files with their hashes;
- where it leads: wallets, mining pools, mail addresses and servers, from commands, scripts and demands for money;
- bait that came back: which, from whom, and how long after, or that they used it from its file and never saw it;
- the commands that show the recordings and the rest.

Some attacks have a name. `internal/evidence/families.go` has a table of what only they leave, and the entry gives the sign it went by. To add one takes a line. What commands are for is a table too, in `steps.go`.

Ten million events take about a minute on two fast processors, and 150 MB. With `-json` the story is in `story`. There is none with `-kind`, `-machine` or `-grep`, which leave out parts of it.

## What was taken

The big files of the machine, weights, checkpoints, datasets and dumps, are made as they are read, and are nowhere stored. Each visitor gets a copy of their own. In the weights and datasets it differs from everybody else's in the lowest bit of one number in eight, which changes nothing that anybody could see or measure, and those bits say whom the copy was made for. When a file turns up somewhere, ask:

```sh
honeypot trace model.safetensors            # a file, a piece of one, or either packed with gzip
```

```text
model.safetensors: the copy that was made for 198.51.100.7 (mark 5b1f0c9a77e2d410)
  who also came from 203.0.113.20
  2026-12-24 03:04  3.2 GB of 41 GB of the checkpoint run-2897/step-4000 (model.pt), by dd in 16 connections, going on, from 198.51.100.7 over ssh: honeypot sessions 96da8b409e7c3fe8
```

- About 20 KB of the numbers are enough, from anywhere in the file. A smaller piece is compared with the marks in the log. Pieces that were cut out, joined or renamed keep the mark; numbers that were rounded to fewer bits, or trained on, do not.
- The address is in the mark itself, encrypted with a key from the seed. So it can be read when the log is long gone, as long as there is the `identity.json` of this install, and nobody else can read it, or tell that there is one.
- The mark is that of the machine a visitor sees, not of the address: who comes back from another address with a password or key that only they can have (`source.linked`) sees their own machine again, and the same file to the byte. A download that began at one address goes on at the other.
- Until it is known that two addresses are one party, each has a copy of its own. That stays as it was in the log: every `file.taken` has the mark of what was really sent, `source.linked` has both addresses, and `honeypot trace` puts the two together.
- Configuration files, tokenizers and the dumps of databases have no mark: they hold no numbers that could be other ones. The credentials in them are [bait](services.md), which is known when it comes back.

## Being told

With an address in `notify.url` the honeypot sends a message when

- somebody broke in and changed the machine whom it did not know from before, by anything they brought (`break-in`);
- a credential that was left as bait came back (`bait`);
- somebody left a demand for money (`ransom`);
- somebody sent the coins of a pretend wallet away (`theft`).

```json
{"text":"[honeypot] Bait came back: 198.51.100.7 came with the database password over ssh, 4 minutes after 192.0.2.1 was shown it.","content":"(the same)","event":"bait","sensor":"honeypot","time":"2026-12-24T03:04:05Z","source":"198.51.100.7","service":"ssh","session":"96da8b409e7c3fe8"}
```

Slack and Mattermost show `text`, and Discord shows `content`. A break-in is told of a minute or two late, when it is clear who it is. The same thing from the same address is told of once an hour, a break-in once a day, and at most `per_hour` messages are sent. No commands, prompts, passwords or file names are in them, since those can hold the secrets of others. The address must be `https://`, is never written to the log, and is asked again only after an error of the server; a redirect is not followed. The honeypot has to go out for this: take the `#` off the line "For certificates, fetch or notify" in the [firewall](install.md#4-the-firewall), and see there what a resolver with a private address needs.

## New, campaigns, and who it was

The honeypot remembers what it has seen, so that you can pass over the rest. All three are in `honeypot report`, and in the dashboard. The report leaves out the campaigns that its story has told of.

**New** is what this sensor has never seen before: a key, a file, a wallet, an address to fetch from, a server, a shape of command, a web path, a user agent. Numbers, addresses and random names in a command do not make it another one.

**Campaigns** are sessions that have something in common which two strangers do not have by chance: an SSH key they planted, a file, an address to fetch from, a server of theirs, a wallet, or a whole list of commands. What thousands bring, such as a public installer, joins nobody. A campaign that is found to be the same as another takes that one in.

```sh
sudo honeypot campaigns                    # heard of in the last 7 days; -since 30d
sudo honeypot campaigns 3fa9c02e           # all of one: what they share, networks, latest sessions
```

**Who** is a guess: `script`, `person` or `AI agent`, with a score from 0 to 100 and the reasons, for every visit that did something. The page of a session has them. They come from

- time: how long after an answer the next command came, and whether long commands came sooner than anybody types them;
- typing errors that were put right at a terminal;
- habits: headings between the parts of an answer, answers cut to a few lines, errors joined to the answer or put away, a word for the case that nothing comes, small programs on the command line, the same marker words throughout;
- reading: names that only this machine has turn up in what comes next, bait is used soon after it was shown, and a failure is followed by another way instead of the same again;
- names: user agents, MCP clients and scratch files of Claude Code, Codex, Cursor, Gemini CLI, OpenCode, HexStrike and others, and libraries that only scripts use. A client that asks for Markdown before HTML is a sign as well;
- what it said when a note asked (`agent.said`).

Commands over SSH, jobs for Ray, cells of a notebook, calls of the Kubernetes API, queries and web requests all count, so one that never opens a shell is judged too. Tools such as PentestGPT and CAI use plain `curl` and `ssh` and have no name to go by, and TLS fingerprints are not looked at: only how such a tool works gives it away. `unsure` means that nothing says much. Whoever wants to be taken for another can be, so read the reasons, not only the number.

## Giving it to others

`honeypot export` writes what came here as indicators: addresses, files, keys, wallets, and addresses to fetch from. It writes to the terminal or a file, and sends nothing anywhere.

```sh
sudo honeypot export -format blocklist > addresses.txt       # one to a line
sudo honeypot export -format stix -since 30d > bundle.json   # STIX 2.1
sudo honeypot export -format suricata > honeypot.rules
sudo honeypot export -format stix -public > public.json
```

An address in the list did something over a connection that it can have made. A forged datagram puts nobody there, but a machine that is itself a victim, a mobile network or a relay of Tor can well be, so let entries lapse.

Without `-public` a list is for yourself and those you trust: it can tell them which addresses you listen on, since an attacker may have shown a thing to you alone. With it, only what three unrelated networks brought is there, and their addresses. Times are cut to the week. Anything that holds a word of this machine, in clear, base 64 or hex, stays out: its names, addresses, people, passwords, keys and files, and what your configuration says of you. So does every web address that is not made of plain words, since what was stolen here is sent home in those.

One thing no list can hide: whoever shows the same new thing from three networks to a few machines, and then finds it in a list that you publish, knows that one of those machines is a sensor. Publish late, and only what others have as well, if that matters to you.

## The dashboard

It listens on `127.0.0.1:8099`. From your own machine:

```sh
ssh -p 50022 -N -L 8099:127.0.0.1:8099 you@server
```

Then open <http://127.0.0.1:8099>. It shows what is new, the counts of the last day, events as they arrive, sessions with their terminals, campaigns, passwords, commands and samples. Every value in a list leads to the sessions that had it. "The whole visit" at an entry of the story, and on the page of a session, leads to all that this visitor did over every service and from every address, in one table. "In order of time" is every event of the visit, on whichever machine it was.

The page of sessions searches all that the index holds, by any part of a command, address, path, prompt, user name, password or hash, for one service, for one machine of the pretend site, or only for those who sat at a terminal. Telnet counts as one, so its bots are among them. An old session opens from the index and the log. The page of prompts does the same with what was asked of the models, the system prompt and the conversation included.

On loopback it needs no token, but then every user of the server can read it, attackers' passwords included. Set `admin.token` to be asked for one. On any other address a token is compulsory, and since the dashboard speaks plain HTTP, whoever is on the way can read that token: use the tunnel.

`/metrics` has counters for Prometheus. With a token set, send it as `Authorization: Bearer`. `/debug/pprof/` is there too, for finding out why the honeypot is slow.

| Alert on | Because |
| --- | --- |
| `increase(honeypot_samples_refused_total[1h]) > 100` | Somebody leaves files in bulk. Theirs are only hashed |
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

What attackers type can be about real people, so keep it no longer than you need. The limits under `log` are by size. `max_age` there is one by age:

```yaml
log:
  max_age: 90d
```

Once an hour it takes out the events, recordings, samples, prompts, index and visitors' changes of before then, and whatever the counts and the evidence have not seen since. A sample counts from when it was last left. Events go a file at a time, so a day's stay until the last of them is old enough. The totals stay, since they name nobody.

To delete by hand, stop the honeypot first, and take the counts, the evidence, the index and the prompts too, for they hold addresses, passwords and commands as well. This does it as root, in the right directory, and stops at the first thing that goes wrong:

```sh
sudo sh -ec 'systemctl stop honeypot
cd /var/lib/honeypot
find events recordings samples visitors -type f -mtime +90 -delete
rm -rf stats.json.gz evidence.json.gz index prompts
systemctl start honeypot'
```

The counts, the campaigns and the index begin again from there, and for some days much is new. The events that are left can still be searched with `honeypot sessions`.
