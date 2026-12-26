package evidence

import (
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/rxsize"
)

// Step is something that a visitor did, in words for the owner: What, and what it was done to.
type Step struct {
	At    time.Time `json:"at"`
	What  string    `json:"what"`
	Items []string  `json:"items,omitempty"` // the first few different ones
	More  int       `json:"more,omitempty"`  // others, which may be the same again
	N     int       `json:"n"`               // times
}

// rule says what a command is for. If the expression has a group, what it finds is what it was done to.
type rule struct {
	what string
	re   *rxsize.Quick
}

func says(what, pat string) rule { return rule{what, rxsize.MustQuick(`(?i)` + pat)} }

const (
	mines   = "set a miner up"
	fetches = "fetched files"
	asks    = "asked web servers of the site"
	jobs    = "gave the cluster jobs to run"
)

// seeks are the commands that name a program to find it, to read what it has or to end it. Those who look for a miner have
// seldom come to run one: it is a rival's, or the one that is here already.
var seeks = regexp.MustCompile(`(?:^|[\s;&|(` + "`" + `])(?:[efz]?grep|pgrep|pidof|pkill|killall|which|whereis|locate|find|ps|ls|du|cat|head|tail|less|stat|file|strings|(?:md5|sha256)sum|rm|(?:systemctl|service) (?:-\S+ )*(?:status|stop|disable|mask|cat|show|is-active)|journalctl)\s(?:'[^']*'|"[^"]*"|[^\n;|&'"])*`)

// rules are what commands are for. One line can be for several things. To add one, say what it does in the past tense.
var rules = []rule{
	says("looked at what machine it is", `\buname\b|/etc/(?:os-release|issue|lsb-release)|\blscpu\b|\bnproc\b|/proc/(?:cpuinfo|meminfo|version|uptime|loadavg)|\bfree -|\buptime\b|\bhostname\b|\bdf -|\blsb_release\b|\bdmidecode\b|\bsysteminfo\b|select (?:@@)?version`),
	says("looked at the GPUs", `\bnvidia-smi\b|\blspci\b|\brocm-smi\b|/proc/driver/nvidia`),
	says("looked at who they are and who else is there", `\bwhoami\b|(?:^|[\s;&|(])id(?:$|[\s;&|)])|(?:^|[;&|]\s*)w(?:$|[\s;&|])|(?:^|[;&|]\s*)last(?:log|b)?\b|cat /etc/passwd`),
	says("looked at what is running", `(?:^|[\s;&|(])(?:ps|top|htop|pgrep|pidof|tasklist)(?:$|[\s;&|)])`),
	says("looked at the network", `\bip (?:-\S+ )?(?:a|r|n|addr|route|neigh|link)\b|\bifconfig\b|\bnetstat\b|(?:^|[\s;&|(])ss -|\barp -|/etc/resolv\.conf|/etc/hosts\b(?:[^.]|$)`),
	says("asked which address the machine has", `ipinfo\.io|ifconfig\.(?:me|co)|icanhazip|api\.ipify|ip-api\.com|checkip\.|ipecho|ident\.me`),
	says("looked for credentials", `/etc/shadow|\.env\b|\.aws\b|\bid_(?:rsa|ed25519|ecdsa)\b|\.git-credentials|\.netrc|\.docker/config|\.kube/config|(?:bash|zsh)_history|\.my\.cnf|\.pgpass|grep[^\n;|]{0,80}(?:passw|token|secret|api_?key)`),
	says("looked for wallets", `wallet\.dat|\.bitcoin|\.ethereum|\.electrum|keystore|\bsolana/id\.json|metamask|nkbihfbeogaeaoehlefnkodbefgpgknn|\bphantom\b|\bsolana-keygen\b|\bcast wallet\b|\bbitcoin-cli\b|\bdump(?:privkey|wallet)\b`),
	says("put a key of theirs in authorized_keys", `>>?\s*\S*authorized_keys`),
	says("changed passwords", `\bchpasswd\b|(?:^|[\s;&|(])passwd(?:$|[\s;&|])|alter user .{0,80}(?:identified|password)|set password`),
	says("made an account", `\b(?:useradd|adduser)\b|net user \S+ \S+ /add|create (?:user|role|login)\b`),
	says("gave an account all rights", `\bsudoers\b|usermod .{0,40}(?:sudo|wheel|root)|grant (?:all|create|super)\b|net localgroup administrators`),
	says("locked files, or unlocked them", `\bchattr\b|\blockr\b`),
	says("stopped programs, most likely those of rivals", `\bp?kill(?:all)? |\btaskkill\b`),
	says("turned protections off", `\bsetenforce\b|\bufw disable|iptables -(?:F|X|P)|systemctl (?:stop|disable) \S*(?:firewalld|apparmor|auditd|ufw|aegis|qcloud)|/etc/hosts\.(?:deny|allow)|aliyun\S* (?:stop|uninstall)|selinux=disabled|Set-MpPreference|netsh (?:advfirewall|firewall)`),
	says("removed their traces", `\bhistory -[cw]|unset HIST|HISTFILE=|HISTSIZE=0|>\s*/var/log/|rm [^;\n]{0,80}(?:/var/log|_history)|\bshred\b|wevtutil cl`),
	says("removed files", `(?:^|[\s;&|(])rm -`),
	says("put jobs in cron", `\bcrontab (?:-[eu]\b|[^\s-])|\|\s*crontab\b|/etc/cron|/var/spool/cron|schtasks /create`),
	says("emptied cron", `\bcrontab -r`),
	says("set a service up", `systemctl .{0,40}(?:enable|daemon-reload)|/etc/systemd/system|/etc/init\.d|update-rc\.d|\bchkconfig\b|\bsc(?:\.exe)? create`),
	says(fetches, `(?:^|[\s;&|(/"'])(?:wget|curl|tftp|ftpget|lwp-download|certutil|bitsadmin)\b[^\n]{0,300}?\b(?:https?|ftp|tftp)://([^\s/"'<>|;&)]{3,120})|DownloadFile|DownloadString|Invoke-WebRequest`),
	says("unpacked what they had brought", `(?:^|[\s;&|(])(?:tar -?\w*x|unzip|gunzip|base64 -{1,2}d)`),
	says("made files executable", `\bchmod (?:-\S+ )?(?:\+x|[0-7]*[1357][0-7]*|a\+x|u\+x)`),
	says("started a program in the background", `\bnohup\b|\bsetsid\b|\bdisown\b|>\s*/dev/null 2>&1 &|\bscreen -\S*d`),
	says(mines, `\bxmrig\b|stratum\+|\bminerd\b|--donate-level|\bc3pool\b|moneroocean|nicehash|\bpool\.[a-z0-9.-]+:\d+`),
	says("opened a shell to a server of theirs", `sh(?: -\w+)* ?\d*[<>&]+ ?/dev/tcp/([A-Za-z0-9.-]{3,120})|/dev/tcp/[^\n]{3,200}(?:\b(?:ba|da|z)?sh\b[^\n;|]{0,12}|\bdo \$\w+ ?)\d?[<>]&|\bnc(?:at)? [^\n;|]{0,60}-e|\bsocat\b[^\n]{0,80}exec|\bbash -i\b|pty\.spawn|New-Object Net\.Sockets`),
	says("looked for others to attack", `\b(?:masscan|zmap|nmap|zgrab2?|hydra|medusa|pnscan)\b`),
	says("tried other machines over SSH", `\b(?:ssh|scp|sshpass) [^\n;|]{0,120}@`),
	says("tried to get out of a container", `\bnsenter\b|docker(?:\.sock| run [^\n]{0,200}(?:-v /:|--privileged|--pid=host))|/proc/1/root|release_agent|\bchroot /(?:mnt|host)`),
	says("built something", `(?:^|[\s;&|(])(?:gcc|make|cmake|go build|cargo build)(?:$|[\s;&|])`),
	says("installed packages", `\b(?:apt|apt-get|yum|dnf|apk|pip3?|npm) (?:-\S+ )*(?:install|add)\b`),
	says("used the models of the machine", `\bollama (?:run|pull|list)|\bvllm\b|/v1/(?:chat|completions|models)|huggingface-cli`),
	says("checked whether it is a real machine", `busybox [A-Z]{4,}|\becho -(?:e|ne) ["']?\\x|cat /proc/mounts|/bin/busybox\b|systemd-detect-virt|\bcowrie\b|honeypot`),

	says("looked at which databases there are", `^\s*show databases|\bpg_database\b|sys\.databases|^\s*listDatabases|^\s*show dbs`),
	says("looked at which tables there are", `^\s*show (?:full )?tables|information_schema\.(?:tables|columns)|^\s*listCollections|\bpg_(?:tables|class)\b|^\s*describe `),
	says("read tables", "^\\s*select \\* from [`\"\\[]?([\\w.$-]{1,64})|\\bmysqldump\\b|\\bpg_dump\\b"),
	says("deleted databases", "^\\s*drop (?:database|schema)(?: if exists)? [`\"\\[]?([\\w.$-]{1,64})|^\\s*dropDatabase"),
	says("deleted tables", "^\\s*(?:drop table(?: if exists)?|truncate(?: table)?) [`\"\\[]?([\\w.$-]{1,64})|^\\s*delete from [`\"\\[]?[\\w.$-]+[`\"\\]]?\\s*$|^\\s*flush(?:all|db)"),
	says("had the database run programs", `from program|\bxp_cmdshell\b|\bsys_(?:exec|eval)\b|create (?:or replace )?function .{0,300}(?:soname|language)`),
	says("had the database write files", `into (?:out|dump)file|\blo_export\b|config set (?:dir|dbfilename)`),
	says("told Redis to follow a server of theirs", `^\s*(?:slaveof|replicaof) (?:[a-z0-9.:-]{3,100})`),
}

// kindSteps are events that say by themselves what was done.
var kindSteps = map[event.Kind]string{
	"persistence.cron": "put jobs in cron", "malware.run": "started programs of theirs", mined: mines, "script.run": "ran scripts of theirs", "process.kill": "stopped programs", "kernel.module": "loaded a module into the kernel",
	event.Forward: "asked for tunnels to", event.Prompt: "sent prompts to the models", "http.attack": "attacked the website", "container.run": "made containers", event.RansomNote: "left a demand for money in", event.Theft: "sent the coins of the wallets to", event.Mining: mines,
	event.BaitTaken: "was shown credentials that were left as bait", event.BaitUsed: "came with a credential that was left as bait", event.KeySeen: "came with a key that another had planted", event.Linked: "came back from another address",
	"python.code": "ran code of theirs", "javascript.code": "ran code of theirs", "jupyter.cell": "ran code of theirs", "comfyui.code": "ran code of theirs", "redis.module_load": "loaded a module into Redis", "redis.config_set": "changed the settings of Redis",
	"db.function": "put functions of theirs into the database", "db.executable": "put a program into the database", "service.create": "made a Windows service", "task.create": "made a scheduled task", "ray.job": jobs, "ssh.fault": "were cut off before a login, for a fault in their SSH messages",
	event.AgentSaid: "said who it is when a note asked",
	event.Download:  "fetched files", event.FileTaken: "took files", event.FileSent: "had files sent to servers of theirs, which only seemed to go", event.LootSent: "had what they found sent to", event.CheckIn: "had their command say that it runs, to", "account.created": "made an account", "cloud.instances": "asked for machines in the cloud",
}

// readPapers is what is said of those who were shown what the people here wrote down.
const readPapers = "read the papers of the site"

// found is a rule that a text matches.
type found struct {
	what, item string
	at         int
}

const (
	maxRead     = 8 << 10 // of a command or script
	maxRecalled = 4 << 20 // bytes of commands whose meaning is remembered
)

// reader looks commands up, and remembers what they are for: most are the same few.
type reader struct {
	known map[string][]found
	size  int
}

// read returns what a text is for, in the order in which it says so.
func (r *reader) read(s string) []found {
	s = s[:min(len(s), maxRead)]
	if l, ok := r.known[s]; ok {
		return l
	}
	var l []found
	t := rxsize.In(s)
	for _, x := range rules {
		m := x.re.Find(t)
		if m != nil && x.what == mines {
			m = x.re.Find(rxsize.In(seeks.ReplaceAllStringFunc(s, func(s string) string { return strings.Repeat(" ", len(s)) })))
		}
		if m == nil {
			continue
		}
		f := found{what: x.what, at: m[0]}
		if len(m) > 3 && m[2] >= 0 {
			f.item = strings.Clone(s[m[2]:m[3]])
		}
		l = append(l, f)
	}
	slices.SortStableFunc(l, func(a, b found) int { return a.at - b.at })
	if r.size += len(s) + 100; r.known == nil || r.size > maxRecalled {
		r.known, r.size = map[string][]found{}, len(s)+100
	}
	r.known[strings.Clone(s)] = l
	return l
}

// text is a field of Data that is one.
func text(e *event.Event, k string) string { s, _ := e.Data[k].(string); return s }

// several calls add for each of some things that something was done to.
func several(what string, items []string, add func(what, item string)) {
	if len(items) == 0 {
		add(what, "")
	}
	for _, x := range items {
		add(what, x)
	}
}

// overSSH is a command that is given to ssh in quotes. It is run on the other machine, or nowhere, and is recorded there.
var overSSH = regexp.MustCompile(`(\bssh\s[^\n;|&'"]*\s)(?:'[^']*'|"(?:[^"\\]|\\.)*")`)

// did calls add with everything that an event shows to have been done, and to what.
func (r *reader) did(e *event.Event, own func(string) bool, add func(what, item string)) {
	base := func(s string) string { return path.Base(strings.TrimSuffix(s, "/")) }
	switch e.Kind {
	case event.Command:
		for _, f := range r.read(overSSH.ReplaceAllString(e.Command, "$1")) {
			switch {
			case f.what != fetches || f.item == "":
			case unnamed(f.item): // the download has an event of its own, which knows from where
				continue
			case own(strings.ToLower(f.item)):
				f.what = asks
			}
			add(f.what, f.item)
		}
	case "system.power":
		add(powered(e))
	case "slurm.job":
		if jobOf(e) {
			add(jobs, e.Command)
		} else {
			add("ended jobs of the cluster", "")
		}
	case "shell.script":
		add("ran scripts of theirs", "")
		for _, f := range r.read(text(e, "script")) {
			add(f.what, f.item)
		}
	case "persistence.key":
		add("put a key of theirs in authorized_keys", "of "+e.User)
	case "persistence.account":
		name := e.User + text(e, "name") + text(e, "user")
		switch text(e, "action") {
		case "usermod", "gpasswd", "userdel", "groupadd":
			add("changed accounts", name)
		case "chpasswd", "passwd":
			add("changed passwords", name)
		default:
			add("made an account", name)
		}
	case "persistence.service":
		if a := text(e, "action"); a == "enable" || a == "create" {
			add("set a service up", text(e, "unit"))
		} else if a != "run" { // that is what the start leads to
			add("started services", text(e, "unit"))
		}
	case "persistence.file":
		if b := base(e.File); b != "authorized_keys" && b != "authorized_keys2" { // the key has an event
			add("changed what runs or lets them in later", e.File+text(e, "path"))
		}
	case "persistence.cloud":
		add("made themselves a way back into a cloud account", text(e, "what"))
	case "cloud.call":
		if text(e, "whose") == "unknown" {
			add("tried keys from elsewhere at a cloud", text(e, "cloud"))
		} else {
			add("used the keys of the machine at a cloud", strings.TrimSpace(text(e, "cloud")+" "+text(e, "action")))
			if to := event.Strings(e.Data["to"]); len(to) > 0 && strings.HasPrefix(text(e, "outcome"), "taken") {
				add("had messages sent with the keys of the machine, which only seemed to go", strings.Join(to[:min(len(to), 3)], ", ")+" by "+text(e, "cloud"))
			}
		}
	case event.FileUpload:
		add("left files", base(e.File))
	case event.HTTPRequest:
		if what := looked(e); what != "" {
			add(what, "")
		} else if e.Method != http.MethodGet && e.Method != http.MethodHead && e.Method != http.MethodOptions {
			p, _, _ := strings.Cut(e.Path, "?")
			if e.Service != "" && !strings.HasPrefix(e.Service, "http") {
				add("sent the service something", p)
			} else {
				add("sent the website something", p)
			}
		} else if e.Machine != "" {
			add(asks, e.Machine)
		}
	default:
		what := kindSteps[e.Kind]
		if what == "" {
			return
		}
		item := ""
		switch e.Kind {
		case "malware.run", event.FileTaken:
			item = base(e.File)
		case mined:
			if item = text(e, "program"); text(e, "pool") != "" {
				item += " for " + text(e, "pool")
			}
		case "script.run":
			item = text(e, "interpreter")
		case "process.kill":
			item = text(e, "killed")
			if l := event.Strings(e.Data["killed"]); len(l) > 1 {
				item = strings.Join(l[:min(len(l), 5)], ", ")
			}
		case "kernel.module":
			item = base(e.File)
		case event.FileSent:
			item = base(e.File) + " to " + e.Host
		case event.LootSent:
			if item = e.Host; text(e, "place") != "" {
				item = text(e, "place")
			}
			switch b := event.Strings(e.Data["baits"]); {
			case len(b) > 0:
				item += ", with " + strings.Join(b[:min(len(b), 3)], ", ")
			case e.Size == 0:
				what = "tried whether it works to send to"
			}
		case event.CheckIn:
			if item = text(e, "place"); item == "" {
				item = e.Host
			}
		case event.Forward:
			if item = text(e, "target"); byAgent(e) {
				return
			} else if inward(item, own) {
				what = inwards
			}
		case "http.attack":
			several(what, slices.DeleteFunc(slices.Clone(e.Tags), func(t string) bool { return t == "scanner" }), add)
			return
		case "container.run":
			if item = text(e, "image"); jobOf(e) {
				what, item = jobs, e.Command
			}
		case "ssh.fault":
			item = text(e, "why")
		case "cloud.instances":
			item = text(e, "type")
		case event.RansomNote:
			item = text(e, "where")
		case event.Theft:
			item = text(e, "to")
		case event.Mining:
			if item = text(e, "pool"); item == "" { // from elsewhere, to a port here
				what = "tried whether it is a mining pool"
			}
		case event.BaitTaken:
			papers, creds := 0, []string(nil)
			for _, b := range event.Strings(e.Data["baits"]) {
				if name, ok := strings.CutPrefix(b, bait.Paper); ok {
					papers++
					add(readPapers, name)
				} else {
					creds = append(creds, b)
				}
			}
			if papers == 0 || len(creds) > 0 {
				several(what, creds, add)
			}
			return
		case event.BaitUsed:
			item = text(e, "bait")
		case event.Download:
			if item = hostOf(e.URL); own(item) {
				what = asks
			}
		}
		add(what, item)
	}
}
