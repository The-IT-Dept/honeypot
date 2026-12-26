package evidence

import (
	"cmp"
	"hash/fnv"
	"maps"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/pool"
	"github.com/the-it-dept/honeypot/internal/source"
	"github.com/the-it-dept/honeypot/internal/taken"
)

// How much of a story is held. A visitor who makes things up gets no more than anybody.
const (
	maxSittings = 5000     // under way
	maxParties  = 3000     //
	maxTold     = 24 << 20 // bytes of sittings under way, and as many of parties
	maxHits     = 1000     // visits of a party by themselves; the rest are only counted
	maxNets     = 300      // networks of a party by themselves
	maxSteps    = 40       // of a visit
	maxItems    = 4        // of a step
	maxVisited  = 12       // sessions of a visit
	maxLeft     = 30       // things left in a visit
	maxHauls    = 40       // files taken in one
	maxHome     = 40       // addresses, wallets and so on of a visit
	maxKeys     = 40       // what a visit is known by
	maxOwned    = 200      // and a party
	maxItem     = 160      // bytes of one of all these
	maxLooked   = 1 << 20  // bytes of what a visitor says that are looked through
)

// The levels of a visit, from trying to doing.
const (
	Tried   = iota // offered passwords, and no more
	Probed         // attacked something, or took bait
	Entered        // gave commands, or took files
	Acted          // left something, or changed something
)

// Journal is an event.Sink that writes down what visitors did as a story: what each did in one sitting, and which of
// them are one party by what they brought. It is for the last day or so, where the Casebook is for good.
type Journal struct {
	// Own reports whether a host is this machine under one of its names. Set it before the first event.
	Own func(host string) bool

	mu      sync.Mutex
	open    map[netip.Prefix]*sitting
	prints  map[netip.Prefix]string       // what the client of a source is known by
	links   map[netip.Prefix]netip.Prefix // sources whose party is that of another
	owner   map[string]*party
	parties map[*party]bool
	reader  reader
	routes  map[string]*route // of sessions
	named   map[string]string // credentials of ours that somebody logged in with, by their hashes: what they are
	held    int               // bytes of what is open
	weight  int               // bytes of parties
	swept   time.Time
	dropped int // parties that there was no room for
}

// sitting is what one source did without a long pause.
type sitting struct {
	hit      *hit
	from     netip.Prefix
	sessions []string // that did something, the first few of those that did most
	did      []int    // the level of each
	services []string
	tags     []string
	users    []string
	client   string
	how      string // it got in
	door     string // the service that it did so over
	lure     bool   // with what was left as bait
	steps    []Step
	shapes   uint64 // of all its commands in their order
	shaped   int
	shapeLen int
	left     []Left
	home     []Mark
	keys     []string
	families []Family
	baits    []Bait
	hauls    []Haul
	size     int
	read     int // bytes of what it said that were looked through
	party    *party
	as       []string       // what it was known by when it was put there
	loose    []string       // of those, what may be otherwise when it goes on, and nobody was known by before
	weak     bool           // there is nothing but such
	ties     []netip.Prefix // of the same party
	said     []Said
}

// hit is a visit as its party remembers it.
type hit struct {
	from       netip.Addr
	start, end time.Time
	tries      int
	level      int
	in         bool
	stages     []Stage
}

// party is one or more sittings that are thought to be the work of one hand.
type party struct {
	id       string
	level    int
	hits     []*hit
	more     int // hits that are not kept
	tries    int // logins of those
	first    time.Time
	last     time.Time
	nets     map[netip.Prefix]bool
	keys     []string
	best     *sitting // that did most
	second   *sitting // another, should best turn out to be of somebody else
	left     []Left
	home     []Mark
	families []Family
	baits    []Bait
	hauls    []Haul
	said     []Said
	tags     []string
	size     int
	into     *party
}

// Left is something that was left behind.
type Left struct {
	Kind   string `json:"kind"` // SSH key, account, service, cron, file
	What   string `json:"what"`
	SHA256 string `json:"sha256,omitempty"`
	Size   int64  `json:"size,omitempty"`
	// Machine is where, if that is not the first machine.
	Machine string `json:"machine,omitempty"`
}

// Bait is a pretend credential that came back.
type Bait struct {
	Name    string     `json:"name"`
	In      string     `json:"in"`
	At      time.Time  `json:"at"`
	By      netip.Addr `json:"by"`
	Service string     `json:"service"`
	Session string     `json:"session"`
	TakenBy string     `json:"taken_by,omitempty"`
	Taken   string     `json:"taken_session,omitempty"`
	Where   string     `json:"where,omitempty"`
	After   int        `json:"after_s,omitempty"`
	Sure    bool       `json:"sure"`
	File    bool       `json:"from_file,omitempty"` // a program that they ran here read it from its file, by Where
}

// Haul is a file that they took, or a part of one, as the log had it last.
type Haul struct {
	taken.Sum
	Session string    `json:"session"`
	Last    time.Time `json:"last"`
}

// NewJournal returns an empty Journal.
func NewJournal() *Journal {
	return &Journal{Own: Local, open: map[netip.Prefix]*sitting{}, prints: map[netip.Prefix]string{}, links: map[netip.Prefix]netip.Prefix{}, owner: map[string]*party{}, routes: map[string]*route{}, named: map[string]string{}, parties: map[*party]bool{}}
}

// Write implements event.Sink. What only a datagram says accuses nobody.
func (j *Journal) Write(e event.Event) {
	if e.Kind == event.Linked && e.SrcIP.IsValid() {
		j.link(&e)
	}
	if e.Kind == event.ConnOpen && e.Session != "" && !e.Unverified {
		j.mu.Lock()
		j.opens(&e)
		j.mu.Unlock()
		return
	}
	if e.Session == "" || e.Unverified || !e.SrcIP.IsValid() || e.Kind == event.DNSQuery || e.Kind == event.ConnRefused {
		return
	}
	from := source.Of(e.SrcIP)
	j.mu.Lock()
	defer j.mu.Unlock()
	if e.Time.Sub(j.swept) > time.Minute {
		j.sweep(e.Time)
	}
	switch e.Kind { // these tell what the client is, whatever it does next
	case "ssh.kex", "tls.hello", event.HTTPRequest, event.Login:
		if p := printOf(&e); p != "" && !j.within(&e) && j.prints[from] != p && (e.Kind != event.Login || text(&e, "hassh") != "") {
			if len(j.prints) >= 20_000 {
				clear(j.prints)
			}
			j.prints[from] = strings.Clone(p)
		}
	}
	s := j.open[from]
	if s != nil && e.Time.Sub(s.hit.end) > visitGap {
		j.leave(s)
		s = nil
	}
	switch {
	case e.Kind == event.ConnClose:
		if s != nil && slices.Contains(s.sessions, e.Session) {
			s.tags = join(s, s.tags, e.Tags, 12)
		}
		return
	case e.Kind == "ssh.kex" || strings.HasPrefix(string(e.Kind), "tls.") || e.Noise() && (s == nil || looked(&e) == "") && (e.Machine == "" || e.Kind != event.HTTPRequest):
		return
	}
	if s == nil {
		if len(j.open) >= maxSittings {
			j.shed()
		}
		s = &sitting{from: from, hit: &hit{from: e.SrcIP.Unmap(), start: e.Time, end: e.Time}, size: 600}
		if to, ok := j.links[from]; ok {
			s.tie(to)
		}
		j.held += s.size
		j.open[from] = s
	}
	was := s.size
	j.note(s, &e)
	if j.held += s.size - was; j.held > maxTold {
		j.shed()
	}
}

// printOf is what a client can be told from others by, whatever its address.
func printOf(e *event.Event) string {
	if h := text(e, "hassh"); h != "" {
		p := "HASSH " + event.Cut(h, 64)
		if _, v, ok := strings.Cut(e.Client, "OpenSSH_"); ok { // which says more than the sum
			v, _, _ = strings.Cut(v, " ")
			p += " OpenSSH_" + event.Cut(v, 16)
		}
		return p
	}
	if h := text(e, "ja4"); h != "" {
		return "JA4 " + event.Cut(h, 64)
	}
	if e.UserAgent != "" {
		return event.Cut(e.UserAgent, maxItem)
	}
	return ""
}

func pick(yes bool, a, b string) string {
	if yes {
		return a
	}
	return b
}

// clip makes a copy of a text that is short enough to keep.
func clip(s string) string { return strings.Clone(event.Cut(strings.TrimSpace(s), maxItem)) }

// join adds to l what of more is not in it yet, up to a number.
func join(s *sitting, l, more []string, most int) []string {
	for _, x := range more {
		if x != "" && len(l) < most && !slices.Contains(l, event.Cut(x, maxItem)) {
			x = clip(x)
			s.size += len(x) + 16
			l = append(l, x)
		}
	}
	return l
}

// visit remembers a session, and what level it came to. When there are too many the one that did least makes room: a
// hundred that guessed or looked for files are worth less than the one that got in.
func (s *sitting) visit(id string, level int) {
	i := slices.Index(s.sessions, id)
	switch {
	case i >= 0:
		s.did[i] = max(s.did[i], level)
		return
	case len(s.sessions) >= maxVisited:
		i = 0
		for k, l := range s.did { // the latest of them
			if l <= s.did[i] {
				i = k
			}
		}
		if s.did[i] >= level {
			return
		}
		s.size -= len(s.sessions[i]) + 24
		s.sessions, s.did = slices.Delete(s.sessions, i, i+1), slices.Delete(s.did, i, i+1)
	}
	s.sessions, s.did = append(s.sessions, clip(id)), append(s.did, level)
	s.size += len(s.sessions[len(s.sessions)-1]) + 24
}

// note adds an event to a sitting.
func (j *Journal) note(s *sitting, e *event.Event) {
	h := s.hit
	within, lure := j.within(e), ""
	if r := j.outer(e.Session); r != nil && r.how != "" && !h.in { // he got in before a long pause
		h.in, s.how, s.door, s.lure = true, r.how, r.door, r.lure
		s.ties = append(s.ties, s.from)
		s.size += len(s.how)
	}
	h.start, h.end = first(h.start, e.Time), last(h.end, e.Time)
	s.visit(e.Session, levelOf(e, h.in, false))
	s.services = join(s, s.services, []string{e.Service}, 8)
	s.tags = join(s, s.tags, e.Tags, 12)
	if s.client == "" {
		if s.client = clip(cmp.Or(j.prints[s.from], pick(within, "", cmp.Or(e.Client, e.UserAgent)))); s.client != "" {
			s.size += len(s.client)
		}
	}
	as := ""
	if e.Kind == event.Login {
		ok, _ := e.Data["accepted"].(bool)
		if r := j.routes[e.Session]; r != nil {
			lure, r.bait = r.bait, ""
		}
		lure = j.name(e, lure)
		switch {
		case within || text(e, "tool") != "": // by a program that they ran here
			if ok && placeOf(e) != "" {
				as = credential(e, lure)
			}
		default:
			h.tries++
			s.users = join(s, s.users, []string{e.User}, 5)
			if ok && !h.in {
				h.in = true
				s.how, s.door = clip(entry(e, h.tries)), strings.Clone(e.Service)
				if lure != "" {
					s.how, s.lure = clip(over(e)+" "+credential(e, lure)+" that was left as bait"), true
				}
				s.size += len(s.how)
			}
			if ok {
				r := j.route(e.Session)
				r.how, r.door, r.lure, r.user, r.at = s.how, s.door, s.lure, clip(e.User), e.Time
			}
		}
	}
	if e.Kind == event.BaitUsed {
		b := Bait{Name: clip(text(e, "bait")), In: clip(text(e, "in")), At: e.Time, By: e.SrcIP.Unmap(), Service: strings.Clone(e.Service), Session: strings.Clone(e.Session), TakenBy: clip(text(e, "taken_by")), Taken: clip(text(e, "taken_session")), Where: clip(text(e, "taken_where")), After: int(event.Number(e.Data["after_s"]))}
		b.Sure, _ = e.Data["sure"].(bool)
		b.File = b.TakenBy == "" && (b.Where != "" || text(e, "why") == "" && within && b.In == "a login" && strings.Contains(b.Name, "private key")) // older versions did not say so
		if b.In == "a login" {                                                                                                                        // of one that comes next, or came just now
			r := j.route(e.Session)
			if r.bait = b.Name; r.how != "" && r.user == e.User && e.Time.Sub(r.at) < 2*time.Second && !s.lure {
				r.how, r.lure, r.bait = clip(over(e)+" "+credential(e, b.Name)+" that was left as bait"), true, ""
				s.how, s.lure = r.how, true
			}
		}
		if len(s.baits) < 12 && !slices.ContainsFunc(s.baits, func(x Bait) bool { return x.Name == b.Name && x.Service == b.Service }) {
			s.baits = append(s.baits, b)
			s.size += 300
		}
		if b.Sure && b.Taken != "" {
			s.key("session " + b.Taken)
		}
	}
	if e.Kind == event.BaitTaken {
		s.key("session " + e.Session)
	}
	if x, ok := taken.Of(e); ok {
		x.Path, x.How, x.What, x.Mark = clip(x.Path), clip(x.How), clip(x.What), clip(x.Mark)
		s.hauls = hauled(s.hauls, []Haul{{x, strings.Clone(e.Session), e.Time.UTC()}}, maxHauls)
		s.size += len(x.Path) + 200
	}
	if e.Kind == event.Command && s.shaped < maxShapes {
		x, f := Shape(e.Command), fnv.New64a()
		_, _ = f.Write([]byte(x))
		s.shapes = s.shapes*1099511628211 ^ f.Sum64()
		s.shaped++
		s.shapeLen += len(x)
	}
	said := len(e.Command) + len(text(e, "script")) + len(text(e, "body"))
	if s.read += said; said > 0 && s.read > maxLooked { // it says the same all day, or wants to keep us busy
		h.level = max(h.level, levelOf(e, h.in, false))
		return
	}
	n := 0
	var what []string
	j.reader.did(e, j.Own, func(w, item string) {
		n++
		s.step(e.Time, w, item)
		if w == turnedOff || w == turnedOn || w == restarted {
			w += ": " + clip(item)
		}
		what = append(what, w)
	})
	at := placeOf(e)
	if as != "" && at != "" {
		s.step(e.Time, went, at)
	}
	s.stage(e, what, at, j.through(e), as)
	if n := len(s.said); e.Kind == event.AgentSaid {
		s.said = add(s.said, saidIn(e), 5)
		s.size += 600 * (len(s.said) - n)
	}
	h.level = max(h.level, levelOf(e, h.in, n > 0))
	signs(e, func(f Family) {
		if len(s.families) < 4 && !slices.Contains(s.families, f) {
			f.By = strings.Clone(f.By)
			s.families = append(s.families, f)
			s.size += 100
		}
	})
	s.leaves(e)
	j.calls(s, e)
}

// hauled adds what was taken to a list. Of one file, taken from one machine, the latest is told: it counts what was taken
// before. When there are too many, the keys and passwords stay, and after those what is largest.
func hauled(l, more []Haul, most int) []Haul {
	l = slices.Clone(l)
	for _, x := range more {
		if i := slices.IndexFunc(l, func(y Haul) bool {
			return y.Path == x.Path && y.Mark == x.Mark && slices.Equal(y.From[:min(1, len(y.From))], x.From[:min(1, len(x.From))])
		}); i < 0 {
			l = append(l, x)
		} else if !x.Last.Before(l[i].Last) {
			l[i] = x
		}
	}
	slices.SortStableFunc(l, func(a, b Haul) int {
		if a.Precious != b.Precious {
			return map[bool]int{true: -1, false: 1}[a.Precious]
		}
		return cmp.Compare(b.Sent, a.Sent)
	})
	return l[:min(len(l), most)]
}

func first(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func last(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// over is the service that an event came over, for people.
func over(e *event.Event) string {
	return "over " + cmp.Or(titles[e.Service], e.Service, "the network")
}

// titles are services whose names are written in another way.
var titles = map[string]string{"ssh": "SSH", "telnet": "Telnet", "mysql": "MySQL", "postgres": "PostgreSQL", "mssql": "SQL Server", "mongodb": "MongoDB", "redis": "Redis", "http": "the website", "https": "the website", "rdp": "Remote Desktop", "vnc": "VNC",
	"ftp": "FTP", "smb": "SMB", "winrm": "WinRM", "docker": "the Docker API", "elasticsearch": "Elasticsearch", "ollama": "Ollama", "vllm": "vLLM", "jupyter": "Jupyter", "kubernetes": "Kubernetes", "kube-apiserver": "Kubernetes", "kubelet": "the kubelet", "ray": "Ray", "openwebui": "Open WebUI", "litellm": "LiteLLM", "n8n": "n8n", "comfyui": "ComfyUI", "mlflow": "MLflow", "grafana": "Grafana", "prometheus": "Prometheus", "minio": "MinIO", "etcd": "etcd", "vault": "Vault", "registry": "the registry", "mcp": "MCP", "memcached": "Memcached", "clickhouse": "ClickHouse", "slurmrestd": "Slurm", "ldap": "LDAP", "smtp": "SMTP", "imap": "IMAP", "pop3": "POP3",
	"gitlab": "GitLab", "geth": "the Ethereum node", "bitcoind": "Bitcoin Core", "solana": "the Solana node", "monero-wallet-rpc": "the Monero wallet", "xmrig": "the console of the miner", "bmc": "the management controller", "ipmi": "IPMI", "eapi": "the switch", "x11": "the display", "http-proxy": "the web proxy", "socks5": "the SOCKS proxy", "proxied": "the servers behind the proxy"}

// entry says how somebody got in.
func entry(e *event.Event, tries int) string {
	s := over(e)
	if e.User != "" {
		s += " as " + event.Cut(e.User, 40)
	}
	switch {
	case e.Key != "":
		s += " with the key " + event.Cut(e.Key, 60)
	case e.Password != "":
		s += " with the password " + event.Cut(e.Password, 40)
	case text(e, "hash") != "" || text(e, "note") != "" || text(e, "response") != "":
		s += " with a password that could not be read"
	default:
		s += " without a password"
	}
	if tries == 1 {
		return s + ", at the first try"
	}
	return s + ", at try " + strconv.Itoa(tries)
}

// levelOf is what an event shows its visitor to have come to. told is whether a step was made of it.
func levelOf(e *event.Event, in, told bool) int {
	k := string(e.Kind)
	switch {
	case e.Kind == event.Login:
		return Tried
	case e.Kind.Weighty() && (strings.HasPrefix(k, "persistence.") || strings.HasPrefix(k, "malware.")), e.Kind == event.FileUpload, e.Kind == event.RansomNote, e.Kind == event.Theft, e.Kind == event.Mining && text(e, "pool") != "", e.Kind == mined, k == "script.run", k == "container.run", k == "slurm.job", k == "system.power", k == "process.kill", k == "kernel.module", k == "cloud.instances", e.Kind == event.LootSent && len(event.Strings(e.Data["baits"])) > 0:
		return Acted
	case e.Kind == event.Command && (in || told), k == "shell.script", e.Kind == event.BaitUsed,
		e.Kind == event.FileTaken && (in || e.Size >= 1<<20 || strings.HasPrefix(e.File, "database ")): // a forgotten file on a website is what everybody looks for
		return Entered
	}
	return Probed
}

// step adds what was done, or counts it if it was done before.
func (s *sitting) step(at time.Time, what, item string) {
	item = strings.TrimSpace(item)
	i := slices.IndexFunc(s.steps, func(x Step) bool { return x.What == what })
	if i < 0 {
		if len(s.steps) >= maxSteps {
			return
		}
		i = len(s.steps)
		s.steps = append(s.steps, Step{At: at, What: what})
		s.size += 100
	}
	x := &s.steps[i]
	x.N++
	x.At = first(x.At, at)
	if item == "" || slices.Contains(x.Items, event.Cut(item, maxItem)) {
		return
	}
	if len(x.Items) >= maxItems {
		x.More++
		return
	}
	item = clip(item)
	s.size += len(item) + 16
	x.Items = append(x.Items, item)
}

// key adds something by which the party of a sitting is known.
func (s *sitting) key(k string) {
	most := maxKeys
	if strings.HasPrefix(k, "file ") { // an archive with a thousand of them leaves room for the rest
		most /= 2
	}
	if len(s.keys) < most && !slices.Contains(s.keys, k) {
		s.keys = append(s.keys, k)
		s.size += len(k) + 16
	}
}

// leaves notes what an event leaves on the machine.
func (s *sitting) leaves(e *event.Event) {
	l := Left{}
	switch e.Kind {
	case "persistence.key":
		l = Left{Kind: "SSH key", What: strings.TrimSpace(e.Key + " " + text(e, "comment"))}
	case "persistence.account":
		switch text(e, "action") {
		case "chpasswd", "passwd":
			l = Left{Kind: "password", What: "of " + e.User}
		case "usermod", "gpasswd", "userdel", "groupadd":
		default:
			l = Left{Kind: "account", What: e.User + text(e, "name") + text(e, "user")}
		}
	case "persistence.service":
		l = Left{Kind: "service", What: cmp.Or(text(e, "unit"), e.File)}
	case "persistence.cron":
		l = Left{Kind: "cron", What: strings.Join(strings.Fields(cmp.Or(text(e, "added"), text(e, "content"), e.File)), " ")}
	case event.FileUpload, "persistence.file":
		if b := path.Base(e.File); b != "authorized_keys" {
			l = Left{Kind: "file", What: cmp.Or(e.File, text(e, "path")), SHA256: e.SHA256, Size: e.Size}
		}
	case "container.run", "slurm.job":
		if jobOf(e) {
			l = Left{Kind: "job", What: e.Command}
		} else if e.Kind == "container.run" && text(e, "tool") != "scancel" {
			l = Left{Kind: "container", What: cmp.Or(text(e, "image"), e.Command)}
		}
	case event.RansomNote:
		l = Left{Kind: "demand", What: text(e, "where")}
	}
	l.Machine = strings.Clone(event.Cut(e.Machine, 100))
	if l.What == "" || len(s.left) >= maxLeft || slices.ContainsFunc(s.left, func(x Left) bool {
		return x.Kind == l.Kind && x.Machine == l.Machine && x.What == event.Cut(l.What, maxItem)
	}) {
		return
	}
	l.What, l.SHA256 = clip(l.What), strings.Clone(l.SHA256)
	s.left = append(s.left, l)
	s.size += len(l.What) + len(l.SHA256) + len(l.Machine) + 80
}

// The kinds of address that only a story has.
const (
	Pool = "pool" // of miners
	Mail = "mail" // where to write to
)

var (
	pools = regexp.MustCompile(`(?i)\bstratum\d?\+(?:tcp|ssl|tls)://([\w.-]{3,120}:\d{1,5})|(?:^|\s)-(?:o|-url)[ =]([\w-][\w.-]{2,120}\.[a-z]{2,20}:\d{1,5})\b`)
	mails = regexp.MustCompile(`\b[\w.%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,5}[A-Za-z]{2,24}\b`)
)

// mayNamePool is a quick look at whether there is anything in a text for pools, which is slow.
func mayNamePool(t string) bool {
	if !strings.Contains(t, ":") {
		return false
	}
	t = strings.ToLower(t)
	return strings.Contains(t, "stratum") || strings.Contains(t, "-o ") || strings.Contains(t, "-o=") || strings.Contains(t, "--url")
}

// coders are hosts on which everybody has pages of their own, so that an address there does say whose it is.
var coders = []string{"raw.githubusercontent.com", "gist.githubusercontent.com", "codeload.github.com", "github.com", "gitlab.com", "bitbucket.org", "pastebin.com", "transfer.sh", "is.gd", "bit.ly", "tinyurl.com", "t.me"}

// calls notes where an event leads, and what its party is known by.
func (j *Journal) calls(s *sitting, e *event.Event) {
	home := func(kind, value string) {
		if len(s.home) < maxHome && !slices.Contains(s.home, Mark{kind, event.Cut(value, maxItem)}) {
			m := Mark{kind, clip(value)}
			s.home = append(s.home, m)
			s.size += len(m.Value) + 32
		}
	}
	marks(e, j.Own, func(m Mark) {
		switch m.Kind {
		case Key:
			s.key("key " + m.Value)
		case File:
			s.key("file " + m.Value)
		case Wallet, Drop:
			home(m.Kind, m.Value)
			s.key(m.Kind + " " + m.Value)
		case URL:
			h := hostOf(m.Value)
			if common(h) && !slices.Contains(coders, h) && (!strings.HasPrefix(h, "s3.") || strings.Count(strings.TrimRight(m.Value, "/"), "/") < 4) {
				return
			}
			s.key("url " + m.Value)
			if u := strings.TrimRight(m.Value, "/"); strings.Count(u, "/") > 2 { // without a path the host says it all
				home(m.Kind, m.Value)
			}
		case Host:
			home(m.Kind, m.Value)
			s.key("host " + m.Value)
		}
	})
	if e.Kind == event.Prompt || e.Kind == event.Login {
		return
	}
	if p := text(e, "pool"); e.Kind == event.Mining && p != "" {
		home(Pool, p)
		if h := hostOf("tcp://" + p); !pool.Operated(h) {
			s.key("host " + h)
		}
	}
	for _, u := range event.Strings(e.Data["urls"])[:min(len(event.Strings(e.Data["urls"])), perEvent)] { // of a script: it may ask many that are everybody's
		if h := hostOf(u); h != "" && !j.Own(h) && !unnamed(h) && !common(h) {
			home(Host, h)
		}
	}
	if e.Kind == mined { // many have the same pool, so that ties nobody to another
		for _, s := range append([]string{text(e, "pool")}, event.Strings(e.Data["more_pools"])...) {
			if p, _, _ := strings.Cut(strings.ToLower(s), " "); p != "" {
				home(Pool, p)
			}
		}
	}
	for _, t := range []string{e.Command, text(e, "script"), text(e, "text"), text(e, "added"), text(e, "exec")} {
		t = t[:min(len(t), maxLook)]
		if mayNamePool(t) {
			for _, m := range pools.FindAllStringSubmatch(t, 4) {
				p := strings.ToLower(m[1] + m[2])
				home(Pool, p)
				s.key("host " + strings.Split(p, ":")[0])
			}
		}
		if !strings.Contains(t, "@") {
			continue
		}
		for _, l := range strings.Split(t, "\n") {
			if strings.Contains(l, "ssh-") { // the name at the end of a key is no address
				continue
			}
			for _, m := range mails.FindAllString(l, 4) {
				if user, host, _ := strings.Cut(strings.ToLower(m), "@"); user != "git" && !j.Own(host) && (e.Kind == event.RansomNote || strings.Contains(host, "mail") || strings.Contains(l, "mail")) {
					home(Mail, strings.ToLower(m))
					s.key("mail " + strings.ToLower(m))
				}
			}
		}
	}
	if e.Kind == event.RansomNote {
		t := text(e, "text")
		t = t[:min(len(t), maxLook)]
		for _, w := range wallets(t) {
			home(Wallet, w)
			s.key("wallet " + w)
		}
		for _, u := range address.FindAllString(t, 4) {
			home(URL, u)
			s.key("url " + u)
		}
	}
}

// shipped are clients that come with every system. That two have the same one says nothing about whether they are one.
var shipped = regexp.MustCompile(`^(?:HASSH \w* OpenSSH_|JA4 |Mozilla/|curl/|Wget/|python-|Go-http-client/|SSH-2\.0-(?:OpenSSH_|PuTTY_))`)

// known is what the party of a sitting is looked up by. What is not among s.keys changes as the sitting goes on.
func (s *sitting) known() (keys []string) {
	keys = slices.Clone(s.keys)
	if s.shapeLen >= 60 || s.shaped >= 4 && s.shapeLen >= 40 {
		keys = append(keys, "script "+strconv.FormatUint(s.shapes, 16))
	}
	var what []string
	for _, x := range s.steps {
		if x.What != kindSteps[event.BaitTaken] && x.What != readPapers && x.What != kindSteps[event.BaitUsed] {
			what = append(what, x.What)
		}
	}
	if len(what) > 2 || len(keys) == 0 && len(what) > 0 { // the same things with the same client
		var items []string
		switch {
		case shipped.MatchString(s.client): // then it has to be the very same things
			for _, x := range s.steps {
				items = append(items, x.Items...)
			}
			slices.Sort(items)
			items = append(items, strconv.FormatUint(s.shapes, 16))
		case len(what) < 3:
			items = slices.Sorted(slices.Values(s.steps[0].Items))
		}
		slices.Sort(what) // several connections at once do them in any order
		return append(keys, "kit "+digest(s.client, strings.Join(what, "\n"), strings.Join(items, "\n")))
	}
	if len(keys) > 0 {
		return keys
	}
	service := ""
	if len(s.services) > 0 {
		service = s.services[0]
	}
	return []string{"client " + service + " " + s.client}
}

// richer reports whether a tells more than b.
func richer(a, b *sitting) bool {
	if b == nil || a.hit.level != b.hit.level {
		return b == nil || a.hit.level > b.hit.level
	}
	return len(a.steps)+len(a.left) > len(b.steps)+len(b.left)
}

// fold puts a sitting into its party, or brings the party up to date with it. It may be called again as the sitting goes on.
func (j *Journal) fold(s *sitting) {
	keys := s.known()
	p := s.party.root()
	if p != nil && !slices.Equal(keys, s.as) { // it has gone on since
		if s.weak {
			j.withdraw(p, s)
			p = nil
		} else {
			j.release(p, s.loose, keys)
		}
		s.loose = nil
	}
	joined := p != nil
	for _, k := range keys {
		q := j.owner[k].root()
		switch {
		case q == nil || q == p:
		case p == nil:
			p = q
		case strings.HasPrefix(k, "session ") && (len(q.nets) >= settled || len(p.nets) >= settled): // everybody may have been shown it
		case len(q.nets) >= settled && len(p.nets) >= settled: // nobody can make one of two that are known apart
		case len(q.nets) > len(p.nets):
			j.merge(q, p)
			p = q
		default:
			j.merge(p, q)
		}
	}
	for _, q := range j.tied(s) {
		switch {
		case q == p || len(q.nets) >= settled && p != nil && len(p.nets) >= settled:
		case p == nil:
			p = q
		case len(q.nets) > len(p.nets):
			j.merge(q, p)
			p = q
		default:
			j.merge(p, q)
		}
	}
	if p == nil {
		p = &party{id: digest(keys[0])[:8], nets: map[netip.Prefix]bool{}, first: s.hit.start}
		j.parties[p] = true
	}
	if !joined {
		p.add(s.hit)
	}
	s.party, s.as, s.weak = p, keys, len(s.keys) == 0
	for i, k := range keys {
		if j.owner[k] == nil && len(p.keys) < maxOwned {
			j.owner[k] = p
			p.keys = append(p.keys, k)
			if i >= len(s.keys) {
				s.loose = append(s.loose, k)
			}
		}
	}
	p.first, p.last, p.level = first(p.first, s.hit.start), last(p.last, s.hit.end), max(p.level, s.hit.level)
	if len(p.nets) < maxNets {
		p.nets[s.from] = true
	}
	p.show(s)
	p.take(s.left, s.home, s.families, s.baits, s.tags)
	p.hauls = hauled(p.hauls, s.hauls, 2*maxHauls)
	p.said = union(p.said, s.said, 8)
	p.tidy()
	j.weigh(p)
}

// show makes s the sitting that a party is described by, if it did more than the one so far.
func (p *party) show(s *sitting) {
	switch {
	case s == nil || s == p.best:
	case richer(s, p.best):
		p.best, p.second = s, p.best
	case p.second == nil:
		p.second = s
	}
}

// release lets go of what a party was known by for a while, unless it still is.
func (j *Journal) release(p *party, loose, keys []string) {
	for _, k := range loose {
		if i := slices.Index(p.keys, k); i >= 0 && j.owner[k] == p && !slices.Contains(keys, k) {
			delete(j.owner, k)
			p.keys = slices.Delete(p.keys, i, i+1)
		}
	}
}

// withdraw takes a sitting out of a party that it was in only for what it had done until then.
func (j *Journal) withdraw(p *party, s *sitting) {
	p.hits = slices.DeleteFunc(p.hits, func(h *hit) bool { return h == s.hit })
	if len(p.hits) == 0 && p.more == 0 {
		j.drop(p)
		return
	}
	if p.best == s {
		p.best, p.second = p.second, nil
	}
	if p.second == s {
		p.second = nil
	}
	p.level = 0
	for _, h := range p.hits {
		p.level = max(p.level, h.level)
	}
	if !slices.ContainsFunc(p.hits, func(h *hit) bool { return source.Of(h.from) == s.from }) {
		delete(p.nets, s.from)
	}
	j.weigh(p)
}

func (p *party) root() *party {
	for p != nil && p.into != nil {
		p = p.into
	}
	return p
}

func (p *party) add(h *hit) {
	if len(p.hits) >= maxHits {
		p.tries += p.hits[0].tries
		p.hits = p.hits[1:]
		p.more++
	}
	p.hits = append(p.hits, h)
}

func (p *party) take(left []Left, home []Mark, f []Family, b []Bait, tags []string) {
	p.left, p.home = union(p.left, left, 2*maxLeft), union(p.home, home, 2*maxHome)
	p.families, p.baits, p.tags = union(p.families, f, 6), union(p.baits, b, 20), union(p.tags, tags, 12)
}

func union[T comparable](l, more []T, most int) []T {
	for _, x := range more {
		if len(l) >= most {
			break
		}
		if !slices.Contains(l, x) {
			l = append(l, x)
		}
	}
	return l
}

// merge makes b a part of a.
func (j *Journal) merge(a, b *party) {
	b.into = a
	for _, h := range b.hits {
		a.add(h)
	}
	a.more, a.tries, a.first = a.more+b.more, a.tries+b.tries, first(a.first, b.first)
	for n := range b.nets {
		if len(a.nets) < maxNets {
			a.nets[n] = true
		}
	}
	for _, k := range b.keys {
		switch {
		case j.owner[k] != b:
		case len(a.keys) < maxOwned:
			j.owner[k] = a
			a.keys = append(a.keys, k)
		default:
			delete(j.owner, k)
		}
	}
	a.show(b.best)
	a.last, a.level = last(a.last, b.last), max(a.level, b.level)
	a.take(b.left, b.home, b.families, b.baits, b.tags)
	a.hauls = hauled(a.hauls, b.hauls, 2*maxHauls)
	a.said = union(a.said, b.said, 8)
	a.tidy()
	delete(j.parties, b)
	j.weight -= b.size
	*b = party{into: a} // somebody may still point to it
	j.weigh(a)
}

// weigh counts what a party holds, and makes room when that is too much for all of them.
func (j *Journal) weigh(p *party) {
	n := 500 + 80*len(p.hits) + 48*len(p.nets)
	for _, s := range []*sitting{p.best, p.second} {
		if s != nil {
			n += s.size
		}
	}
	for _, k := range p.keys {
		n += 2*len(k) + 64
	}
	for _, h := range p.hits {
		n += 360 * len(h.stages)
	}
	n += 600 * len(p.said)
	n += 200*len(p.left) + 100*len(p.home) + 300*len(p.baits) + 300*len(p.hauls)
	j.weight += n - p.size
	p.size = n
	if j.weight <= maxTold && len(j.parties) <= maxParties {
		return
	}
	l, crowd := make([]*party, 0, len(j.parties)), map[netip.Prefix]int{}
	for x := range j.parties {
		if x != p {
			l = append(l, x)
			crowd[x.wide()]++
		}
	}
	crowded := func(p *party) int { // one with a great many IPv6 addresses is not to push out everybody else
		if crowd[p.wide()] > maxParties/20 {
			return 0
		}
		return 1
	}
	slices.SortFunc(l, func(a, b *party) int {
		return cmp.Or(crowded(a)-crowded(b), a.level-b.level, a.last.Compare(b.last))
	})
	for _, x := range l[:min(len(l), len(l)/4+1)] { // those that did least, and of them the oldest
		j.drop(x)
		j.dropped++
	}
}

// wide is the network of the latest visit of a party.
func (p *party) wide() netip.Prefix {
	if len(p.hits) == 0 {
		return netip.Prefix{}
	}
	return source.Wide(p.hits[len(p.hits)-1].from)
}

func (j *Journal) drop(p *party) {
	for _, k := range p.keys {
		if j.owner[k] == p {
			delete(j.owner, k)
		}
	}
	delete(j.parties, p)
	j.weight -= p.size
	for _, s := range j.open {
		if s.party.root() == p {
			s.party = nil
		}
	}
}

// leave ends a sitting.
func (j *Journal) leave(s *sitting) {
	delete(j.open, s.from)
	j.held -= s.size
	j.fold(s)
}

// sittings are those that are under way in the order in which they began, so that the same log makes the same story.
func (j *Journal) sittings() []*sitting {
	l := slices.Collect(maps.Values(j.open))
	slices.SortFunc(l, func(a, b *sitting) int {
		return cmp.Or(a.hit.start.Compare(b.hit.start), a.from.Addr().Compare(b.from.Addr()))
	})
	return l
}

// sweep ends the sittings whose visitors have gone.
func (j *Journal) sweep(now time.Time) {
	j.swept = now
	for _, s := range j.sittings() {
		if now.Sub(s.hit.end) > visitGap {
			j.leave(s)
		}
	}
}

// shed ends a quarter of the sittings, those that were quiet for longest.
func (j *Journal) shed() {
	l := j.sittings()
	slices.SortStableFunc(l, func(a, b *sitting) int { return a.hit.end.Compare(b.hit.end) })
	for _, s := range l[:len(l)/4+1] {
		j.leave(s)
	}
}

// Take adds what another Journal has written down, such as one that has read the log of the time before a restart.
func (j *Journal) Take(o *Journal) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, s := range o.sittings() {
		o.leave(s)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	for p := range o.parties {
		var same *party
		for _, k := range p.keys {
			if q := j.owner[k].root(); q == nil {
				j.owner[k] = p
			} else if q != p && same == nil {
				same = q
			}
		}
		j.parties[p] = true
		j.weight += p.size
		if same != nil {
			j.merge(same, p)
		} else {
			j.weigh(p)
		}
	}
	j.dropped += o.dropped
}

// Forget lets go of parties that were last here before a time.
func (j *Journal) Forget(before time.Time) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for p := range j.parties {
		if p.last.Before(before) {
			j.drop(p)
		}
	}
}
