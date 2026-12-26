package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	known "github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/pool"
)

// Mark is something a visitor brought along that says whose work he is.
type Mark struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// The kinds of mark, from the one that says most. The first seven join sessions into a campaign; the others are only
// counted as seen before or not.
const (
	Key     = "key"     // the fingerprint of an SSH key they planted or came with
	Wallet  = "wallet"  // where the money goes
	Drop    = "drop"    // where they have things sent, be it only word that a command ran: a bot, a webhook, a mailbox
	File    = "file"    // SHA-256 of something they left or ran
	URL     = "url"     // where they fetch from
	Host    = "host"    // the server in that, or one that a command connects to
	Script  = "script"  // the hash of the shapes of all commands of a session
	Target  = "target"  // where a tunnel should have gone
	Command = "command" // by its shape
	Path    = "path"    // on a web server, by its shape
	Agent   = "agent"   // what a web client calls itself
	Client  = "client"  // what any other client does
)

// Kinds are all of them in that order.
var Kinds = []string{Key, Wallet, Drop, File, URL, Host, Script, Target, Command, Path, Agent, Client}

func joins(kind string) bool {
	switch kind {
	case Key, Wallet, Drop, File, URL, Host, Script:
		return true
	}
	return false
}

const (
	maxValue = 400     // bytes in a mark
	maxLook  = 8 << 10 // of a text that is looked through for addresses and wallets
	perEvent = 16      // marks of one event
	dull     = 32      // bytes that a file needs to be worth joining by: "test" is in everybody's
)

var (
	address = regexp.MustCompile(`(?i)\b(?:https?|ftp|tftp)://[^\s"'<>|;&()\\` + "`" + `\x00-\x20]{3,300}`)
	reverse = regexp.MustCompile(`/dev/(?:tcp|udp)/([A-Za-z0-9.-]{3,253})/[0-9]{1,5}`)
)

// everybodys are servers whose addresses say nothing about who asks for them: most who break in fetch from these.
var everybodys = strings.Fields("github.com raw.githubusercontent.com objects.githubusercontent.com codeload.github.com gitlab.com bitbucket.org gist.githubusercontent.com " +
	"pastebin.com transfer.sh huggingface.co ipinfo.io ifconfig.me ifconfig.co icanhazip.com api.ipify.org ipify.org ip-api.com checkip.amazonaws.com ident.me ipecho.net myip.ipip.net " +
	"google.com www.google.com bing.com cloudflare.com 1.1.1.1 8.8.8.8 example.com " +
	"get.docker.com download.docker.com pypi.org files.pythonhosted.org registry.npmjs.org deb.debian.org archive.ubuntu.com security.ubuntu.com ollama.com astral.sh sh.rustup.rs bootstrap.pypa.io " +
	"repo.anaconda.com nodejs.org deb.nodesource.com dl.google.com storage.googleapis.com download.pytorch.org developer.download.nvidia.com mirrors.aliyun.com speedtest.net www.speedtest.net " +
	"api.mainnet-beta.solana.com solana-rpc.publicnode.com api.devnet.solana.com cloudflare-eth.com mainnet.infura.io api.telegram.org discord.com api.github.com is.gd bit.ly tinyurl.com " +
	"bun.sh bun.com releases.astral.sh claude.ai downloads.claude.ai tailscale.com pkgs.tailscale.com static.rust-lang.org")

// clouds are the addresses that a cloud answers all its customers at. A bucket has a name of its own before them.
var clouds = regexp.MustCompile(`^(?:s3|sts|iam|ec2|eks|ecs|ecr|kms|ssm|lambda|bedrock|bedrock-runtime|secretsmanager|dynamodb|sqs|sns|organizations)(?:\.dualstack)?(?:\.[a-z]{2}(?:-[a-z]+)+-\d)?\.amazonaws\.com(?:\.cn)?$|` +
	`^(?:login\.microsoftonline|management\.azure|graph\.microsoft|oauth2\.googleapis|www\.googleapis|cloudresourcemanager\.googleapis|compute\.googleapis)\.com$`)

func common(host string) bool {
	if clouds.MatchString(host) {
		return true
	}
	return slices.Contains(everybodys, host) || known.Listed(host)
}

// OwnWallet is what an address of a wallet of the machine ends in when own is asked about it. Every visitor finds those
// here, so they do not tell one from another.
const OwnWallet = ".wallet"

// marks calls add with each mark of an event. own reports what belongs to this machine itself.
func marks(e *event.Event, own func(host string) bool, add func(Mark)) {
	n := 0
	put := func(kind, value string) {
		if value = event.Cut(strings.TrimSpace(value), maxValue); value != "" && n < perEvent {
			n++
			add(Mark{kind, value})
		}
	}
	where := func(raw string) {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if own(host) || unnamed(host) {
			return
		}
		put(URL, raw)
		if !common(host) {
			put(Host, host)
		}
	}
	// What a node is asked about is anybody's: where the coins should go has an event of its own.
	asked := slices.Contains(e.Tags, "wallet-rpc")
	mine := func(wallet string) bool { return asked || own(strings.ToLower(wallet)+OwnWallet) }
	look := func(s string) {
		s = s[:min(len(s), maxLook)]
		if strings.Contains(s, "://") {
			for _, m := range address.FindAllString(s, perEvent) {
				where(strings.TrimRight(m, ".,:]}"))
			}
		}
		if strings.Contains(s, "/dev/") {
			for _, m := range reverse.FindAllStringSubmatch(s, perEvent) {
				if h := strings.ToLower(m[1]); !own(h) && !common(h) {
					put(Host, h)
				}
			}
		}
		for _, w := range wallets(s) {
			if mine(w) {
				continue
			}
			put(Wallet, w)
		}
	}
	if e.Key != "" && !own(e.Key+OwnKey) && (e.Kind == event.Login || e.Kind == "persistence.key") {
		put(Key, e.Key)
	}
	switch e.Kind {
	case event.Prompt, event.Login, event.ConnOpen, event.ConnClose, event.DNSQuery:
	case event.HTTPRequest, "http.attack":
		look(e.Path)
		if s, ok := e.Data["body"].(string); ok {
			look(s)
		}
	case event.Theft:
		if to, _ := e.Data["to"].(string); to != "" && !own(strings.ToLower(to)+OwnWallet) {
			put(Wallet, to)
		}
	case event.Mining: // a name that somebody signed up under may be anybody's
		if w := text(e, "wallet"); (len(w) >= 25 || pool.CoinOfWallet(w).Ticker != "") && !mine(w) {
			put(Wallet, w)
		}
	case mined: // its configuration is not in the command line, and what it works for may be no address that has a known shape
		if w := text(e, "wallet"); len(w) >= leastWallet && !mine(w) {
			put(Wallet, w)
		}
		look(e.Command)
	default: // a command, a script, a job, the lines they added to a crontab, what a port without a protocol was sent
		look(e.Command)
		for _, k := range []string{"added", "raw"} {
			if s, ok := e.Data[k].(string); ok {
				look(s)
			}
		}
	}
	if e.Kind == event.LootSent || e.Kind == event.CheckIn {
		if s := text(e, "place"); s != "" {
			put(Drop, s)
		} else {
			where(e.URL)
		}
		return // what was sent is ours, and two who stole the same are not one
	}
	if e.URL != "" {
		where(e.URL)
	}
	if e.Kind == event.FileSent {
		return
	}
	if len(e.SHA256) == 64 && e.Size != 0 && e.Size < dull {
		return // with no size known it is taken for a real one
	}
	if e.Kind == event.Download && common(hostOf(e.URL)) { // a page, or a release, that anybody gets there
		return
	}
	if len(e.SHA256) == 64 && e.SHA256 != nothing {
		put(File, e.SHA256)
	}
}

// mined is a miner of theirs that was started, and leastWallet how long what it works for must be to be more than a name.
const (
	mined       event.Kind = "miner.start"
	leastWallet int        = 26
)

// nothing is the hash of an empty file.
const nothing = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// sights calls add with what is only worth knowing when nobody has shown it before. within says that a program of ours
// was the client.
func sights(e *event.Event, within bool, add func(Mark, string)) {
	switch e.Kind {
	case event.Command:
		add(Mark{Command, Shape(e.Command)}, e.Command)
	case event.HTTPRequest:
		p, _, _ := strings.Cut(e.Path, "?")
		add(Mark{Path, Shape(p)}, e.Path)
		if !within {
			add(Mark{Agent, e.UserAgent}, e.UserAgent)
		}
	case event.Forward:
		if s, ok := e.Data["target"].(string); ok && !byAgent(e) {
			add(Mark{Target, s}, s)
		}
	}
	if !within {
		add(Mark{Client, e.Client}, e.Client)
	}
}

// Wallets have shapes of their own, and most a checksum too, so that no hash or token is taken for one.
var (
	monero = regexp.MustCompile(`^[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?:[1-9A-HJ-NP-Za-km-z]{11})?$`)
	named  = regexp.MustCompile(`^(?:(?:bc1|ltc1)[02-9ac-hj-np-z]{25,87}|kaspa:[02-9ac-hj-np-z]{61,63}|dero1[02-9ac-hj-np-z]{50,120}|0x[0-9a-fA-F]{40})$`)
	base58 = regexp.MustCompile(`^[1-9A-HJ-NP-Za-km-z]{25,36}$`)
)

// wallets finds them in a text. All are whole words, and long: only those are looked at, for the expressions are slow and
// every command that anybody ever gave comes by here when the honeypot starts.
func wallets(s string) []string {
	var of [3][]string
	put := func(kind, most int, re *regexp.Regexp, w string) {
		if len(of[kind]) < most && re.MatchString(w) {
			of[kind] = append(of[kind], w)
		}
	}
	for i := 0; i < len(s); i++ {
		at := i
		for i < len(s) && wordly(s[i]) {
			i++
		}
		w := s[at:i]
		switch n := len(w); {
		case n < 25 || n > 125:
			continue
		case n == 95 || n == 106:
			put(0, 4, monero, w)
		case n >= 61 && n <= 63 && strings.HasSuffix(s[:at], "kaspa:") && (at == 6 || !wordly(s[at-7])):
			w = s[at-6 : i]
		}
		put(1, 4, named, w)
		if len(w) <= 36 {
			put(2, 32, base58, w)
		}
	}
	return append(append(of[0], of[1]...), slices.DeleteFunc(of[2], func(w string) bool { return !checked(w) })...)
}

// wordly is what \w is in an expression.
func wordly(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

// checked reports whether a text is an address of Bitcoin or one of the coins made from it: 25 bytes in base 58, of which
// the first names the coin and the last four are a checksum.
func checked(s string) bool {
	const digits = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	var b [25]byte
	for i := range len(s) {
		c := strings.IndexByte(digits, s[i])
		if c < 0 {
			return false
		}
		for j := len(b) - 1; j >= 0; j-- {
			c += 58 * int(b[j])
			b[j] = byte(c)
			c >>= 8
		}
		if c != 0 {
			return false
		}
	}
	switch b[0] {
	case 0, 5, 0x30, 0x32, 0x1e, 0x41, 0x3c: // Bitcoin, Litecoin, Dogecoin, Tron, Ravencoin
	default:
		return false
	}
	a := sha256.Sum256(b[:21])
	a = sha256.Sum256(a[:])
	return string(a[:4]) == string(b[21:])
}

// Local reports whether a host is one that no stranger runs: a name without a dot, or an address that only means
// something inside a network.
func Local(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		return !a.IsGlobalUnicast() || a.IsPrivate()
	}
	return !strings.Contains(host, ".") || slices.Contains(inside, host[strings.LastIndexByte(host, '.')+1:])
}

// unnamed reports whether a host in a command is still to be filled in by the shell or a script: "git.$D". Which it is, the
// command does not say.
func unnamed(host string) bool { return strings.ContainsAny(host, "$`{}*") }

// inside are the endings that nobody can register, which networks use for themselves. The name of a pretend site has one.
var inside = strings.Fields("local localhost internal lan corp intra private intranet localdomain home arpa")

func digest(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}
