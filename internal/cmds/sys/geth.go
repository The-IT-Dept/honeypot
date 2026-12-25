package sys

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

const gethUsage = `NAME:
   geth - the go-ethereum command line interface

USAGE:
   geth [global options] command [command options] [arguments...]

COMMANDS: account, attach, console, db, dump, init, js, license, version, wallet
`

func gethVersion(p *shell.Proc) (v, commit, date, goes string) {
	r := p.Deps.Machine.Story.Release("geth")
	b := story.GethBuilds[r.Version]
	return r.Version, r.Commit, b[1], b[0]
}

func geth(ctx context.Context, p *shell.Proc) int {
	// Go's flags have one dash or two, and mean the same.
	args := slices.Clone(p.Args)
	for i, a := range args {
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 2 {
			args[i] = "-" + a
		}
	}
	o, bad := getopt("datadir: exec: jspath: preload: keystore: password: lightkdf mainnet holesky sepolia hoodi verbosity: v,version h,help http http.addr: http.port: http.api: ws unlock: allow-insecure-unlock syncmode: networkid: H,header:", args)
	v, commit, date, goes := gethVersion(p)
	dir := o.get("datadir", homeDir(p)+"/.ethereum")
	switch {
	case bad != "":
		put(p, "Incorrect Usage: flag provided but not defined: -"+strings.TrimLeft(clip(bad, 100), "-")+"\n\n"+usage(p, gethUsage))
		warn(p, "flag provided but not defined: -%s", strings.TrimLeft(clip(bad, 100), "-"))
		return 1
	case o.has("v"):
		say(p, "geth version %s-stable-%s\n", v, clip(commit, 8))
		return 0
	case o.has("h") || len(o.args) > 0 && o.args[0] == "help":
		put(p, usage(p, gethUsage))
		return 0
	case len(o.args) == 0:
		warn(p, "Fatal: Failed to create the protocol stack: datadir already used by another process")
		return 1
	}
	switch o.args[0] {
	case "version":
		say(p, "Geth\nVersion: %s-stable\nGit Commit: %s\nGit Commit Date: %s\nArchitecture: amd64\nGo Version: %s\nOperating System: linux\nGOPATH=\nGOROOT=\n", v, commit, date, goes)
	case "license":
		put(p, "Geth is free software under the GNU General Public License, version 3 or later.\n")
	case "account":
		return gethAccount(p, o, dir)
	case "attach":
		return gethAttach(ctx, p, o, dir)
	case "console":
		warn(p, "Fatal: Failed to create the protocol stack: datadir already used by another process")
		return 1
	default:
		warn(p, "invalid command: %q", clip(o.args[0], 100))
		return 1
	}
	return 0
}

func gethAccount(p *shell.Proc, o *opts, dir string) int {
	store := p.Path(o.get("keystore", dir+"/keystore"))
	verb := ""
	if len(o.args) > 1 {
		verb = o.args[1]
	}
	password := func() (string, bool) {
		if f := o.get("password", ""); f != "" {
			b, err := p.FS.ReadFile(p.Path(f))
			if err != nil {
				warn(p, "Fatal: Failed to read password file: open %s: no such file or directory", f)
				return "", false
			}
			line, _, _ := strings.Cut(string(b[:min(len(b), 1024)]), "\n")
			return strings.TrimRight(line, "\r"), true
		}
		a := askPassword(p, "Password: ")
		if askPassword(p, "Repeat password: ") != a {
			warn(p, "Fatal: Passwords do not match")
			return "", false
		}
		return a, true
	}
	write := func(k coin.Key, pw string) (string, bool) {
		noise := make([]byte, 64)
		_, _ = rand.Read(noise)
		file := store + "/" + coin.KeystoreName(k.Address(), p.Now())
		_ = ownFS(p).MkdirAll(store, 0o700)
		if err := ownFS(p).WriteFile(file, coin.Keystore(k, pw, noise), 0o600); err != nil {
			warn(p, "Fatal: Failed to create account: open %s: permission denied", file)
			return "", false
		}
		return file, true
	}
	switch verb {
	case "list":
		l, _ := p.FS.ReadDir(store)
		n := 0
		for _, f := range l {
			if at := strings.LastIndex(f.Name, "--"); at > 0 && len(f.Name)-at == 42 && n < 1000 {
				say(p, "Account #%d: {%s} keystore://%s\n", n, f.Name[at+2:], store+"/"+f.Name)
				n++
			}
		}
	case "new":
		if !o.has("password") {
			put(p, "Your new account is locked with a password. Please give a password. Do not forget this password.\n")
		}
		pw, ok := password()
		if !ok {
			return 1
		}
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		k, _ := coin.NewKey(b)
		file, ok := write(k, pw)
		if !ok {
			return 1
		}
		say(p, "\nYour new key was generated\n\nPublic address of the key:   %s\nPath of the secret key file: %s\n\n- You can share your public address with anyone. Others need it to interact with you.\n- You must NEVER share the secret key with anyone! The key controls access to your funds!\n- You must BACKUP your key file! Without the key, it's impossible to access account funds!\n- You must REMEMBER your password! Without the password, it's impossible to decrypt the key!\n\n", k.Address(), file)
	case "import":
		if len(o.args) < 3 {
			warn(p, "Fatal: keyfile must be given as the only argument")
			return 1
		}
		b, err := p.FS.ReadFile(p.Path(o.args[2]))
		raw, _ := hex.DecodeString(strings.TrimSpace(string(b[:min(len(b), 256)])))
		k, ok := coin.Key{}, false
		if err == nil && len(raw) == 32 {
			k, ok = coin.NewKey(raw)
		}
		if !ok {
			warn(p, "Fatal: Failed to load the private key: %s", pick(err != nil, "open "+clip(o.args[2], 200)+": no such file or directory", "invalid length, need 256 bits"))
			return 1
		}
		pw, ok := password()
		if ok {
			_, ok = write(k, pw)
		}
		if !ok {
			return 1
		}
		say(p, "Address: {%x}\n", [20]byte(k.Address()))
	default:
		put(p, usage(p, "NAME:\n   geth account - Manage accounts\n\nUSAGE:\n   geth account command [command options]\n\nCOMMANDS: import, list, new, update\n"))
	}
	return 0
}

func gethAttach(ctx context.Context, p *shell.Proc, o *opts, dir string) int {
	at := p.Path(dir) + "/geth.ipc"
	if len(o.args) > 1 {
		at = o.args[1]
	}
	c := &console{p: p, vars: map[string]any{}}
	switch {
	case strings.HasPrefix(at, "http://"), strings.HasPrefix(at, "https://"):
		c.node.base = at
	case strings.HasPrefix(at, "ws://"):
		c.node.base = "http://" + at[len("ws://"):]
	default: // a socket of this machine, behind which is the same node as behind its port
		at = p.Path(at)
		if _, err := p.FS.Stat(at); err != nil {
			warn(p, "Fatal: Unable to attach to remote geth: dial unix %s: connect: %s", at, pick(strings.Contains(err.Error(), "permission"), "permission denied", "no such file or directory"))
			return 1
		}
		if at != world.WalletsOf(p.Deps.Machine).Chain+"/geth.ipc" || !root(p) && p.User.Name != "geth" {
			warn(p, "Fatal: Unable to attach to remote geth: dial unix %s: connect: %s", at, pick(root(p), "connection refused", "permission denied"))
			return 1
		}
		c.node.base = "http://127.0.0.1:" + strconv.Itoa(portServed(p, "geth", 8545))
	}
	c.node.lines = []string{"User-Agent: Go-http-client/1.1"}
	mods, bad, _, where, e := c.node.call(ctx, p, "", "rpc_modules", []any{})
	if e != fine {
		s := "dial tcp " + where + ": connect: " + strings.ToLower(e.String())
		if e == noName {
			s = "dial tcp: lookup " + where[:strings.LastIndexByte(where+":", ':')] + ": no such host"
		}
		warn(p, "Fatal: Failed to start the JavaScript console: Post %q: %s", clip(at, 300), s)
		return 1
	}
	if bad != nil || mods == nil {
		warn(p, "Fatal: Failed to start the JavaScript console: api modules: %s", pick(bad != nil, "the method rpc_modules does not exist/is not available", "invalid character '<' looking for beginning of value"))
		return 1
	}
	if x := o.get("exec", ""); x != "" {
		out, bad := c.run(ctx, x)
		if bad != "" {
			warn(p, "%s", bad)
			return 1
		}
		put(p, out+"\n")
		return 0
	}
	c.banner(ctx, mods)
	return c.talk(ctx)
}

// portServed is the lowest port of this machine behind which a service answers, or usual.
func portServed(p *shell.Proc, service string, usual int) int {
	l, _ := svc.Listening(p.Deps.Bus)
	n := 0
	for port, s := range l {
		if s == service && (n == 0 || int(port) < n) {
			n = int(port)
		}
	}
	return pick(n == 0, usual, n)
}

func (c *console) banner(ctx context.Context, mods json.RawMessage) {
	put(c.p, "Welcome to the Geth JavaScript console!\n\n")
	if s, _ := c.run(ctx, "web3.version.node"); s != "" {
		put(c.p, "instance: "+strings.Trim(s, `"`)+"\n")
	}
	if b, ok := c.ask(ctx, "eth_getBlockByNumber", []any{"latest", false}).(*jsObject); ok {
		n, _ := b.at("number").(*jsNumber)
		t, _ := b.at("timestamp").(*jsNumber)
		if n != nil && t != nil {
			say(c.p, "at block: %s (%s)\n", n, t.time().Format("Mon Jan 02 2006 15:04:05 GMT-0700 (MST)"))
		}
	}
	if s, ok := c.ask(ctx, "admin_datadir", nil).(string); ok {
		put(c.p, " datadir: "+s+"\n")
	}
	m := map[string]string{}
	_ = json.Unmarshal(mods, &m)
	l := make([]string, 0, len(m))
	for k, v := range m {
		l = append(l, k+":"+v)
	}
	slices.Sort(l)
	put(c.p, " modules: "+clip(strings.Join(l, " "), 1000)+"\n\nTo exit, press ctrl-d or type exit\n")
}

// talk reads lines until the visitor leaves.
func (c *console) talk(ctx context.Context) int {
	tty := c.p.IsTTY(0)
	var text string
	for n := 0; n < 2000 && ctx.Err() == nil; n++ {
		if !put(c.p, pick(text == "", "> ", strings.Repeat("..", max(1, min(unclosed(text), 20)))+" ")) {
			return 1
		}
		line, err := c.p.ReadLine()
		if !tty || err != nil {
			put(c.p, "\n")
		}
		if err != nil {
			return 0
		}
		line = strings.TrimRight(line, "\r\n")
		if text == "" && strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), ";")) == "exit" {
			return 0
		}
		if text += line + "\n"; unclosed(text) > 0 && len(text) < maxScript {
			continue
		}
		s := strings.TrimSpace(text)
		if text = ""; s == "" {
			continue
		}
		record(c.p, event.Event{Kind: event.Command, Command: clip(s, 4096), Data: map[string]any{"in": "geth console"}})
		out, bad := c.run(ctx, s)
		put(c.p, pick(bad != "", bad, out)+"\n")
	}
	return 0
}

// unclosed is how many brackets of a text are still to be closed.
func unclosed(s string) (n int) {
	var in byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case in != 0:
			switch c {
			case '\\':
				i++
			case in, '\n':
				in = 0
			}
		case c == '"' || c == '\'':
			in = c
		case strings.IndexByte("([{", c) >= 0:
			n++
		case strings.IndexByte(")]}", c) >= 0:
			n--
		}
	}
	return n
}
