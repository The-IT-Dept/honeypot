package winshell

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/loot"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Started records a program the attacker brought and ran. It is only shown in the process list.
const Started event.Kind = "process.start"

// which finds the file a command name means in one of dirs, trying the extensions of PATHEXT.
func (f *frame) which(word string, dirs []string) (vfs.Info, bool) {
	exts := []string{"", ".com", ".exe", ".bat", ".cmd", ".vbs", ".js", ".msc"}
	if f.ps != nil {
		exts = append(exts, ".ps1")
	}
	for n, d := range dirs {
		if d == "" && len(dirs) > 1 || n > 200 {
			continue
		}
		p := word
		if d != "" {
			p = strings.TrimSuffix(d, `\`) + `\` + word
		}
		p = f.path(p)
		for _, d := range []string{`c:\windows\syswow64\`, `c:\windows\sysnative\`} { // where 32-bit programs are looked for; those in system32 do
			if len(p) > len(d) && strings.EqualFold(p[:len(d)], d) {
				p = `C:\Windows\System32\` + p[len(d):]
			}
		}
		for _, x := range exts {
			if _, i, err := f.disk.Find(p + x); err == nil && !i.Mode.IsDir() && (x != "" || strings.Contains(path.Base(i.Path), ".")) {
				return i, true
			}
		}
	}
	return vfs.Info{}, false
}

// found is a file a wildcard matched, with the name FOR gives it.
type found struct {
	shown string
	info  vfs.Info
}

// glob lists what a pattern matches. Only the last name may hold wildcards.
func (f *frame) glob(p string) []found {
	i := strings.LastIndexAny(p, `\/:`) + 1
	dir, pat := p[:i], p[i:]
	d, _, err := f.disk.Find(f.path(dir + "."))
	if err != nil {
		return nil
	}
	var out []found
	for _, x := range f.disk.List(d) {
		if match(pat, x.Name) && x.GID&(attrHidden|attrSystem) == 0 {
			out = append(out, found{dir + x.Name, x})
		}
	}
	f.b.tick(1 + len(out)/16)
	return out
}

// tree lists a directory and those below it, up to a limit.
func (f *frame) tree(root string) []string {
	p, i, err := f.disk.Find(root)
	if err != nil || !i.Mode.IsDir() {
		return nil
	}
	var out []string
	for todo := []string{p}; len(todo) > 0 && len(out) < 10_000; {
		d := todo[0]
		todo = todo[1:]
		out = append(out, WinPath(d))
		var sub []string
		for _, x := range f.disk.List(d) {
			if x.Mode.IsDir() {
				sub = append(sub, x.Path)
			}
		}
		f.tick()
		todo = append(sub, todo...)
	}
	return out
}

// runFile runs a file: a script in Windows' way, and a program by adding it to the process list and nothing else.
func (c *call) runFile(i vfs.Info) int {
	file := WinPath(i.Path)
	switch ext := strings.ToLower(path.Ext(i.Name)); ext {
	case ".bat", ".cmd":
		return c.runBatch(file, i.Data, append([]string{c.name}, words(c.raw)...))
	case ".ps1":
		n := c.child()
		n.ps = newPS("5")
		n.scriptEvent(string(i.Data), "file", file)
		n.runScript(decodeText(i.Data), file, c.args, c.stdio)
		return n.code
	case ".vbs", ".js", ".vbe", ".jse", ".wsf", ".hta":
		c.scriptEvent(decodeText(i.Data), "file", file)
		c.fetchAll(decodeText(i.Data), "wscript")
		return 0
	case ".msc", ".txt", ".log", ".ini":
		return 0
	default:
		if !bytes.HasPrefix(i.Data, []byte("MZ")) {
			return c.fail("This version of " + file + " is not compatible with the version of Windows you're running. Check your computer's system information and then contact the software publisher.\n")
		}
	}
	if !c.mine(i) {
		c.b.sleep(200 * time.Millisecond)
		return 0
	}
	sum := sha256.Sum256(i.Data)
	hash := hex.EncodeToString(sum[:])
	c.h.mu.Lock()
	if x := c.h.sums[i.Path]; x != "" && i.Size > 0 {
		hash = x
	}
	c.h.mu.Unlock()
	line := strings.TrimSpace(file + c.raw)
	if strings.HasPrefix(strings.ToLower(i.Name), "procdump") {
		c.log(event.Event{Kind: Started, Command: line, File: file, SHA256: hash, Size: i.Len()})
		return c.procDump()
	}
	c.log(event.Event{Kind: Started, Command: line, File: file, SHA256: hash, Size: i.Len()})
	if !c.listed {
		c.spawn(i.Name, file, line)
	}
	c.b.sleep(400 * time.Millisecond)
	return 0
}

// spawn puts a program in the process list and returns its PID.
func (f *frame) spawn(name, file, line string) int {
	h := f.h
	h.mu.Lock()
	defer h.mu.Unlock()
	h.nextPID += 4 * (1 + len(line)%97)
	p := &process{name: name, pid: h.nextPID, parent: 4 * 1201, session: "Services", kib: 9000 + int64(len(line)*37%30000), user: f.user.whole(), path: file, line: line, start: f.now()}
	n := 0
	for _, x := range h.procs {
		if x.start.After(BootTime(f.m).Add(time.Hour)) {
			n++
		}
	}
	if n < maxListed {
		h.procs = append(h.procs, p)
	}
	return p.pid
}

func (h *host) lastPID() int { h.mu.Lock(); defer h.mu.Unlock(); return h.nextPID }

func (f *frame) scriptEvent(text, how, file string) {
	f.mark(text)
	e := event.Event{Kind: ScriptRun, Command: text, File: file, Data: map[string]any{"via": how}}
	if len(text) > event.MaxField { // the event will not hold it all
		e.Size = int64(len(text))
		e.SHA256, _ = f.d.Quarantine.Put([]byte(text))
	}
	f.log(e)
}

// decodeText reads a file as text, whatever its encoding.
func decodeText(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("\xff\xfe")):
		return utf16le(b[2:])
	case bytes.HasPrefix(b, []byte("\xef\xbb\xbf")):
		b = b[3:]
	case len(b) > 3 && b[1] == 0 && b[3] == 0:
		return utf16le(b)
	}
	return text(b)
}

func utf16le(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

// runBatch runs a batch file.
func (c *call) runBatch(file string, data []byte, args []string) int {
	text := decodeText(data[:min(len(data), maxText)])
	c.scriptEvent(text, "file", file)
	f := c.child()
	f.noEcho = c.noEcho
	f.script = &batch{file: file, args: args, lines: strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")}
	f.code = c.code
	f.runLines(c.stdio)
	// A batch file shares the variables and directory of the prompt that started it.
	if c.ps == nil {
		c.env, c.names, c.size, c.dirs, c.drive = f.env, f.names, f.size, f.dirs, f.drive
		c.noEcho = c.noEcho || f.noEcho && c.script != nil
	}
	return f.code
}

// runLines runs a script from its current line to the end, or until EXIT /B.
func (f *frame) runLines(o stdio) {
	b := f.script
	for b.at >= 0 && b.at < len(b.lines) && !f.quit {
		f.tick()
		src := b.lines[b.at]
		b.at++
		if t := strings.TrimSpace(src); t == "" || t[0] == ':' {
			continue
		}
		for n := 0; n < 2000 && b.at < len(b.lines) && len(src) < maxText && cmdUnfinished(src); n++ {
			src += "\n" + b.lines[b.at]
			b.at++
		}
		n, err := parseCmd(f.percent(src))
		if err != nil {
			_, _ = io.WriteString(o.err, err.Error()+"\r\n")
			f.code = 255
			b.at = -1
			return
		}
		if s, ok := n.(*simple); !f.noEcho && (!ok || !s.quiet) {
			_, _ = io.WriteString(o.out, "\r\n"+f.promptText()+strings.TrimSpace(f.percent(src))+" \r\n")
		}
		f.upToGoto(n, o)
	}
	for len(b.saved) > 0 {
		f.endLocal()
	}
}

// upToGoto runs a line, which a GOTO in it cuts short.
func (f *frame) upToGoto(n node, o stdio) {
	defer func() {
		if p := recover(); p != nil && p != (leave{}) {
			panic(p)
		}
	}()
	f.exec(n, o)
}

func (f *frame) endLocal() {
	b := f.script
	if n := len(b.saved); n > 0 {
		s := b.saved[n-1]
		b.saved = b.saved[:n-1]
		f.env, f.names, f.size, f.delayed, f.drive, f.dirs[s.drive] = s.env, s.names, s.size, s.delayed, s.drive, s.dir
	}
}

var (
	errFetch  = errors.New("the network failed")
	errNoName = errors.New("the name was not found")
)

// download records that the attacker asked for a URL, and gets it if the honeypot may. The error is errNoName when the
// client would not find the host, and errFetch when it would not reach it.
func (f *frame) download(link, tool, file, method string) (b []byte, ctype string, err error) {
	f.tick()
	link = strings.TrimSpace(link)
	f.b.asked(link)
	e := event.Event{Kind: event.Download, URL: loot.Masked(link), Method: method, File: file, Data: map[string]any{"tool": tool}}
	outcome := "not fetched"
	defer func() { e.Data["outcome"] = outcome; f.log(e) }()
	u, perr := url.Parse(link)
	if perr != nil || u.Host == "" {
		outcome = "bad address"
		return nil, "", errFetch
	}
	e.Host = u.Hostname()
	if a, err := netip.ParseAddr(e.Host); err == nil && (a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified()) || strings.EqualFold(e.Host, "localhost") {
		outcome = "refused"
		f.b.sleep(2 * time.Second)
		return nil, "", errFetch
	}
	if f.d.Fetch != nil && (u.Scheme == "http" || u.Scheme == "https") && (u.RawQuery == "" || method == "" || strings.EqualFold(method, "GET") || strings.EqualFold(method, "HEAD")) { // what is fetched is got with a GET
		b, ctype, err := f.d.Fetch.Fetch(f.b.ctx, f.sess.Src.Addr(), link)
		if err == nil {
			outcome = "fetched"
			e.Size = int64(len(b))
			e.SHA256, _ = f.d.Quarantine.Put(b)
			return b, ctype, nil
		}
		if !errors.Is(err, svc.ErrFetchRefused) {
			outcome = "failed: " + event.Cut(err.Error(), 200)
		}
	}
	if _, err := f.address(tool, e.Host); err != nil {
		outcome = "no such host"
		return nil, "", errNoName
	}
	f.b.sleep(time.Duration(2100+f.m.Seed.Int("win/fail/"+e.Host, 900)) * time.Millisecond)
	return nil, "", errFetch
}

// saveFile writes a download to the disk.
func (f *frame) saveFile(file string, b []byte) error {
	p, err := f.disk.Write(f.path(file), b, false)
	if err == nil {
		f.h.fresh(p, b) // the download's own event is record enough
	}
	return err
}

// fetchAll records every address in a script that is not run.
func (f *frame) fetchAll(text, tool string) {
	n := 0
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\r\n\"'`()<>,;|", r) }) {
		l := strings.ToLower(w)
		if (strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "ftp://")) && n < 8 {
			n++
			_, _, _ = f.download(w, tool, "", "GET")
		}
	}
}

// commas writes a number as Windows does: 1,024.
func commas(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		return "-" + s
	}
	return s
}

// flags splits a program's arguments into switches, lower case without their slash or dash, and the rest.
func flags(args []string) (sw map[string]string, rest []string) {
	sw = map[string]string{}
	for _, a := range args {
		if len(a) > 1 && (a[0] == '/' || a[0] == '-') {
			k, v, _ := strings.Cut(a[1:], ":")
			sw[strings.ToLower(k)] = v
			continue
		}
		rest = append(rest, a)
	}
	return sw, rest
}

func sorted[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
