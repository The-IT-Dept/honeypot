package sys

import (
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/git"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// smart is a repository on a server of the site, which git talks to over HTTP as it does everywhere.
type smart struct {
	*shell.Proc
	u        *url.URL
	at       string // as it was given, without the password
	auth     string
	insecure bool
	extra    []string
	head     string            // the branch that HEAD is
	refs     map[string]string // by name; HEAD is among them
	why      string            // it cannot be used
}

// gitSmart returns the server for a URL if it is one of the site's machines, and nil for all others.
func gitSmart(ctx context.Context, p *shell.Proc, repo, service string) *smart {
	u, port, err := parseURL(repo)
	if err != nil || !strings.Contains(repo, "://") || u.Scheme != "http" && u.Scheme != "https" {
		return nil
	}
	a, ok := lookup(p, u.Hostname())
	if !ok || locate(p, a) == outside || locate(p, a) == nobody {
		return nil
	}
	s := &smart{Proc: p, u: u, insecure: p.Getenv("GIT_SSL_NO_VERIFY") != "", refs: map[string]string{}}
	conf := map[string]string{}
	for _, x := range gitGlobal(p) {
		conf[x.Key] = x.Value
	}
	for i, x := range p.Args {
		if k, v, ok := strings.Cut(x, "="); ok && i > 0 && p.Args[i-1] == "-c" {
			conf[strings.ToLower(k)] = v
		}
	}
	s.insecure = s.insecure || conf["http.sslverify"] == "false"
	if h := conf["http.extraheader"]; h != "" {
		s.extra = append(s.extra, clip(h, 4096))
	}
	if u.User != nil {
		pass, has := u.User.Password()
		s.auth = u.User.Username() + ":" + pass
		if u.User = nil; !has {
			s.auth = ""
		}
	}
	s.at = strings.TrimSuffix(u.String(), "/")
	whole := "unable to access '" + s.at + "/': "
	if _, e := reach(ctx, p, u.Hostname(), port, 0); e != fine {
		s.why = fmt.Sprintf("%sFailed to connect to %s port %d after 1 ms: Couldn't connect to server", whole, u.Hostname(), port)
		return s
	}
	asked := false
	for range 6 {
		r, e := s.send(ctx, "GET", "/info/refs?service="+service, "", "")
		switch {
		case e == distrusted:
			s.why = whole + "server certificate verification failed. CAfile: none CRLfile: none"
			return s
		case e != fine:
			s.why = whole + "Empty reply from server"
			return s
		case r.code == 301 || r.code == 302:
			to, err := url.Parse(r.header.Get("Location"))
			base, _, ok := strings.Cut(to.String(), "/info/refs")
			if n, err2 := url.Parse(base); err == nil && err2 == nil && ok {
				warn(p, "warning: redirecting to %s/", clip(base, 1000))
				s.u = n
				continue
			}
			s.why = whole + "The requested URL returned error: " + strconv.Itoa(r.code)
			return s
		case r.code == 401 && s.auth == "" && !asked && (s.stored(conf) || s.IsTTY(0)):
			if s.auth == "" {
				host := s.u.Scheme + "://" + s.u.Host
				_, _ = fmt.Fprintf(p.Stderr, "Username for '%s': ", host)
				user, _ := p.ReadLine()
				user = clip(strings.TrimSpace(user), 300)
				s.auth = user + ":" + askPassword(p, "Password for '"+strings.Replace(host, "://", "://"+user+"@", 1)+"': ")
			}
			asked = true
			continue
		case r.code == 401 && s.auth == "":
			s.why = "could not read Username for '" + s.u.Scheme + "://" + s.u.Host + "': No such device or address"
			return s
		case r.code == 401:
			s.remote(string(r.body))
			s.why = "Authentication failed for '" + s.at + "/'"
			return s
		case r.code == 404 || r.code == 403:
			s.remote(strings.TrimSpace(string(r.body)))
			s.why = pick(r.code == 404, "repository '"+s.at+"/' not found", whole+"The requested URL returned error: 403")
			return s
		case r.ctype != "application/x-"+service+"-advertisement":
			s.why = whole + "The requested URL returned error: " + strconv.Itoa(r.code)
			return s
		}
		_, rest, _ := git.Packets(r.body)
		l, _, _ := git.Packets(rest)
		for _, x := range l {
			x, can, _ := strings.Cut(x, "\x00")
			if _, ref, ok := strings.Cut(can, "symref=HEAD:"); ok {
				s.head = git.Branch(strings.Fields(ref + " ")[0])
			}
			if id, n, ok := strings.Cut(x, " "); ok && len(id) == 40 && id != git.Zero {
				s.refs[n] = id
			}
		}
		return s
	}
	s.why = whole + "Maximum (20) redirects followed"
	return s
}

// stored looks for the password where git does: in what the store helper keeps, and in .netrc.
func (s *smart) stored(conf map[string]string) bool {
	if strings.Contains(conf["credential.helper"], "store") {
		b, _ := s.FS.ReadFile(s.User.Home + "/.git-credentials")
		for l := range strings.Lines(string(b[:min(len(b), 64<<10)])) {
			if u, err := url.Parse(strings.TrimSpace(l)); err == nil && u.Host == s.u.Host && u.User != nil {
				pass, _ := u.User.Password()
				s.auth = u.User.Username() + ":" + pass
				return true
			}
		}
	}
	b, _ := s.FS.ReadFile(s.User.Home + "/.netrc")
	f := strings.Fields(string(b[:min(len(b), 64<<10)]))
	on, user := false, ""
	for i := 0; i+1 < len(f); i += 2 {
		switch f[i] {
		case "machine":
			on = f[i+1] == s.u.Hostname()
		case "login":
			user = f[i+1]
		case "password":
			if on {
				s.auth = user + ":" + f[i+1]
				return true
			}
		}
	}
	return false
}

// remote prints what the server says, as git shows it.
func (s *smart) remote(text string) {
	for l := range strings.Lines(text) {
		if l = strings.TrimRight(l, "\n"); l != "" {
			warn(s.Proc, "remote: %s", clip(l, 1000))
		}
	}
}

func (s *smart) send(ctx context.Context, method, what, ctype, body string) (reply, netErr) {
	u, err := url.Parse(s.u.String() + what)
	if err != nil {
		return reply{}, reset
	}
	port, _ := strconv.Atoi(cmpOr(u.Port(), pick(u.Scheme == "https", "443", "80")))
	a, ok := lookup(s.Proc, u.Hostname())
	if !ok {
		return reply{}, noName
	}
	c, e := join(ctx, s.Proc, a, port)
	if e != fine {
		return reply{}, e
	}
	lines := append([]string{"Host: " + u.Host}, s.extra...)
	if s.auth != "" {
		lines = append(lines, "Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte(s.auth)))
	}
	lines = append(lines, "User-Agent: git/2.43.0", "Accept: */*", "Pragma: no-cache")
	if method == "POST" {
		lines = append(lines, "Content-Type: "+ctype, "Content-Length: "+strconv.Itoa(len(body)))
	}
	return ask(ctx, s.Proc, c, request{u: u, host: u.Hostname(), port: port, method: method, body: body, lines: lines, insecure: s.insecure})
}

// bands takes apart an answer with several channels: the first is what it is about, the second what the server says.
func bands(b []byte) (data []byte, said string) {
	for len(b) > 0 {
		l, rest, ok := packets(b)
		for _, x := range l {
			switch {
			case x[0] == 1:
				data = append(data, x[1:]...)
			case x[0] == 2:
				said += string(x[1:])
			}
		}
		if b = rest; !ok {
			break
		}
	}
	return data, said
}

// packets is git.Packets for packets whose content is not text.
func packets(b []byte) (l [][]byte, rest []byte, ok bool) {
	for len(b) >= 4 {
		n, err := strconv.ParseUint(string(b[:4]), 16, 16)
		switch {
		case err != nil || int(n) > len(b) || n > 0 && n < 5:
			return l, nil, false
		case n == 0:
			return l, b[4:], true
		}
		l, b = append(l, b[4:n]), b[n:]
	}
	return l, nil, false
}

// maxFetched is how much one fetch brings.
const maxFetched = 16 << 20

// fetch brings the commits want, and what they need of what r has not, into r. have are commits that it has.
func (s *smart) fetch(ctx context.Context, r git.Repo, want, have []string, shallow, quiet bool) bool {
	var b strings.Builder
	for i, w := range slices.Compact(slices.Sorted(slices.Values(want))) {
		b.WriteString(git.Line("want " + w + pick(i == 0, " side-band-64k no-progress agent=git/2.43.0", "") + "\n"))
	}
	if shallow {
		b.WriteString(git.Line("deepen 1"))
	}
	b.WriteString(git.Flush)
	for _, h := range have[:min(len(have), 256)] {
		b.WriteString(git.Line("have " + h + "\n"))
	}
	b.WriteString(git.Line("done\n"))
	a, e := s.send(ctx, "POST", "/git-upload-pack", "application/x-git-upload-pack-request", b.String())
	if e != fine || a.code != 200 {
		s.why = "the remote end hung up unexpectedly"
		return false
	}
	in := a.body
	if shallow {
		_, in, _ = git.Packets(in)
	}
	for len(in) >= 4 && len(in) > 8 && (string(in[4:7]) == "NAK" || string(in[4:7]) == "ACK") {
		n, err := strconv.ParseUint(string(in[:4]), 16, 16)
		if err != nil || int(n) > len(in) {
			break
		}
		in = in[n:]
	}
	pack, said := bands(in)
	if !quiet {
		s.remote(said)
	}
	n, err := r.Unbundle(pack, maxFetched)
	if err != nil {
		s.why = "fetch-pack: invalid index-pack output"
		return false
	}
	if !quiet && len(have) == 0 {
		warn(s.Proc, "Receiving objects: 100%% (%d/%[1]d), %.2[2]f KiB | %.2[2]f KiB/s, done.", n, float64(len(pack))/1024)
	}
	return true
}

// clone makes the repository in r what the server has.
func (s *smart) clone(ctx context.Context, r git.Repo, shallow, quiet bool) bool {
	refs := map[string]string{}
	maps.Copy(refs, s.refs)
	id := refs["HEAD"]
	delete(refs, "HEAD")
	if len(refs) > 0 && !s.fetch(ctx, r, slices.Collect(maps.Values(refs)), nil, shallow, quiet) {
		return false
	}
	for n, x := range refs {
		_ = r.Disk.Write(n, []byte(x+"\n"))
	}
	_ = r.Disk.Write("HEAD", []byte("ref: refs/heads/"+cmpOr(s.head, "main")+"\n"))
	if shallow && id != "" {
		_ = r.Disk.Write("shallow", []byte(id+"\n"))
	}
	return true
}

// change asks the server to move refs, each "old new name", and sends what it needs for that. It returns what became of
// each.
func (s *smart) change(ctx context.Context, r git.Repo, l []string) (results map[string]string, ok bool) {
	var b strings.Builder
	var need []string
	for i, x := range l {
		b.WriteString(git.Line(x + pick(i == 0, "\x00 report-status side-band-64k agent=git/2.43.0", "")))
		if f := strings.Fields(x); f[1] != git.Zero {
			need = append(need, f[1])
		}
	}
	b.WriteString(git.Flush)
	if len(need) > 0 {
		var have []string
		for _, id := range s.refs {
			if _, err := r.Commit(id); err == nil {
				have = append(have, id)
			}
		}
		ids := r.Reach(need, have)
		pack, err := r.Bundle(ids)
		if err != nil {
			s.why = "pack-objects died"
			return nil, false
		}
		n := len(ids)
		warn(s.Proc, "Enumerating objects: %d, done.\nCounting objects: 100%% (%[1]d/%[1]d), done.\nWriting objects: 100%% (%[1]d/%[1]d), %[2]d bytes | %.2[3]f KiB/s, done.\nTotal %[1]d (delta 0), reused 0 (delta 0), pack-reused 0", n, len(pack), float64(len(pack))/1024)
		b.Write(pack)
	}
	a, e := s.send(ctx, "POST", "/git-receive-pack", "application/x-git-receive-pack-request", b.String())
	if e != fine || a.code != 200 {
		s.why = "the remote end hung up unexpectedly"
		return nil, false
	}
	data, said := bands(a.body)
	s.remote(said)
	results = map[string]string{}
	in, _, _ := git.Packets(data)
	for _, x := range in {
		if f := strings.SplitN(x, " ", 3); len(f) > 1 && (f[0] == "ok" || f[0] == "ng") {
			results[f[1]] = append(f, "")[pick(f[0] == "ok", len(f), 2)]
		}
	}
	return results, true
}

// bring fetches from s, the remote called name, and for a pull merges what came into the branch.
func (w *work) bring(ctx context.Context, s *smart, name, branch string, pull, quiet bool) int {
	if s.why != "" {
		return w.fail(pick(pull, 1, 128), "fatal: %s", s.why)
	}
	var want, have, said []string
	for _, id := range w.Refs("refs") {
		have = append(have, id)
	}
	by, _ := w.person("committer")
	for n, id := range s.refs {
		if _, err := w.Commit(id); err != nil && n != "HEAD" {
			want = append(want, id)
		}
	}
	if len(want) > 0 && !s.fetch(ctx, w.Repo, want, have, false, quiet) {
		return w.fail(pick(pull, 1, 128), "fatal: %s", s.why)
	}
	for _, n := range slices.Sorted(maps.Keys(s.refs)) {
		b, ok := strings.CutPrefix(n, "refs/heads/")
		at := "refs/remotes/" + name + "/" + b
		was := w.Ref(at)
		if !ok || was == s.refs[n] {
			continue
		}
		_ = w.SetRef(at, s.refs[n], by, pick(pull, "pull", "fetch"))
		said = append(said, fmt.Sprintf(" %s %-10s -> %s/%s", pick(was == "", "* [new branch]     ", "  "+git.Short(cmpOr(was, git.Zero))+".."+git.Short(s.refs[n])), b, name, b))
	}
	if len(said) > 0 && !quiet {
		warn(w.Proc, "From %s\n%s", strings.TrimSuffix(s.u.String(), ".git"), strings.Join(said, "\n"))
	}
	if !pull {
		return 0
	}
	if w.conf["branch."+branch+".merge"] == "" {
		return w.fail(1, untracked, name, branch)
	}
	return gitMerge(ctx, w, []string{name + "/" + git.Branch(w.conf["branch."+branch+".merge"])})
}

// push sends branches to s, the remote called name.
func (w *work) push(ctx context.Context, s *smart, o *opts, branch, name string) int {
	if s.why != "" {
		return w.fail(128, "fatal: %s", s.why)
	}
	specs := append([]string{}, o.args[min(1, len(o.args)):]...)
	if o.has("all", "mirror") {
		specs = nil
		for n := range w.Refs("refs/heads") {
			specs = append(specs, git.Branch(n))
		}
		slices.Sort(specs)
	}
	if len(specs) == 0 {
		specs = []string{branch}
	}
	var l []string
	from := map[string]string{}
	for _, x := range specs[:min(len(specs), 32)] {
		src, dst, two := strings.Cut(strings.TrimPrefix(x, "+"), ":")
		if !two {
			dst = src
			if src == "HEAD" {
				dst = branch
			}
		}
		full := pick(strings.HasPrefix(dst, "refs/"), dst, "refs/heads/"+dst)
		id := git.Zero
		if o.has("d") {
			src = ""
		}
		if src != "" {
			var err error
			if id, err = w.Resolve(src); err != nil {
				return w.fail(1, "error: src refspec %s does not match any\nerror: failed to push some refs to '%s'", clip(src, 300), s.at)
			}
			if w.Ref("refs/tags/"+src) != "" && w.Ref("refs/heads/"+src) == "" {
				full = "refs/tags/" + dst
			}
		}
		if was := cmpOr(s.refs[full], git.Zero); was != id {
			if was != git.Zero && id != git.Zero && !o.has("f", "force-with-lease") && x[0] != '+' && w.Base(was, id) != was {
				return w.fail(1, "To %s\n ! [rejected]        %s -> %s (fetch first)\nerror: failed to push some refs to '%[1]s'\nhint: Updates were rejected because the remote contains work that you do not\nhint: have locally. This is usually caused by another repository pushing to\nhint: the same ref. If you want to integrate the remote changes, use\nhint: 'git pull' before pushing again.\nhint: See the 'Note about fast-forwards' in 'git push --help' for details.", s.at, src, dst)
			}
			l, from[full] = append(l, was+" "+id+" "+full), src
		}
	}
	if len(l) == 0 {
		return w.fail(0, "Everything up-to-date")
	}
	if o.has("n") {
		return w.fail(0, "To %s", s.at)
	}
	done, ok := s.change(ctx, w.Repo, l)
	if !ok {
		return w.fail(128, "fatal: %s", s.why)
	}
	warn(w.Proc, "To %s", s.at)
	st := 0
	by, _ := w.person("committer")
	for _, x := range l {
		f := strings.Fields(x)
		to := strings.TrimPrefix(strings.TrimPrefix(f[2], "refs/heads/"), "refs/tags/")
		if no := done[f[2]]; no != "" {
			warn(w.Proc, " ! [remote rejected] %s -> %s (%s)", from[f[2]], to, no)
			st = 1
			continue
		}
		switch {
		case f[1] == git.Zero:
			warn(w.Proc, " - [deleted]         %s", to)
			continue
		case f[0] == git.Zero:
			warn(w.Proc, " * [new %s]      %s -> %s", pick(strings.HasPrefix(f[2], "refs/tags/"), "tag", "branch"), from[f[2]], to)
		default:
			warn(w.Proc, "   %s..%s  %s -> %s", git.Short(f[0]), git.Short(f[1]), from[f[2]], to)
		}
		if strings.HasPrefix(f[2], "refs/heads/") {
			_ = w.SetRef("refs/remotes/"+name+"/"+to, f[1], by, "update by push")
		}
	}
	if st != 0 {
		warn(w.Proc, "error: failed to push some refs to '%s'", s.at)
	} else if o.has("u") && len(specs) == 1 {
		b, err := w.Disk.Read("config")
		if err == nil {
			b, _ = git.SetSetting(b, "branch."+branch+".remote", name, false)
			b, _ = git.SetSetting(b, "branch."+branch+".merge", "refs/heads/"+branch, false)
			_ = w.Disk.Write("config", b)
		}
		w.say("branch '%s' set up to track '%s/%[1]s'.\n", branch, name)
	}
	return st
}
