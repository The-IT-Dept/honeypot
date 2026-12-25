package gitlab

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/git"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

const agent = "agent=git/2.50.1"

// Pushed is the kind of event that says what somebody pushed.
const Pushed event.Kind = "git.push"

// find is the project of that path, as people write it.
func (s *server) find(p string) *world.Project {
	p = strings.ToLower(strings.TrimSuffix(strings.Trim(p, "/"), ".git"))
	for _, x := range s.projects() {
		if strings.ToLower(x.Path) == p {
			return x
		}
	}
	return nil
}

// git answers the requests of git itself, and reports whether r is one.
func (s *server) git(r *web.Req) bool {
	name, verb := "", ""
	for _, v := range []string{"/info/refs", "/git-upload-pack", "/git-receive-pack", "/HEAD"} {
		if x, ok := strings.CutSuffix(r.URL.Path, v); ok {
			name, verb = x, v[1:]
		}
	}
	if verb == "" {
		return false
	}
	r.W.Set("Cache-Control", "no-cache, max-age=0, must-revalidate")
	if !s.in(r) {
		r.W.Set("WWW-Authenticate", `Basic realm="GitLab"`)
		r.Text(401, "HTTP Basic: Access denied. If a password was provided for Git authentication, the password was incorrect or you're required to use a token instead of a password. If a token was provided, it was either incorrect, expired, or improperly scoped. See "+s.root()+"/help/topics/git/troubleshooting_git.md#error-on-git-fetch-http-basic-access-denied")
		return true
	}
	p := s.find(name)
	if p == nil {
		r.Text(404, "The project you were looking for could not be found or you don't have permission to view it.\n")
		return true
	}
	defer r.Turn()()
	repo := s.repo(r, p)
	switch service := r.Q("service"); {
	case verb == "info/refs" && (service == "git-upload-pack" || service == "git-receive-pack"):
		r.W.Send(200, "application/x-"+service+"-advertisement", git.Line("# service="+service+"\n")+git.Flush+offers(repo, service))
	case verb == "git-upload-pack" && r.Method == http.MethodPost:
		s.fetch(r, repo)
	case verb == "git-receive-pack" && r.Method == http.MethodPost:
		s.receive(r, p, repo)
	default:
		r.Text(403, "Git over HTTP requires a git client")
	}
	return true
}

// offers lists the refs of a repository, with what the server can do.
func offers(r git.Repo, service string) string {
	can := "report-status delete-refs side-band-64k quiet object-format=sha1 " + agent
	ref, id := r.Head()
	refs := r.Refs("refs")
	var l []string
	if service == "git-upload-pack" {
		can = "side-band-64k shallow no-progress include-tag symref=HEAD:" + ref + " object-format=sha1 " + agent
		if id != "" {
			l = append(l, id+" HEAD")
		}
	}
	for _, n := range slices.Sorted(maps.Keys(refs)) {
		l = append(l, refs[n]+" "+n)
	}
	if len(l) == 0 {
		l = []string{git.Zero + " capabilities^{}"}
	}
	var b strings.Builder
	for i, x := range l {
		b.WriteString(git.Line(x + pick(i == 0, "\x00"+can, "") + "\n"))
	}
	return b.String() + git.Flush
}

// body is what a client of git's sent, which it may have packed.
func body(r *web.Req) []byte {
	if r.Header.Get("Content-Encoding") != "gzip" {
		return r.Body
	}
	z, err := gzip.NewReader(bytes.NewReader(r.Body))
	if err != nil {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(z, 1<<20)) // of names of commits
	return b
}

// fetch sends the objects that a client wants and does not have.
func (s *server) fetch(r *web.Req, repo git.Repo) {
	var want, have, cut []string // cut are those whose parents the client has not
	done, shallow, whole, quiet, parts := false, false, false, false, 0
	for b := body(r); len(b) > 0; parts++ {
		l, rest, ok := git.Packets(b)
		for _, x := range l {
			f := strings.Fields(x)
			switch {
			case len(f) > 0 && f[0] == "done":
				done = true
			case len(f) > 1 && f[0] == "want" && len(want) < 64:
				want = append(want, f[1])
				quiet = quiet || slices.Contains(f, "no-progress")
			case len(f) > 1 && f[0] == "have" && len(have) < 1024:
				if _, err := repo.Commit(f[1]); err == nil {
					have = append(have, f[1])
				}
			case len(f) > 1 && f[0] == "shallow" && len(cut) < 64:
				if _, err := repo.Commit(f[1]); err == nil {
					cut = append(cut, f[1])
				}
			case len(f) > 1 && f[0] == "deepen":
				shallow, whole = true, len(f[1]) > 4
			}
		}
		if b = rest; !ok {
			break
		}
	}
	var out strings.Builder
	for _, w := range want {
		c, err := repo.Commit(w)
		if err != nil {
			r.W.Send(200, "application/x-git-upload-pack-result", git.Line("ERR upload-pack: not our ref "+event.Cut(w, 64)))
			return
		}
		if shallow && !whole && len(c.Parents) > 0 { // to whatever depth, it gets the last commit alone
			out.WriteString(git.Line("shallow " + c.ID))
		}
	}
	if whole {
		for _, c := range cut {
			out.WriteString(git.Line("unshallow " + c))
		}
		have = nil
	}
	if shallow {
		out.WriteString(git.Flush)
		if parts < 2 && !done { // it wants to know these before it says what it has
			r.W.Send(200, "application/x-git-upload-pack-result", out.String())
			return
		}
	}
	if len(have) > 0 {
		out.WriteString(git.Line("ACK " + have[0] + "\n"))
	} else {
		out.WriteString(git.Line("NAK\n"))
	}
	if !done {
		r.W.Send(200, "application/x-git-upload-pack-result", out.String())
		return
	}
	ids := repo.Reach(want, have)
	if shallow && !whole { // the last commit is whole, though what came before is not there
		ids = want
		for _, w := range want {
			c, _ := repo.Commit(w)
			ids = append(ids, repo.Below(c.Tree)...)
		}
		slices.Sort(ids)
		ids = slices.Compact(ids)
	}
	pack, err := repo.Bundle(ids)
	if err != nil {
		r.W.Abort(err)
		return
	}
	n := len(ids)
	if !r.Hold(len(pack) + len(pack)/8000 + 1024) {
		r.W.Abort(io.ErrShortBuffer)
		return
	}
	said := ""
	if !quiet {
		said = band(2, fmt.Sprintf("Enumerating objects: %d, done.\nCounting objects: 100%% (%[1]d/%[1]d), done.\nCompressing objects: 100%% (%[2]d/%[2]d), done.\nTotal %[1]d (delta 0), reused %[1]d (delta 0), pack-reused 0\n", n, n*2/3))
	}
	out.Grow(len(said) + len(pack) + 5*(len(pack)/most+1) + len(git.Flush))
	out.WriteString(said)
	for x := range slices.Chunk(pack, most) {
		_, _ = fmt.Fprintf(&out, "%04x\x01", len(x)+5)
		out.Write(x)
	}
	out.WriteString(git.Flush)
	r.W.Send(200, "application/x-git-upload-pack-result", out.String())
	r.Command("git clone "+strings.TrimSuffix(r.URL.Path, "/git-upload-pack"), map[string]any{"objects": n})
}

// most is what one packet of a channel holds.
const most = 65515

// band is text on one of the channels that the two sides talk on.
func band(n byte, s string) string {
	var b strings.Builder
	for len(s) > 0 {
		k := min(len(s), most)
		b.WriteString(git.Line(string(n) + s[:k]))
		s = s[k:]
	}
	return b.String()
}

// receive takes what somebody pushes. It stays among their own files, and what it changes is recorded.
func (s *server) receive(r *web.Req, p *world.Project, repo git.Repo) {
	l, pack, _ := git.Packets(r.Body)
	unpacked, report, told := "ok", "", ""
	if len(pack) > 0 {
		if _, err := repo.Unbundle(pack, maxPush); err != nil {
			unpacked = "index-pack failed"
		}
	}
	for _, x := range l[:min(len(l), 32)] {
		x, _, _ = strings.Cut(x, "\x00")
		f := strings.Fields(x)
		if len(f) != 3 || !strings.HasPrefix(f[2], "refs/") || strings.Contains(f[2], "..") || len(f[2]) > 200 {
			continue
		}
		was, now := repo.Ref(f[2]), f[1]
		c, err := repo.Commit(now)
		no := ""
		switch {
		case unpacked != "ok":
			no = "unpacker error"
		case now == git.Zero && f[2] == "refs/heads/main":
			no, told = "pre-receive hook declined", told+"GitLab: The default branch of a project cannot be deleted.\n"
		case now == git.Zero:
			repo.DropRef(f[2])
		case err != nil && strings.HasPrefix(f[2], "refs/heads/"):
			no = "missing necessary objects"
		case was != "" && f[2] == "refs/heads/main" && repo.Base(was, now) != was:
			no, told = "pre-receive hook declined", told+"GitLab: You are not allowed to force push code to a protected branch on this project.\n"
		default:
			by := c.Committer
			if repo.SetRef(f[2], now, by, "push") != nil {
				no = "failed to update ref"
			}
			if was == "" && strings.HasPrefix(f[2], "refs/heads/") {
				told += fmt.Sprintf("\nTo create a merge request for %s, visit:\n  %s/%s/-/merge_requests/new?merge_request%%5Bsource_branch%%5D=%[1]s\n\n", git.Branch(f[2]), s.root(), p.Path)
			}
		}
		s.pushed(r, p, repo, f[2], was, now, no)
		if no != "" {
			report += git.Line("ng " + f[2] + " " + no + "\n")
		} else {
			report += git.Line("ok " + f[2] + "\n")
		}
	}
	out := band(1, git.Line("unpack "+unpacked+"\n")+report+git.Flush)
	if told != "" {
		out = band(2, told) + out
	}
	r.W.Send(200, "application/x-git-receive-pack-result", out+git.Flush)
}

const (
	maxFiles = 40       // of a push that are kept
	maxFile  = 64 << 10 // bytes of each
)

// pushed records a push: its commits, and the files that they change.
func (s *server) pushed(r *web.Req, p *world.Project, repo git.Repo, ref, was, now, refused string) {
	data := map[string]any{"project": p.Path, "ref": ref, "old": was, "new": now}
	if refused != "" {
		data["refused"] = refused
	}
	c, err := repo.Commit(now)
	if err == nil {
		var not, l []string
		before := map[string]git.File{}
		if was != "" {
			not = []string{was}
			if o, err := repo.Commit(was); err == nil {
				before = repo.Files(o.Tree)
			}
		}
		for _, x := range repo.Walk([]string{now}, not) {
			if len(l) < 20 {
				l = append(l, event.Cut(x.Author.String()+": "+x.Subject(), 300))
			}
		}
		data["commits"] = l
		files := map[string]string{}
		after := repo.Files(c.Tree)
		for _, n := range slices.Sorted(maps.Keys(after)) {
			if after[n] != before[n] && len(files) < maxFiles {
				_, b, _ := repo.Object(after[n].ID)
				if s.d.Quarantine != nil && len(b) > 0 {
					s.d.Quarantine.Put(b)
				}
				files[event.Cut(n, 300)] = event.Cut(string(b), maxFile/maxFiles)
			}
		}
		data["files"] = files
	}
	r.Log(event.Event{Kind: Pushed, URL: s.root() + "/" + p.Path + ".git", Command: "git push " + ref, Data: data})
}
