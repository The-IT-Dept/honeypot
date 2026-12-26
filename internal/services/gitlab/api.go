package gitlab

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/git"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

const missing = "404 Project Not Found"

func say(r *web.Req, code int, text string) { r.JSON(code, web.O{"message", text}) }

// list sends the part of a list that was asked for, and says how much there is.
func list(r *web.Req, l []web.O) {
	per, _ := strconv.Atoi(cmp.Or(r.Q("per_page"), "20"))
	n, _ := strconv.Atoi(cmp.Or(r.Q("page"), "1"))
	per, n = min(max(per, 1), 100), min(max(n, 1), 1<<20)
	pages := max(1, (len(l)+per-1)/per)
	number := func(b bool, n int) string { return pick(b, strconv.Itoa(n), "") }
	r.W.Set("X-Next-Page", number(n < pages, n+1))
	r.W.Set("X-Page", strconv.Itoa(n))
	r.W.Set("X-Per-Page", strconv.Itoa(per))
	r.W.Set("X-Prev-Page", number(n > 1, n-1))
	r.W.Set("X-Total", strconv.Itoa(len(l)))
	r.W.Set("X-Total-Pages", strconv.Itoa(pages))
	from := min(len(l), (n-1)*per)
	r.JSON(200, append([]web.O{}, l[from:min(len(l), from+per)]...))
}

// api answers for /api/v4; at is what comes after it.
func (s *server) api(r *web.Req, at []string) {
	r.W.Set("Cache-Control", "max-age=0, private, must-revalidate")
	r.W.Set("Vary", "Origin")
	p := strings.Join(at, "/")
	if !s.in(r) {
		switch {
		case r.Header.Get("Private-Token") != "" || r.Q("private_token") != "" || r.Q("access_token") != "" || strings.HasPrefix(strings.ToLower(r.Header.Get("Authorization")), "bearer "): // a wrong one is worse than none
			say(r, 401, "401 Unauthorized")
		case p == "projects" || p == "groups":
			list(r, nil) // what everybody may see
		case p == "user/personal_access_tokens" || !strings.HasPrefix(p, "projects/"):
			say(r, 401, "401 Unauthorized")
		default:
			say(r, 404, missing)
		}
		return
	}
	const id = 3 // the administrator is the first, and who the second of the staff
	switch at[0] {
	case "version", "metadata":
		v := r.M.Story.Release("gitlab")
		o := web.O{"version", v.Version, "revision", v.Commit}
		if at[0] == "metadata" {
			o = o.With("kas", web.O{"enabled", false, "externalUrl", nil, "version", nil}, "enterprise", false)
		}
		r.JSON(200, o)
	case "user":
		switch {
		case len(at) == 1:
			r.JSON(200, s.user(r, who(r.M), id).With("last_sign_in_at", stamp(r.Now.Add(-50*time.Hour)), "confirmed_at", stamp(r.M.Installed.Add(6*time.Hour)), "last_activity_on", r.Now.Format("2006-01-02"), "email", who(r.M)+"@"+r.M.Domain, "theme_id", 3, "color_scheme_id", 1, "projects_limit", 100000, "current_sign_in_at", stamp(r.Now.Add(-26*time.Hour)), "identities", web.A{}, "can_create_group", true, "can_create_project", true, "two_factor_enabled", false, "external", false, "private_profile", false, "commit_email", who(r.M)+"@"+r.M.Domain))
		case at[1] == "personal_access_tokens" && r.Method == http.MethodPost, at[1] == "keys" || at[1] == "gpg_keys" || at[1] == "emails":
			s.things(r, at[1], func(o web.O, _ int) web.O {
				if at[1] == "personal_access_tokens" {
					s.token(r, o)
				}
				return o.With("created_at", stamp(r.Now))
			}, nil)
		default:
			r.JSON(404, web.O{"error", "404 Not Found"})
		}
	case "users":
		staff := world.Staff(r.M)
		var l []web.O
		for i, u := range append([]string{"root"}, staff[:]...) {
			if n := r.Q("username"); (n == "" || n == u) && (len(at) == 1 || at[1] == strconv.Itoa(i+1)) {
				l = append(l, s.user(r, u, i+1))
			}
		}
		switch {
		case len(at) == 1:
			list(r, l)
		case len(at) == 2 && len(l) > 0:
			r.JSON(200, l[0])
		case len(l) == 0:
			say(r, 404, "404 User Not Found")
		default:
			say(r, 403, "403 Forbidden")
		}
	case "personal_access_tokens":
		mine := web.O{"id", 4 + r.M.Seed.Int("gitlab/token", 20), "name", r.M.Pick("gitlab/token/name", "laptop", "git", "deploy-"+strings.SplitN(r.M.Front().Hostname, "-", 2)[0], "api", "cli"), "revoked", false, "created_at", stamp(r.M.Installed.Add(18 * time.Hour)), "description", nil, "scopes", web.A{"api", "write_repository", "write_registry"}, "user_id", id, "last_used_at", stamp(r.Now.Add(-3 * time.Minute)), "active", true, "expires_at", r.M.Installed.AddDate(1, 0, 0).Format("2006-01-02")}
		if len(at) > 1 {
			r.JSON(200, mine)
			return
		}
		list(r, []web.O{mine})
	case "groups", "namespaces":
		s.groups(r, at)
	case "projects":
		if len(at) == 1 {
			s.list(r)
			return
		}
		x := s.find(at[1])
		for _, p := range s.projects() {
			if strconv.Itoa(p.ID) == at[1] {
				x = p
			}
		}
		if x == nil {
			say(r, 404, missing)
			return
		}
		s.project(r, x, at[2:])
	case "search":
		s.search(r, s.projects())
	case "runners":
		list(r, []web.O{{"id", 1, "description", r.M.Story.Host("git"), "ip_address", r.M.PrivateIP.String(), "active", true, "paused", false, "is_shared", true, "runner_type", "instance_type", "name", "gitlab-runner", "online", true, "status", "online"}})
	case "events", "issues", "merge_requests", "snippets", "todos", "broadcast_messages", "deploy_keys", "hooks":
		if at[0] == "deploy_keys" || at[0] == "hooks" {
			say(r, 403, "403 Forbidden")
			return
		}
		list(r, nil)
	case "application", "admin", "sidekiq", "license", "features":
		say(r, 403, "403 Forbidden")
	default:
		r.JSON(404, web.O{"error", "404 Not Found"})
	}
}

func (s *server) user(r *web.Req, name string, id int) web.O {
	h := sha256.Sum256([]byte(name + "@" + r.M.Domain))
	return web.O{"id", id, "username", name, "public_email", "", "name", pick(name == "root", "Administrator", name), "state", "active", "locked", false, "avatar_url", "https://www.gravatar.com/avatar/" + hex.EncodeToString(h[:]) + "?s=80&d=identicon", "web_url", s.root() + "/" + name, "created_at", stamp(r.M.Installed.Add(5 * time.Hour)), "bio", "", "location", "", "job_title", "", "bot", false}
}

// token gives a new token to the source.
func (s *server) token(r *web.Req, o web.O) {
	t := "glpat-" + web.RandomToken(20)
	o.Set("token", t)
	w := s.own.For(r)
	if l := w.l["tokens"]; len(l) < 16 {
		w.l["tokens"] = append(l, web.O{"token", t})
	}
}

const maxThings = 32

// things lists what a source added of one kind, after what was there, and adds what it posts.
func (s *server) things(r *web.Req, kind string, make func(o web.O, id int) web.O, before []web.O) {
	o := s.own.For(r)
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.l == nil {
		o.l = map[string][]web.O{}
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		list(r, append(slices.Clone(before), o.l[kind]...))
		return
	}
	r.Command(r.Method+" "+event.Cut(r.URL.Path, 300), map[string]any{"body": event.Cut(string(r.Body), 64<<10)})
	if r.Method == http.MethodDelete {
		r.W.WriteHeader(204)
		return
	}
	o.n++
	x := web.O{"id", 40 + o.n}
	in, _ := r.In().(map[string]any)
	for k, v := range r.Form() {
		if in == nil && len(v) > 0 {
			in = map[string]any{}
		}
		if _, ok := in[k]; !ok && !strings.HasPrefix(k, "{") && k != "private_token" {
			in[k] = v[0]
		}
	}
	for _, k := range slices.Sorted(maps.Keys(in)) {
		if t, ok := in[k].(string); ok && len(x) < 40 {
			x = x.With(event.Cut(k, 60), event.Cut(t, 8<<10))
		} else if len(x) < 40 {
			x = x.With(event.Cut(k, 60), in[k] != false)
		}
	}
	x = make(x, 40+o.n)
	size := 0
	for _, v := range x {
		t, _ := v.(string)
		size += len(t) + 32
	}
	if len(o.l[kind]) < maxThings && o.size+size <= maxOwn {
		o.size += size
		o.l[kind] = append(o.l[kind], x)
	}
	r.JSON(201, x)
}

// about is a project as the API has it.
func (s *server) about(p *world.Project) web.O {
	g := p.Group()
	return web.O{"id", p.ID, "description", p.About, "name", p.Name(), "name_with_namespace", g + " / " + p.Name(), "path", p.Name(), "path_with_namespace", p.Path, "created_at", stamp(p.Created), "default_branch", "main", "tag_list", web.A{}, "topics", web.A{},
		"ssh_url_to_repo", "git@git." + s.d.Machine.Domain + ":" + p.Path + ".git", "http_url_to_repo", s.root() + "/" + p.Path + ".git", "web_url", s.root() + "/" + p.Path, "readme_url", s.root() + "/" + p.Path + "/-/blob/main/README.md", "forks_count", 0, "avatar_url", nil, "star_count", 0, "last_activity_at", stamp(p.Active),
		"namespace", s.group(g), "packages_enabled", true, "empty_repo", false, "archived", false, "visibility", "private", "issues_enabled", true, "merge_requests_enabled", true, "wiki_enabled", true, "jobs_enabled", true, "container_registry_enabled", false, "creator_id", 2, "import_status", "none", "open_issues_count", 0, "ci_config_path", "", "shared_with_groups", web.A{}, "only_allow_merge_if_pipeline_succeeds", false,
		"permissions", web.O{"project_access", nil, "group_access", web.O{"access_level", 40, "notification_level", 3}}}
}

func (s *server) group(name string) web.O {
	return web.O{"id", 4 + s.d.Machine.Seed.Int("gitlab/group/"+name, 60), "name", name, "path", name, "kind", "group", "full_path", name, "parent_id", nil, "avatar_url", nil, "web_url", s.root() + "/groups/" + name}
}

func (s *server) list(r *web.Req) {
	if r.Method == http.MethodPost {
		s.things(r, "projects", func(o web.O, id int) web.O {
			name := event.Cut(cmp.Or(web.Str(r.In(), "path"), web.Str(r.In(), "name"), r.Form().Get("name"), "project"), 200)
			return web.O{"id", id, "name", name, "path_with_namespace", who(r.M) + "/" + name, "created_at", stamp(r.Now), "default_branch", "main", "http_url_to_repo", s.root() + "/" + who(r.M) + "/" + name + ".git", "visibility", "private", "empty_repo", true}
		}, nil)
		return
	}
	var l []web.O
	all := slices.Clone(s.projects())
	slices.SortFunc(all, func(a, b *world.Project) int { return b.ID - a.ID }) // the newest first
	for _, p := range all {
		if q := strings.ToLower(r.Q("search")); !strings.Contains(strings.ToLower(p.Path+" "+p.About), q) || r.Q("visibility") != "" && r.Q("visibility") != "private" || r.Q("owned") == "true" {
			continue
		}
		o := s.about(p)
		if r.Q("simple") == "true" {
			o = o[:slices.Index(o, any("packages_enabled"))]
		}
		l = append(l, o)
	}
	list(r, l)
}

func (s *server) groups(r *web.Req, at []string) {
	var names []string
	for _, p := range s.projects() {
		if !slices.Contains(names, p.Group()) {
			names = append(names, p.Group())
		}
	}
	if len(at) == 1 {
		var l []web.O
		for _, n := range names {
			l = append(l, s.group(n).With("visibility", "private", "description", ""))
		}
		list(r, l)
		return
	}
	i := slices.IndexFunc(names, func(n string) bool { return n == at[1] || fmt.Sprint(s.group(n).Get("id")) == at[1] })
	switch {
	case i < 0:
		say(r, 404, "404 Group Not Found")
	case len(at) == 2:
		r.JSON(200, s.group(names[i]).With("visibility", "private", "description", ""))
	case at[2] == "projects":
		var l []web.O
		for _, p := range s.projects() {
			if p.Group() == names[i] {
				l = append(l, s.about(p))
			}
		}
		list(r, l)
	case at[2] == "variables":
		b := world.Bait(r.M)
		s.variables(r, "group/"+names[i], []world.Variable{{Key: "S3_ACCESS_KEY", Value: b.S3ID}, {Key: "S3_SECRET_KEY", Value: b.S3Secret, Masked: true}}, at[3:])
	case at[2] == "members":
		s.members(r)
	default:
		list(r, nil)
	}
}

func (s *server) members(r *web.Req) {
	var l []web.O
	for i, u := range world.Staff(r.M) {
		l = append(l, s.user(r, u, i+2).With("access_level", []int{50, 40, 30}[min(i, 2)], "membership_state", "active", "expires_at", nil))
	}
	list(r, l)
}

func (s *server) variables(r *web.Req, of string, l []world.Variable, at []string) {
	var out []web.O
	for _, v := range l {
		o := web.O{"variable_type", pick(v.File, "file", "env_var"), "key", v.Key, "value", v.Value, "protected", false, "masked", v.Masked, "hidden", false, "raw", false, "environment_scope", "*", "description", nil}
		if len(at) > 0 && at[0] == v.Key && r.Method == http.MethodGet {
			r.JSON(200, o)
			return
		}
		out = append(out, o)
	}
	if len(at) > 0 && r.Method == http.MethodGet {
		say(r, 404, "404 Variable Not Found")
		return
	}
	s.things(r, "variables/"+of, func(o web.O, _ int) web.O {
		return web.O{"variable_type", "env_var", "key", o.Get("key"), "value", o.Get("value"), "protected", false, "masked", false, "hidden", false, "raw", false, "environment_scope", "*", "description", nil}
	}, out)
}

// project answers for what is below one project.
func (s *server) project(r *web.Req, p *world.Project, at []string) {
	repo := s.repo(r, p)
	switch {
	case len(at) == 0:
		r.JSON(200, s.about(p))
	case at[0] == "variables":
		s.variables(r, p.Path, p.Variables, at[1:])
	case at[0] == "members":
		s.members(r)
	case at[0] == "repository" && len(at) > 1:
		s.repository(r, p, repo, at[1:])
	case at[0] == "search":
		s.search(r, []*world.Project{p})
	case at[0] == "languages":
		r.JSON(200, languages(repo))
	case at[0] == "pipelines" || at[0] == "jobs":
		s.pipelines(r, p, repo, at)
	case slices.Contains([]string{"hooks", "deploy_keys", "deploy_tokens", "access_tokens", "issues", "merge_requests", "pipeline_schedules", "triggers", "snippets", "runners", "environments", "releases", "packages", "protected_branches", "events", "registry"}, at[0]):
		s.things(r, at[0]+"/"+p.Path, func(o web.O, _ int) web.O {
			if at[0] == "access_tokens" || at[0] == "deploy_tokens" {
				s.token(r, o)
			}
			return o.With("project_id", p.ID, "created_at", stamp(r.Now))
		}, nil)
	default:
		r.JSON(404, web.O{"error", "404 Not Found"})
	}
}

// languages says how much of a repository is written in which language, in percent.
func languages(repo git.Repo) web.O {
	_, id := repo.Head()
	c, _ := repo.Commit(id)
	n, all := map[string]int{}, 0
	for f, x := range repo.Files(c.Tree) {
		l := map[string]string{".py": "Python", ".sh": "Shell", ".php": "PHP", ".js": "JavaScript", ".html": "HTML", ".css": "CSS", ".ts": "TypeScript", ".go": "Go", ".tf": "HCL", ".j2": "Jinja"}[path.Ext(f)]
		if path.Base(f) == "Dockerfile" {
			l = "Dockerfile"
		}
		if l == "" {
			continue
		}
		_, b, _ := repo.Object(x.ID)
		n[l], all = n[l]+len(b), all+len(b)
	}
	out := web.O{}
	for _, l := range slices.SortedFunc(maps.Keys(n), func(a, b string) int { return cmp.Or(n[b]-n[a], strings.Compare(a, b)) }) {
		out = append(out, l, math.Round(float64(n[l])*10000/float64(max(all, 1)))/100)
	}
	return out
}

func commitJSON(root string, c git.Commit) web.O {
	return web.O{"id", c.ID, "short_id", c.ID[:8], "created_at", stamp(c.Committer.At), "parent_ids", append([]string{}, c.Parents...), "title", c.Subject(), "message", c.Message, "author_name", c.Author.Name, "author_email", c.Author.Email, "authored_date", stamp(c.Author.At),
		"committer_name", c.Committer.Name, "committer_email", c.Committer.Email, "committed_date", stamp(c.Committer.At), "trailers", web.O{}, "web_url", root + "/-/commit/" + c.ID}
}

// repository answers for the files and commits of one.
func (s *server) repository(r *web.Req, p *world.Project, repo git.Repo, at []string) {
	ref := cmp.Or(r.Q("ref"), r.Q("ref_name"), r.Q("sha"), "main")
	id, err := repo.Resolve(event.Cut(ref, 200))
	if ref == "HEAD" {
		_, id = repo.Head()
	}
	c, err2 := repo.Commit(id)
	if (err != nil || err2 != nil) && at[0] != "branches" && at[0] != "tags" && at[0] != "commits" {
		say(r, 404, pick(at[0] == "tree", "404 Tree Not Found", "404 Commit Not Found"))
		return
	}
	defer r.Turn()()
	root := s.root() + "/" + p.Path
	write := r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete
	switch {
	case write && (at[0] == "files" || at[0] == "commits"):
		s.change(r, p, repo, at)
	case at[0] == "tree":
		s.tree(r, repo, c)
	case at[0] == "files" && len(at) > 1:
		raw := len(at) > 2 && at[len(at)-1] == "raw"
		name := strings.Join(at[1:len(at)-pick(raw, 1, 0)], "/")
		f, ok := repo.Files(c.Tree)[name]
		_, b, err := repo.Object(f.ID)
		if !ok || err != nil {
			say(r, 404, "404 File Not Found")
			return
		}
		if raw {
			r.W.Set("Content-Disposition", `inline; filename="`+url.PathEscape(path.Base(name))+`"`)
			r.Text(200, string(b))
			return
		}
		sum := sha256.Sum256(b)
		r.JSON(200, web.O{"file_name", path.Base(name), "file_path", name, "size", len(b), "encoding", "base64", "content_sha256", hex.EncodeToString(sum[:]), "ref", ref, "blob_id", f.ID, "commit_id", c.ID, "last_commit_id", c.ID, "execute_filemode", f.Mode == git.Exec, "content", base64.StdEncoding.EncodeToString(b)})
	case at[0] == "blobs" && len(at) > 1:
		kind, b, err := repo.Object(at[1])
		switch {
		case err != nil || kind != "blob":
			say(r, 404, "404 Blob Not Found")
		case len(at) > 2:
			r.Text(200, string(b))
		default:
			r.JSON(200, web.O{"size", len(b), "encoding", "base64", "content", base64.StdEncoding.EncodeToString(b), "sha", at[1]})
		}
	case at[0] == "commits" && len(at) == 1:
		var l []web.O
		for _, x := range repo.Walk([]string{id}, nil) {
			l = append(l, commitJSON(root, x))
		}
		list(r, l)
	case at[0] == "commits":
		x, err := repo.Resolve(event.Cut(at[1], 200))
		c, err2 := repo.Commit(x)
		switch {
		case err != nil || err2 != nil:
			say(r, 404, "404 Commit Not Found")
		case len(at) > 2 && at[2] == "diff":
			before := map[string]git.File{}
			if len(c.Parents) > 0 {
				if o, err := repo.Commit(c.Parents[0]); err == nil {
					before = repo.Files(o.Tree)
				}
			}
			var l []web.O
			for _, d := range repo.Between(before, repo.Files(c.Tree), func(_ string, f git.File, _ bool) []byte { _, b, _ := repo.Object(f.ID); return b }) {
				var t strings.Builder
				for _, h := range d.Hunks(3) {
					t.WriteString(h.Head() + "\n" + strings.Join(h.Lines, ""))
				}
				l = append(l, web.O{"diff", t.String(), "new_path", d.Path, "old_path", cmp.Or(d.From, d.Path), "a_mode", cmp.Or(d.Old.Mode, "0"), "b_mode", cmp.Or(d.New.Mode, "0"), "new_file", d.Old.Mode == "", "renamed_file", false, "deleted_file", d.New.Mode == ""})
			}
			list(r, l)
		default:
			r.JSON(200, commitJSON(root, c))
		}
	case at[0] == "branches" || at[0] == "tags":
		refs := repo.Refs("refs/" + pick(at[0] == "tags", "tags", "heads"))
		var l []web.O
		for _, n := range slices.Sorted(maps.Keys(refs)) {
			x, err := repo.Commit(refs[n])
			if err != nil {
				continue
			}
			name := strings.TrimPrefix(strings.TrimPrefix(n, "refs/heads/"), "refs/tags/")
			o := web.O{"name", name, "commit", commitJSON(root, x), "merged", false, "protected", name == "main", "developers_can_push", false, "developers_can_merge", false, "can_push", true, "default", name == "main", "web_url", root + "/-/tree/" + name}
			if len(at) > 1 && at[1] == name {
				r.JSON(200, o)
				return
			}
			l = append(l, o)
		}
		if len(at) > 1 {
			say(r, 404, "404 Branch Not Found")
			return
		}
		list(r, l)
	case strings.HasPrefix(at[0], "archive"):
		s.archive(r, p, repo, c)
	case at[0] == "contributors":
		n := map[string]int{}
		for _, x := range repo.Walk([]string{id}, nil) {
			n[x.Author.Name]++
		}
		var l []web.O
		for _, k := range slices.Sorted(maps.Keys(n)) {
			l = append(l, web.O{"name", k, "email", k + "@" + r.M.Domain, "commits", n[k], "additions", 0, "deletions", 0})
		}
		list(r, l)
	default:
		r.JSON(404, web.O{"error", "404 Not Found"})
	}
}

func (s *server) tree(r *web.Req, repo git.Repo, c git.Commit) {
	at := strings.Trim(r.Q("path"), "/")
	seen := map[string]bool{}
	var dirs, files []web.O
	all := repo.Files(c.Tree)
	for _, f := range slices.Sorted(maps.Keys(all)) {
		rest := f
		if at != "" {
			x, ok := strings.CutPrefix(f, at+"/")
			if !ok {
				continue
			}
			rest = x
		}
		up := strings.TrimSuffix(f, rest)
		for i := strings.IndexByte(rest, '/'); i >= 0; {
			if d := up + rest[:i]; !seen[d] {
				seen[d] = true
				h := git.ID("tree", []byte(c.Tree+d)) // of a directory that nobody can ask for by it
				dirs = append(dirs, web.O{"id", h, "name", path.Base(d), "type", "tree", "path", d, "mode", "040000"})
			}
			j := strings.IndexByte(rest[i+1:], '/')
			if r.Q("recursive") != "true" && r.Q("recursive") != "1" || j < 0 {
				break
			}
			i += 1 + j
		}
		if !strings.Contains(rest, "/") || r.Q("recursive") == "true" || r.Q("recursive") == "1" {
			files = append(files, web.O{"id", all[f].ID, "name", path.Base(f), "type", "blob", "path", f, "mode", all[f].Mode})
		}
	}
	if len(dirs)+len(files) == 0 {
		say(r, 404, "404 invalid revision or path Not Found")
		return
	}
	list(r, append(dirs, files...))
}

func (s *server) archive(r *web.Req, p *world.Project, repo git.Repo, c git.Commit) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	t := tar.NewWriter(z)
	top := p.Name() + "-main-" + c.ID + "/"
	files := repo.Files(c.Tree)
	for _, f := range slices.Sorted(maps.Keys(files)) {
		_, data, err := repo.Object(files[f].ID)
		if err != nil || b.Len() > maxPush {
			break
		}
		_ = t.WriteHeader(&tar.Header{Name: top + f, Mode: int64(pick(files[f].Mode == git.Exec, 0o775, 0o664)), Size: int64(len(data)), ModTime: c.Committer.At, Uname: "root", Gname: "root", Format: tar.FormatPAX, PAXRecords: map[string]string{"comment": c.ID}})
		_, _ = t.Write(data)
	}
	_ = t.Close()
	_ = z.Close()
	r.W.Set("Content-Disposition", `attachment; filename="`+strings.TrimSuffix(top, "/")+`.tar.gz"`)
	r.W.Send(200, "application/octet-stream", b.String())
}

// change commits what a request says to a branch, and records it as a push.
func (s *server) change(r *web.Req, p *world.Project, repo git.Repo, at []string) {
	str := func(k string) string { return cmp.Or(web.Str(r.In(), k), r.Form().Get(k)) }
	branch := event.Cut(cmp.Or(str("branch"), "main"), 200)
	was := repo.Ref("refs/heads/" + branch)
	from := was
	if from == "" {
		from = repo.Ref("refs/heads/" + cmp.Or(event.Cut(str("start_branch"), 200), "main"))
	}
	c, err := repo.Commit(from)
	if err != nil || strings.Contains(branch, "..") {
		say(r, 400, "You can only create or edit files when you are on a branch")
		return
	}
	files := repo.Files(c.Tree)
	put := func(action, name, content, encoding string) bool {
		name = path.Clean("/" + event.Cut(name, 1024))[1:]
		old, there := files[name]
		switch {
		case name == "":
			return false
		case action == "delete":
			delete(files, name)
			return there
		case action == "create" && there, action == "update" && !there:
			return false
		}
		b := []byte(content)
		if encoding == "base64" {
			b, _ = base64.StdEncoding.DecodeString(content)
		}
		id, err := repo.Put("blob", b)
		files[name] = git.File{Mode: cmp.Or(old.Mode, git.Plain), ID: id}
		return err == nil
	}
	ok := true
	if at[0] == "files" && len(at) > 1 {
		ok = put(map[string]string{http.MethodPost: "create", http.MethodPut: "update", http.MethodDelete: "delete"}[r.Method], strings.Join(at[1:], "/"), str("content"), str("encoding"))
	} else {
		l := web.List(r.In(), "actions")
		for _, a := range l[:min(len(l), 100)] {
			ok = ok && put(web.Str(a, "action"), web.Str(a, "file_path"), web.Str(a, "content"), web.Str(a, "encoding"))
		}
	}
	if !ok {
		say(r, 400, pick(r.Method == http.MethodPost, "A file with this name already exists", "A file with this name doesn't exist"))
		return
	}
	by := git.Person{Name: event.Cut(cmp.Or(str("author_name"), who(r.M)), 100), Email: event.Cut(cmp.Or(str("author_email"), who(r.M)+"@"+r.M.Domain), 200), At: r.Now.Truncate(time.Second)}
	tree, err := repo.PutTree(files)
	id := ""
	if err == nil {
		id, err = repo.PutCommit(git.Commit{Tree: tree, Parents: []string{from}, Author: by, Committer: by, Message: event.Cut(cmp.Or(str("commit_message"), "Update"), 4096) + "\n"})
	}
	if err != nil || repo.SetRef("refs/heads/"+branch, id, by, "api") != nil {
		say(r, 400, "Something went wrong when committing")
		return
	}
	s.pushed(r, p, repo, "refs/heads/"+branch, was, id, "")
	n, _ := repo.Commit(id)
	switch {
	case at[0] == "commits":
		r.JSON(201, commitJSON(s.root()+"/"+p.Path, n))
	case r.Method == http.MethodDelete:
		r.W.WriteHeader(204)
	default:
		r.JSON(pick(r.Method == http.MethodPost, 201, 200), web.O{"file_path", strings.Join(at[1:], "/"), "branch", branch})
	}
}

// search looks for words in projects and their files.
func (s *server) search(r *web.Req, in []*world.Project) {
	q := strings.ToLower(event.Cut(r.Q("search"), 200))
	if q == "" {
		r.JSON(400, web.O{"error", "search is missing"})
		return
	}
	var l []web.O
	for _, p := range in {
		if r.Q("scope") == "projects" {
			if strings.Contains(strings.ToLower(p.Path), q) {
				l = append(l, s.about(p))
			}
			continue
		}
		repo := s.repo(r, p)
		_, id := repo.Head()
		c, err := repo.Commit(id)
		if err != nil || r.Q("scope") != "blobs" {
			continue
		}
		files := repo.Files(c.Tree)
		for _, f := range slices.Sorted(maps.Keys(files)) {
			_, b, _ := repo.Object(files[f].ID)
			lines := strings.Split(string(b), "\n")
			for i, x := range lines {
				if strings.Contains(strings.ToLower(x), q) && len(l) < 200 {
					l = append(l, web.O{"basename", strings.TrimSuffix(f, path.Ext(f)), "data", strings.Join(lines[max(0, i-1):min(len(lines), i+2)], "\n") + "\n", "path", f, "filename", f, "id", nil, "ref", "main", "startline", max(1, i), "project_id", p.ID})
					break
				}
			}
		}
	}
	list(r, l)
}

// pipelines are those of the last commits of a project that has any.
func (s *server) pipelines(r *web.Req, p *world.Project, repo git.Repo, at []string) {
	_, id := repo.Head()
	var runs, jobs []web.O
	c, err := repo.Commit(id)
	f, ok := repo.Files(c.Tree)[".gitlab-ci.yml"]
	if err == nil && ok {
		_, text, _ := repo.Object(f.ID)
		var names, script []string
		for l := range strings.Lines(string(text)) {
			l = strings.TrimRight(l, "\n")
			if n, ok := strings.CutSuffix(l, ":"); ok && !strings.HasPrefix(l, " ") {
				names = append(names, n)
			} else if x, ok := strings.CutPrefix(strings.TrimSpace(l), "- "); ok {
				script = append(script, "$ "+x)
			}
		}
		for i, x := range repo.Walk([]string{id}, nil) {
			if i == 5 {
				break
			}
			n := p.ID*100 + 40 - i
			ok := r.M.Seed.Int("gitlab/run/"+x.ID, 6) > 0
			run := web.O{"id", n, "iid", 40 - i, "project_id", p.ID, "sha", x.ID, "ref", "main", "status", pick(ok, "success", "failed"), "source", "push", "created_at", stamp(x.Committer.At.Add(3 * time.Second)), "updated_at", stamp(x.Committer.At.Add(95 * time.Second)), "web_url", fmt.Sprintf("%s/%s/-/pipelines/%d", s.root(), p.Path, n)}
			runs = append(runs, run)
			for j, name := range names {
				job := web.O{"id", n*10 + j, "status", pick(ok || j == 0, "success", "failed"), "stage", name, "name", name, "ref", "main", "created_at", stamp(x.Committer.At.Add(3 * time.Second)), "duration", 20 + float64(r.M.Seed.Int("gitlab/took/"+x.ID+name, 900))/10, "user", s.user(r, x.Author.Name, 2), "commit", commitJSON(s.root()+"/"+p.Path, x), "pipeline", run, "web_url", fmt.Sprintf("%s/%s/-/jobs/%d", s.root(), p.Path, n*10+j)}
				if len(at) > 1 && at[0] == "jobs" && at[1] == strconv.Itoa(n*10+j) {
					if len(at) > 2 && at[2] == "trace" {
						r.Text(200, "Running with gitlab-runner "+r.M.Story.Release("gitlab").Version+"\n  on "+r.M.Hostname+"\nPreparing the \"shell\" executor\nUsing Shell (bash) executor...\nRunning on "+r.M.Hostname+"...\nFetching changes with git depth set to 20...\nChecking out "+x.ID[:8]+" as detached HEAD (ref is main)...\n"+strings.Join(script, "\n")+"\n"+pick(ok || j == 0, "Job succeeded", "ERROR: Job failed: exit status 1")+"\n")
						return
					}
					r.JSON(200, job)
					return
				}
				if len(at) < 3 || at[0] != "pipelines" || at[1] == strconv.Itoa(n) {
					jobs = append(jobs, job)
				}
			}
			if len(at) == 2 && at[0] == "pipelines" && at[1] == strconv.Itoa(n) {
				r.JSON(200, run)
				return
			}
		}
	}
	switch {
	case at[0] == "jobs" && len(at) == 1 || at[0] == "pipelines" && len(at) > 2:
		list(r, jobs)
	case len(at) == 1:
		list(r, runs)
	default:
		say(r, 404, "404 Not found")
	}
}
