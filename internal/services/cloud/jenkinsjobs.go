package cloud

import (
	"html"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The jobs are where Jenkins has them, in files under its home: those that the machine came with, and what a source
// makes, builds and deletes.
const (
	jenkinsJobs = world.JenkinsHome + "/jobs"

	jenkinsMade   = 16 // jobs a source may add
	jenkinsBuilds = 10 // builds that are kept of each
)

// jobNames lists the jobs by name.
func jobNames(r *web.Req) (l []string) {
	files := jenkinsFS(r)
	dirs, err := files.ReadDir(jenkinsJobs)
	if err != nil {
		return nil
	}
	for _, d := range dirs {
		if _, err := files.Stat(jenkinsJobs + "/" + d.Name + "/config.xml"); err == nil && len(l) < 3+jenkinsMade {
			l = append(l, d.Name)
		}
	}
	slices.SortStableFunc(l, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return l
}

// jobConfig is the config.xml of a job, or "" if there is no such job.
func jobConfig(r *web.Req, name string) string {
	if name == "" || strings.ContainsAny(name, "/\x00") || strings.Trim(name, ".") == "" {
		return ""
	}
	b, _ := jenkinsFS(r).ReadFile(jenkinsJobs + "/" + name + "/config.xml")
	return string(b[:min(len(b), 64<<10)])
}

// keepJob makes a job or changes it, and reports whether the name was one.
func keepJob(r *web.Req, name, conf string) bool {
	if name == "" || strings.ContainsAny(name, "?*/\\%!@#$^&|<>[]:;\x00\n") || strings.Trim(name, ".") == "" {
		return false
	}
	files, dir, all := jenkinsFS(r), jenkinsJobs+"/"+name, jobNames(r)
	if slices.Contains(all, name) || len(all) < 3+jenkinsMade {
		if !slices.Contains(all, name) {
			_ = files.MkdirAll(dir+"/builds", 0o755)
			_ = files.WriteFile(dir+"/nextBuildNumber", []byte("1\n"), 0o644)
			_ = files.WriteFile(dir+"/builds/legacyIds", nil, 0o644)
		}
		_ = files.WriteFile(dir+"/config.xml", []byte(event.Cut(conf, 32<<10)), 0o644)
	}
	return true
}

func dropJob(r *web.Req, name string) {
	if jobConfig(r, name) != "" {
		_ = jenkinsFS(r).RemoveAll(jenkinsJobs + "/" + name)
	}
}

// builds lists the numbers of the builds of a job, the last first.
func builds(r *web.Req, name string) (l []int) {
	dirs, _ := jenkinsFS(r).ReadDir(jenkinsJobs + "/" + name + "/builds")
	for _, d := range dirs {
		if n, err := strconv.Atoi(d.Name); err == nil && n > 0 {
			l = append(l, n)
		}
	}
	slices.SortFunc(l, func(a, b int) int { return b - a })
	return l[:min(len(l), 2*jenkinsBuilds)]
}

func readBuild(r *web.Req, name string, n int) world.JenkinsBuild {
	b, _ := jenkinsFS(r).ReadFile(jenkinsJobs + "/" + name + "/builds/" + strconv.Itoa(n) + "/build.xml")
	return world.ReadJenkinsBuild(name, n, b)
}

// findBuild takes a number or one of the permalinks.
func findBuild(r *web.Req, name, which string) (x world.JenkinsBuild, ok bool) {
	for _, n := range builds(r, name) {
		x = readBuild(r, name, n)
		switch which {
		case strconv.Itoa(n), "lastBuild", "lastCompletedBuild":
			return x, true
		case "lastSuccessfulBuild", "lastStableBuild":
			if x.OK {
				return x, true
			}
		case "lastFailedBuild", "lastUnsuccessfulBuild":
			if !x.OK {
				return x, true
			}
		}
	}
	return world.JenkinsBuild{}, false
}

func buildLog(r *web.Req, x world.JenkinsBuild) string {
	b, _ := jenkinsFS(r).ReadFile(jenkinsJobs + "/" + x.Job + "/builds/" + strconv.Itoa(x.N) + "/log")
	return string(b[:min(len(b), 64<<10)])
}

// runJob runs the shell steps of a job as a build of its own.
func runJob(r *web.Req, name, user string) world.JenkinsBuild {
	files, conf, home := jenkinsFS(r), jobConfig(r, name), jenkinsJobs+"/"+name
	x := world.JenkinsBuild{Job: name, User: user, N: 1, At: r.Now, OK: true}
	if l := builds(r, name); len(l) > 0 {
		x.N = l[0] + 1
		for _, old := range l[min(len(l), jenkinsBuilds-1):] {
			_ = files.RemoveAll(home + "/builds/" + strconv.Itoa(old))
		}
	}
	r.Command("build "+name, map[string]any{"parameters": r.Form().Encode()})
	dir := world.JenkinsHome + "/workspace/" + name
	_ = files.MkdirAll(dir, 0o755)
	who := user
	if who == "" {
		who = "anonymous"
	}
	out := "Started by user " + who + "\nRunning as SYSTEM\nBuilding on the built-in node in workspace " + dir + "\n"
	if strings.Contains(conf, "hudson.plugins.git.GitSCM") { // which this machine cannot reach
		_, u, _ := strings.Cut(conf, "<url>")
		u, _, _ = strings.Cut(u, "</url>")
		out += "The recommended git tool is: NONE\nFetching changes from the remote Git repository\n > git config remote.origin.url " + html.UnescapeString(u) + " # timeout=10\nFetching upstream changes from " + html.UnescapeString(u) + "\n > git --version # timeout=10\n > git --version # 'git version 2.43.0'\n"
	}
	for i := 0; i < 8 && x.OK; i++ {
		_, rest, more := strings.Cut(conf, "<command>")
		if !more {
			break
		}
		var cmd string
		cmd, conf, _ = strings.Cut(rest, "</command>")
		out += "[" + name + "] $ /bin/sh -xe /tmp/jenkins" + r.M.Seed.Digits("jenkins/tmp/"+name, 19) + ".sh\n"
		text, code := jenkinsOutput(r, "cd "+web.Quote(dir)+"\nset -xe\n"+strings.ReplaceAll(html.UnescapeString(cmd), "\r", ""), "jenkins build")
		out += text
		x.OK = code == 0
	}
	if !x.OK {
		out += "Build step 'Execute shell' marked build as failure\n"
	}
	x.Log = event.Cut(out, 32<<10) + "Finished: " + x.Result() + "\n"
	x.Took = time.Since(r.Now)
	at := home + "/builds/" + strconv.Itoa(x.N)
	_ = files.MkdirAll(at, 0o755)
	_ = files.WriteFile(at+"/log", []byte(x.Log), 0o644)
	_ = files.WriteFile(at+"/build.xml", []byte(x.XML(r.M.Story.Release("jenkins").Version)), 0o644)
	_ = files.WriteFile(home+"/nextBuildNumber", []byte(strconv.Itoa(x.N+1)+"\n"), 0o644)
	return x
}

func jobURL(r *web.Req, name string) string {
	return "http://" + r.Host + "/job/" + url.PathEscape(name) + "/"
}

func jobColour(r *web.Req, name string) string {
	x, ok := findBuild(r, name, "lastBuild")
	return pick(!ok, "notbuilt", pick(x.OK, "blue", "red"))
}

// buildJSON is what the API says of a build, or its short form as others refer to it.
func buildJSON(r *web.Req, x world.JenkinsBuild, full bool) web.O {
	n := strconv.Itoa(x.N)
	at := jobURL(r, x.Job) + n + "/"
	if !full {
		return web.O{"_class", "hudson.model.FreeStyleBuild", "number", x.N, "url", at}
	}
	cause := web.O{"_class", "hudson.model.Cause$UserIdCause", "shortDescription", "Started by user " + pick(x.User == "", "anonymous", x.User), "userId", pick[any](x.User == "", nil, x.User), "userName", pick(x.User == "", "anonymous", x.User)}
	return web.O{"_class", "hudson.model.FreeStyleBuild", "actions", web.A{web.O{"_class", "hudson.model.CauseAction", "causes", web.A{cause}}}, "artifacts", web.A{}, "building", false, "description", nil, "displayName", "#" + n, "duration", x.Took.Milliseconds(), "estimatedDuration", x.Took.Milliseconds(), "executor", nil,
		"fullDisplayName", x.Job + " #" + n, "id", n, "inProgress", false, "keepLog", false, "number", x.N, "queueId", x.N, "result", x.Result(), "timestamp", x.At.UnixMilli(), "url", at, "builtOn", "", "changeSet", web.O{"_class", "hudson.scm.EmptyChangeLogSet", "items", web.A{}, "kind", nil}, "culprits", web.A{}}
}

// jobJSON is what the API says of a job. With deep its builds are told in full, for the tree parameter to choose from.
func jobJSON(r *web.Req, name string, deep bool) web.O {
	find := func(which string) any {
		if x, ok := findBuild(r, name, which); ok {
			return buildJSON(r, x, deep)
		}
		return nil
	}
	all, first := web.A{}, any(nil)
	next := 1
	for i, n := range builds(r, name) {
		first = buildJSON(r, readBuild(r, name, n), deep)
		if all = append(all, first); i == 0 {
			next = n + 1
		}
	}
	last := find("lastBuild")
	return web.O{"_class", "hudson.model.FreeStyleProject", "actions", web.A{web.O{}, web.O{}}, "description", "", "displayName", name, "displayNameOrNull", nil, "fullDisplayName", name, "fullName", name, "name", name, "url", jobURL(r, name), "buildable", true, "builds", all, "color", jobColour(r, name),
		"firstBuild", first, "healthReport", web.A{}, "inQueue", false, "keepDependencies", false, "lastBuild", last, "lastCompletedBuild", last, "lastFailedBuild", find("lastFailedBuild"), "lastStableBuild", find("lastStableBuild"), "lastSuccessfulBuild", find("lastSuccessfulBuild"), "lastUnstableBuild", nil, "lastUnsuccessfulBuild", find("lastUnsuccessfulBuild"), "nextBuildNumber", next, "property", web.A{}, "queueItem", nil,
		"concurrentBuild", false, "disabled", false, "downstreamProjects", web.A{}, "labelExpression", nil, "scm", web.O{"_class", "hudson.scm.NullSCM"}, "upstreamProjects", web.A{}}
}

// treeSpec is the tree parameter of Jenkins' API: name[inner names]{from,to},… where * is every name.
type treeSpec struct {
	name     string
	inner    []treeSpec
	from, to int // of a list; to is -1 without an end
}

// parseTree reads the parameter. ok is false when it is not one.
func parseTree(s string) (l []treeSpec, ok bool) {
	left := 256 // names
	var read func(depth int) ([]treeSpec, bool)
	read = func(depth int) (l []treeSpec, ok bool) {
		for {
			i := strings.IndexAny(s, ",[]{")
			if i < 0 {
				i = len(s)
			}
			x := treeSpec{name: s[:i], to: -1}
			s = s[i:]
			if left--; left < 0 || x.name == "" || depth > 16 {
				return nil, false
			}
			if strings.HasPrefix(s, "[") {
				s = s[1:]
				if x.inner, ok = read(depth + 1); !ok || !strings.HasPrefix(s, "]") {
					return nil, false
				}
				s = s[1:]
			}
			if strings.HasPrefix(s, "{") {
				r, rest, closed := strings.Cut(s[1:], "}")
				a, b, two := strings.Cut(r, ",")
				if x.from, _ = strconv.Atoi(a); !closed || x.from < 0 {
					return nil, false
				}
				if n, err := strconv.Atoi(b); err == nil {
					x.to = n
				}
				if !two {
					x.to = x.from + 1
				}
				s = rest
			}
			l = append(l, x)
			if !strings.HasPrefix(s, ",") {
				return l, true
			}
			s = s[1:]
		}
	}
	l, ok = read(0)
	return l, ok && s == ""
}

// prune leaves of v what the tree names. Everything keeps its class.
func prune(v any, l []treeSpec) any {
	switch t := v.(type) {
	case web.O:
		out := web.O{}
		for i := 0; i+1 < len(t); i += 2 {
			k, _ := t[i].(string)
			j := slices.IndexFunc(l, func(x treeSpec) bool { return x.name == k || x.name == "*" })
			if k == "_class" {
				out = append(out, k, t[i+1])
			} else if j >= 0 {
				x := l[j]
				in := t[i+1]
				if a, ok := in.(web.A); ok {
					end := len(a)
					if x.to >= 0 {
						end = min(end, x.to)
					}
					in = a[min(x.from, end):end]
				}
				out = append(out, k, prune(in, x.inner))
			}
		}
		return out
	case web.A:
		out := make(web.A, 0, len(t))
		for _, x := range t {
			out = append(out, prune(x, l))
		}
		return out
	}
	return v
}

// tell sends an answer of the API, or the part of it that the request asks for.
func tell(r *web.Req, v web.O) {
	s := r.Q("tree")
	if s == "" {
		r.JSON(200, v)
		return
	}
	l, ok := parseTree(s[:min(len(s), 8<<10)])
	if !ok {
		r.W.Send(400, "text/html;charset=utf-8", "<html><head><title>Error 400 Bad Request</title></head><body><h2>HTTP ERROR 400 Malformed tree expression: "+html.EscapeString(event.Cut(s, 300))+"</h2></body></html>")
		return
	}
	r.JSON(200, prune(v, l))
}

// signedIn knows who has a session, by its cookie.
type signedIn struct {
	mu  sync.Mutex
	who map[string]string
}

const mostSessions = 64

func (s *signedIn) keep(cookie, user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.who == nil || len(s.who) >= mostSessions {
		s.who = map[string]string{}
	}
	s.who[cookie] = event.Cut(user, 100)
}

func (s *signedIn) user(cookie string) string { s.mu.Lock(); defer s.mu.Unlock(); return s.who[cookie] }

// credentialed is the user whose name and password a request brings, if they are right.
func credentialed(r *web.Req) string {
	if u, p, ok := r.BasicAuth(); ok && r.Deps.Access.Password(r.Sess.Src.Addr(), u, p, u == "admin") {
		return event.Cut(u, 100)
	}
	return ""
}
