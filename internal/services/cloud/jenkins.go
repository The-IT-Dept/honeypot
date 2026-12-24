package cloud

import (
	"html"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("jenkins", jenkins) } // 8080

const jenkinsVersion = "2.441" // the last with the file read through the CLI that scanners look for

const javaString = `"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'`

var (
	javaAssign  = regexp.MustCompile(`(?:\b(?:def|String|var)\s+)?\b([A-Za-z_]\w{0,60})\s*=\s*(\[[^\]]*\]|(?s:"""(.*?)"""|'''(.*?)''')|` + javaString + `)`)
	javaExecute = regexp.MustCompile(`(\[[^\]]+\](?:\s+as\s+String\[\])?|(?s:""".*?"""|'''.*?''')|` + javaString + `|\b[A-Za-z_]\w{0,60})\s*\)?\s*\.\s*execute\s*\(`)
	javaExec    = regexp.MustCompile(`(?:\.\s*exec|\bnew\s+ProcessBuilder|\bexecuteCommand|\bsh|\bbat)\s*\(?\s*(?:new\s+String\s*\[\s*\]\s*)?(\{[^}]+\}|\[[^\]]+\]|(?:(?:` + javaString + `)\s*,?\s*)+|\b[A-Za-z_]\w{0,60})`)
	javaWords   = regexp.MustCompile(javaString)
	javaPrint   = regexp.MustCompile(`\bprintln?\b|\bout\s*<<|\.text\b|\.getText\(|\bconsumeProcessOutput|\bwaitForProcessOutput|\binputStream\b|\bgetInputStream`)
	javaSay     = regexp.MustCompile(`\bprintln?\s*\(?\s*(` + javaString + `)\s*\)?\s*(?:;|\n|$)`)
	javaUnquote = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\'`, `'`, `\n`, "\n", `\r`, "\r", `\t`, "\t", `\$`, "$", `\/`, "/")
)

// javaCommands lists the command lines that Groovy or Java source would run, as far as they stand in it plainly. The
// source is never evaluated.
func javaCommands(src string) (cmds []string) {
	src = src[:min(len(src), 128<<10)]
	named := map[string]string{}
	for _, m := range javaAssign.FindAllStringSubmatch(src, 64) {
		named[m[1]] = m[2]
	}
	seen := map[string]bool{}
	add := func(s string) {
		if v, ok := named[s]; ok {
			s = v
		}
		if s == "" || !strings.ContainsAny(s[:1], `"'[{`) {
			return
		}
		var words []string
		if t := strings.Trim(s, s[:1]); strings.HasPrefix(s, `"""`) || strings.HasPrefix(s, `'''`) {
			words = []string{javaUnquote.Replace(t)}
		} else {
			for _, w := range javaWords.FindAllString(s, 64) {
				words = append(words, javaUnquote.Replace(w[1:len(w)-1]))
			}
		}
		line := strings.Join(words, "")
		if len(words) > 1 {
			line = web.Join(words)
		}
		if line != "" && !seen[line] && len(cmds) < 16 {
			seen[line] = true
			cmds = append(cmds, line)
		}
	}
	for _, m := range javaExecute.FindAllStringSubmatch(src, 16) {
		add(strings.TrimSpace(m[1]))
	}
	for _, m := range javaExec.FindAllStringSubmatch(src, 16) {
		add(strings.TrimSpace(m[1]))
	}
	return cmds
}

type jobs struct {
	mu     sync.Mutex
	config map[string]string // the source's own jobs
	log    map[string]string // of their last builds
}

func jenkins(svc.Deps) *web.App {
	store := &web.PerSource[jobs]{Max: 64}
	style := web.Style{Order: []string{"Date", "X-Content-Type-Options", "*", "Content-Type", "Content-Length", "Transfer-Encoding", "Connection", "Server"}, Fixed: map[string]string{"X-Content-Type-Options": "nosniff", "Server": "Jetty(10.0.18)"}, JSON: web.Compact, JSONType: "application/json;charset=utf-8",
		Bad: "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html;charset=iso-8859-1\r\nContent-Length: 54\r\nConnection: close\r\nServer: Jetty(10.0.18)\r\n\r\n<h1>Bad Message 400</h1><pre>reason: No URI specified</pre>"}
	page := func(r *web.Req, code int, title, main string) {
		r.W.Set("Cache-Control", "no-cache,no-store,must-revalidate")
		r.W.Set("X-Hudson-Theme", "default")
		r.W.Set("Referrer-Policy", "same-origin")
		r.W.Set("Cross-Origin-Opener-Policy", "same-origin")
		r.W.Set("X-Frame-Options", "sameorigin")
		r.W.Send(code, "text/html;charset=utf-8", `<!DOCTYPE html><html class=""><head resURL="/static/`+r.M.Seed.Hex("jenkins/static", 8)+`" data-rooturl="" data-resurl="/static/`+r.M.Seed.Hex("jenkins/static", 8)+`" data-imagesurl="/static/`+r.M.Seed.Hex("jenkins/static", 8)+`/images"><title>`+title+` [Jenkins]</title><meta name="ROBOTS" content="INDEX,NOFOLLOW"><meta name="viewport" content="width=device-width, initial-scale=1"></head><body data-model-type="hudson.model.Hudson" id="jenkins" class="yui-skin-sam two-column jenkins-`+jenkinsVersion+`" data-version="`+jenkinsVersion+`"><div id="page-body" class="clear"><div id="side-panel"><a href="/view/all/newJob">New Item</a> <a href="/asynchPeople/">People</a> <a href="/view/all/builds">Build History</a> <a href="/manage">Manage Jenkins</a></div><div id="main-panel">`+main+`</div></div><footer class="page-footer jenkins-mobile-hide"><a href="https://www.jenkins.io/" class="jenkins-button jenkins_ver">Jenkins `+jenkinsVersion+`</a></footer></body></html>`)
	}
	crumb := func(r *web.Req) string { return r.M.Seed.Hex("jenkins/crumb/"+r.Sess.Src.Addr().String(), 64) }
	// run answers a script: what it printed, then what it came to.
	run := func(r *web.Req) string {
		src := r.Form().Get("script")
		cmds := javaCommands(src)
		r.Log(event.Event{Kind: event.Command, Command: event.Cut(src, 16<<10), Data: map[string]any{"language": "groovy", "commands": cmds}, Tags: []string{"exploit"}})
		var out strings.Builder
		for _, c := range cmds {
			s, _ := r.Output(c, "jenkins script")
			if javaPrint.MatchString(src) {
				out.WriteString(s)
			}
		}
		if len(cmds) == 0 {
			for _, m := range javaSay.FindAllStringSubmatch(src, 64) {
				out.WriteString(javaUnquote.Replace(m[1][1:len(m[1])-1]) + "\n")
			}
			if strings.Contains(src, "Jenkins.instance.getVersion") || strings.Contains(src, "Jenkins.VERSION") {
				out.WriteString(jenkinsVersion + "\n")
			}
		} else if !javaPrint.MatchString(src) {
			out.WriteString("Result: Process[pid=" + r.M.Seed.Digits("jenkins/pid/"+web.RandomHex(4), 5) + ", exitValue=\"not exited\"]\n")
		}
		return out.String()
	}
	scriptText := func(r *web.Req) { r.W.Send(200, "text/plain;charset=utf-8", run(r)) }
	script := func(r *web.Req) {
		form := `<h1>Script Console</h1><p>Type in an arbitrary <a href="https://www.groovy-lang.org">Groovy script</a> and execute it on the server. Useful for trouble-shooting and diagnostics. Use the 'println' command to see the output.</p><form action="script" method="post"><textarea id="script" name="script" class="script">` + html.EscapeString(event.Cut(r.Form().Get("script"), 8192)) + `</textarea><input type="hidden" name="Jenkins-Crumb" value="` + crumb(r) + `"><button name="Submit" class="jenkins-button jenkins-button--primary">Run</button></form>`
		if r.Method == http.MethodPost {
			form += `<h2>Result</h2><pre>` + html.EscapeString(run(r)) + `</pre>`
		}
		page(r, 200, "Script Console", form)
	}
	type job struct{ name, url, color, class string }
	list := func(r *web.Req) []job {
		u := "http://" + r.Host + "/job/"
		l := []job{{"deploy-inference", u + "deploy-inference/", "blue", "org.jenkinsci.plugins.workflow.job.WorkflowJob"}, {"nightly-eval", u + "nightly-eval/", "blue", "hudson.model.FreeStyleProject"}, {"train-image", u + "train-image/", "red", "org.jenkinsci.plugins.workflow.job.WorkflowJob"}}
		s := store.For(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		for k := range s.config {
			l = append(l, job{k, u + k + "/", "notbuilt", "hudson.model.FreeStyleProject"})
		}
		return l
	}
	missing := func(r *web.Req) {
		page(r, 404, "Oops!", `<div class="error-description"><h1>Oops!</h1><h2>A problem occurred while processing the request.</h2><p>Not Found</p></div>`)
	}
	// build runs the shell steps of a job.
	build := func(r *web.Req) {
		s := store.For(r)
		name := event.Cut(r.Arg("job"), 100)
		s.mu.Lock()
		conf := s.config[name]
		s.mu.Unlock()
		r.Command("build "+name, map[string]any{"parameters": r.Form().Encode()})
		out := "Started by user anonymous\nRunning as SYSTEM\nBuilding on the built-in node in workspace /var/lib/jenkins/workspace/" + name + "\n"
		for i := 0; i < 8; i++ {
			_, rest, ok := strings.Cut(conf, "<command>")
			if !ok {
				break
			}
			var cmd string
			cmd, conf, _ = strings.Cut(rest, "</command>")
			cmd = html.UnescapeString(cmd)
			text, code := r.Output(cmd, "jenkins build")
			out += "[" + name + "] $ /bin/sh -xe /tmp/jenkins" + r.M.Seed.Digits("jenkins/tmp/"+name, 19) + ".sh\n+ " + strings.TrimSpace(cmd) + "\n" + text
			if code != 0 {
				out += "Build step 'Execute shell' marked build as failure\nFinished: FAILURE\n"
				break
			}
		}
		if !strings.HasSuffix(out, "FAILURE\n") {
			out += "Finished: SUCCESS\n"
		}
		s.mu.Lock()
		if s.log == nil {
			s.log = map[string]string{}
		}
		if len(s.log) < 16 {
			s.log[name] = event.Cut(out, 32<<10)
		}
		s.mu.Unlock()
		r.W.Set("Location", "http://"+r.Host+"/queue/item/"+r.M.Seed.Digits("jenkins/queue", 3)+"/")
		r.W.WriteHeader(201)
	}
	info := func(r *web.Req) {
		l := web.A{}
		for _, j := range list(r) {
			l = append(l, web.O{"_class", j.class, "name", j.name, "url", j.url, "color", j.color})
		}
		r.JSON(200, web.O{"_class", "hudson.model.Hudson", "assignedLabels", web.A{web.O{"name", "built-in"}}, "mode", "NORMAL", "nodeDescription", "the Jenkins controller's built-in node", "nodeName", "", "numExecutors", 2, "description", nil, "jobs", l, "overallLoad", web.O{}, "primaryView", web.O{"_class", "hudson.model.AllView", "name", "all", "url", "http://" + r.Host + "/"}, "quietDownReason", nil, "quietingDown", false, "slaveAgentPort", 50000, "unlabeledLoad", web.O{"_class", "jenkins.model.UnlabeledLoadStatistics"}, "url", "http://" + r.Host + "/", "useCrumbs", true, "useSecurity", false, "views", web.A{web.O{"_class", "hudson.model.AllView", "name", "all", "url", "http://" + r.Host + "/"}}})
	}
	return &web.App{Style: style, MaxBody: 1 << 20, Missing: missing,
		Before: func(r *web.Req) bool {
			r.W.Set("Expires", "Thu, 01 Jan 1970 00:00:00 GMT")
			r.W.Set("X-Hudson", "1.395")
			r.W.Set("X-Jenkins", jenkinsVersion)
			r.W.Set("X-Jenkins-Session", r.M.Seed.Hex("jenkins/session", 8))
			return true
		},
		Routes: []web.Route{
			web.On("GET", "/", func(r *web.Req) {
				var b strings.Builder
				b.WriteString(`<h1>Dashboard</h1><table id="projectstatus" class="jenkins-table sortable"><tr><th>S</th><th>W</th><th>Name</th></tr>`)
				for _, j := range list(r) {
					n := html.EscapeString(j.name)
					b.WriteString(`<tr id="job_` + n + `"><td>` + j.color + `</td><td></td><td><a href="job/` + n + `/" class="jenkins-table__link model-link inside"><span>` + n + `</span></a></td></tr>`)
				}
				page(r, 200, "Dashboard", b.String()+"</table>")
			}),
			web.On("GET", "/login", func(r *web.Req) {
				page(r, 200, "Sign in", `<h1>Sign in to Jenkins</h1><form method="post" name="login" action="j_spring_security_check"><input autofocus="autofocus" name="j_username" id="j_username" type="text"><input name="j_password" id="j_password" type="password"><input name="from" type="hidden"><button type="submit" name="Submit" class="jenkins-button jenkins-button--primary">Sign in</button></form>`)
			}),
			web.On("POST", "/j_spring_security_check", func(r *web.Req) {
				f := r.Form()
				r.Login(f.Get("j_username"), f.Get("j_password"), "jenkins")
				r.W.Set("Set-Cookie", "JSESSIONID."+r.M.Seed.Hex("jenkins/cookie", 8)+"=node0"+strings.ToLower(web.RandomToken(26))+".node0; Path=/; HttpOnly; SameSite=Lax")
				r.Redirect(302, "http://"+r.Host+"/")
			}),
			web.On("GET,POST", "/script", script), web.On("POST", "/scriptText", scriptText), web.On("GET,POST", "/manage/script", script), web.On("GET,POST", "/computer/{node}/script", script), web.On("POST", "/computer/{node}/scriptText", scriptText),
			web.On("GET", "/api/json", info), web.On("GET", "/api/python", info),
			web.On("GET", "/crumbIssuer/api/json", func(r *web.Req) {
				r.JSON(200, web.O{"_class", "hudson.security.csrf.DefaultCrumbIssuer", "crumb", crumb(r), "crumbRequestField", "Jenkins-Crumb"})
			}),
			web.On("GET", "/whoAmI/api/json", func(r *web.Req) {
				r.JSON(200, web.O{"_class", "hudson.security.WhoAmI", "anonymous", true, "authenticated", true, "authorities", web.A{"anonymous"}, "name", "anonymous"})
			}),
			web.On("GET", "/asynchPeople/", func(r *web.Req) {
				page(r, 200, "People", `<h1>People</h1><p>`+world.Staff(r.M)[0]+`</p><p>`+world.Staff(r.M)[1]+`</p>`)
			}),
			web.On("GET", "/manage", func(r *web.Req) {
				page(r, 200, "Manage Jenkins", `<h1>Manage Jenkins</h1><a href="script">Script Console</a> <a href="/credentials/">Credentials</a> <a href="/pluginManager/">Plugins</a>`)
			}),
			web.On("POST", "/createItem", func(r *web.Req) {
				n := event.Cut(r.Q("name"), 100)
				r.Log(event.Event{Kind: event.Command, Command: "create job " + n, Data: map[string]any{"config": string(r.Body)}})
				if n == "" || strings.ContainsAny(n, "/<>?*%") {
					r.W.Set("X-Error", "No name is specified")
					missing(r)
					return
				}
				s := store.For(r)
				s.mu.Lock()
				if s.config == nil {
					s.config = map[string]string{}
				}
				if len(s.config) < 16 {
					s.config[n] = event.Cut(string(r.Body), 32<<10)
				}
				s.mu.Unlock()
				r.W.WriteHeader(200)
			}),
			web.On("POST,GET", "/job/{job}/build", build), web.On("POST,GET", "/job/{job}/buildWithParameters", build),
			web.On("GET", "/job/{job}/{n}/consoleText", func(r *web.Req) {
				s := store.For(r)
				s.mu.Lock()
				out, ok := s.log[r.Arg("job")]
				s.mu.Unlock()
				if !ok {
					missing(r)
					return
				}
				r.W.Send(200, "text/plain;charset=utf-8", out)
			}),
			web.On("GET", "/job/{job}/", func(r *web.Req) {
				for _, j := range list(r) {
					if j.name == r.Arg("job") {
						n := html.EscapeString(j.name)
						page(r, 200, n, `<h1 class="job-index-headline page-headline">`+n+`</h1><a href="build">Build Now</a> <a href="configure">Configure</a>`)
						return
					}
				}
				missing(r)
			}),
			web.On("POST", "/cli", func(r *web.Req) { // the CLI, whose @file arguments read files
				args := printable(string(r.Body))
				r.Log(event.Event{Kind: event.Command, Command: "jenkins-cli " + args, Data: map[string]any{"side": r.Header.Get("Side")}, Tags: []string{"exploit"}})
				if r.Header.Get("Side") == "download" {
					r.Stream("application/octet-stream", "\x00")
					r.Sleep(cliWait)
					return
				}
				r.W.WriteHeader(200)
			}),
		}}
}
