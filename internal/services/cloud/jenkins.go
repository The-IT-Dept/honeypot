package cloud

import (
	"fmt"
	"html"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("jenkins", jenkins) } // 8080

const javaString = `"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'`

var (
	javaAssign  = regexp.MustCompile(`(?:\b(?:def|String|var)\s+)?\b([A-Za-z_]\w{0,60})\s*=\s*(\[[^\]]*\]|(?s:"""(.*?)"""|'''(.*?)''')|` + javaString + `)`)
	javaExecute = regexp.MustCompile(`(\[[^\]]+\](?:\s+as\s+String\[\])?|(?s:""".*?"""|'''.*?''')|` + javaString + `|\b[A-Za-z_]\w{0,60})\s*\)?\s*\.\s*execute\s*\(`)
	javaExec    = regexp.MustCompile(`(?:\.\s*exec|\bnew\s+ProcessBuilder|\bexecuteCommand|\bsh|\bbat)\s*\(?\s*(?:new\s+String\s*\[\s*\]\s*)?(\{[^}]+\}|\[[^\]]+\]|(?:(?:` + javaString + `)\s*,?\s*)+|\b[A-Za-z_]\w{0,60})`)
	javaWords   = regexp.MustCompile(javaString)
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
	texts := javaWords.FindAllStringIndex(src, 4096)
	for _, m := range javaExec.FindAllStringSubmatchIndex(src, 64) {
		inside := slices.ContainsFunc(texts, func(t []int) bool { return t[0] < m[0] && m[0] < t[1] }) // the "sh" of ["sh", "-c", "id"]
		if !inside {
			add(strings.TrimSpace(src[m[2]:m[3]]))
		}
	}
	return cmds
}

func jenkins(svc.Deps) *web.App {
	sessions := &web.PerSource[signedIn]{Max: 64}
	style := web.Style{Order: []string{"Date", "X-Content-Type-Options", "*", "Content-Type", "Content-Length", "Transfer-Encoding", "Connection", "Server"}, Fixed: map[string]string{"X-Content-Type-Options": "nosniff", "Server": "Jetty(10.0.18)"}, JSON: web.Compact, JSONType: "application/json;charset=utf-8",
		Bad: "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html;charset=iso-8859-1\r\nContent-Length: 54\r\nConnection: close\r\nServer: Jetty(10.0.18)\r\n\r\n<h1>Bad Message 400</h1><pre>reason: No URI specified</pre>",
		NoHost: func(n int) string {
			why := "No Host"
			if n > 1 {
				why = "Duplicate Host Header"
			}
			return fmt.Sprintf("HTTP/1.1 400 Bad Request\r\nContent-Type: text/html;charset=iso-8859-1\r\nContent-Length: %d\r\nConnection: close\r\nServer: Jetty(10.0.18)\r\n\r\n<h1>Bad Message 400</h1><pre>reason: %s</pre>", 43+len(why), why)
		}}
	page := func(r *web.Req, code int, title, main string) {
		r.W.Set("Cache-Control", "no-cache,no-store,must-revalidate")
		r.W.Set("X-Hudson-Theme", "default")
		r.W.Set("Referrer-Policy", "same-origin")
		r.W.Set("Cross-Origin-Opener-Policy", "same-origin")
		r.W.Set("X-Frame-Options", "sameorigin")
		r.W.Send(code, "text/html;charset=utf-8", `<!DOCTYPE html><html class=""><head resURL="/static/`+r.M.Seed.Hex("jenkins/static", 8)+`" data-rooturl="" data-resurl="/static/`+r.M.Seed.Hex("jenkins/static", 8)+`" data-imagesurl="/static/`+r.M.Seed.Hex("jenkins/static", 8)+`/images"><title>`+title+` [Jenkins]</title><meta name="ROBOTS" content="INDEX,NOFOLLOW"><meta name="viewport" content="width=device-width, initial-scale=1"></head><body data-model-type="hudson.model.Hudson" id="jenkins" class="yui-skin-sam two-column jenkins-`+r.M.Story.Release("jenkins").Version+`" data-version="`+r.M.Story.Release("jenkins").Version+`"><div id="page-body" class="clear"><div id="side-panel"><a href="/view/all/newJob">New Item</a> <a href="/asynchPeople/">People</a> <a href="/view/all/builds">Build History</a> <a href="/manage">Manage Jenkins</a></div><div id="main-panel">`+main+`</div></div><footer class="page-footer jenkins-mobile-hide"><a href="https://www.jenkins.io/" class="jenkins-button jenkins_ver">Jenkins `+r.M.Story.Release("jenkins").Version+`</a></footer></body></html>`)
	}
	crumb := func(r *web.Req) string { return r.M.Seed.Hex("jenkins/crumb/"+r.Sess.Src.Addr().String(), 64) }
	// run answers a script.
	run := func(r *web.Req) string {
		var out strings.Builder
		runScript(r.Context(), r, r.Form().Get("script"), "jenkins script", func(s string) error { out.WriteString(s); return nil })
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
	cookie := func(r *web.Req) string { return "JSESSIONID." + r.M.Seed.Hex("jenkins/cookie", 8) }
	who := func(r *web.Req) string {
		if u := credentialed(r); u != "" {
			return u
		}
		if c, err := r.Cookie(cookie(r)); err == nil {
			return sessions.For(r).user(c.Value)
		}
		return ""
	}
	missing := func(r *web.Req) {
		page(r, 404, "Oops!", `<div class="error-description"><h1>Oops!</h1><h2>A problem occurred while processing the request.</h2><p>Not Found</p></div>`)
	}
	build := func(r *web.Req) {
		name := r.Arg("job")
		if jobConfig(r, name) == "" {
			missing(r)
			return
		}
		runJob(r, name, who(r))
		r.W.Set("Location", "http://"+r.Host+"/queue/item/"+r.M.Seed.Digits("jenkins/queue", 3)+"/")
		r.W.WriteHeader(201)
	}
	job := func(do func(r *web.Req, name, conf string)) web.Handler {
		return func(r *web.Req) {
			if conf := jobConfig(r, r.Arg("job")); conf != "" {
				do(r, r.Arg("job"), conf)
				return
			}
			missing(r)
		}
	}
	ran := func(do func(*web.Req, world.JenkinsBuild)) web.Handler {
		return job(func(r *web.Req, name, _ string) {
			if x, ok := findBuild(r, name, r.Arg("n")); ok {
				do(r, x)
				return
			}
			missing(r)
		})
	}
	signIn := func(r *web.Req, code int, alert string) {
		page(r, code, "Sign in", `<h1>Sign in to Jenkins</h1>`+alert+`<form method="post" name="login" action="j_spring_security_check"><input autofocus="autofocus" name="j_username" id="j_username" type="text"><input name="j_password" id="j_password" type="password"><input name="from" type="hidden"><button type="submit" name="Submit" class="jenkins-button jenkins-button--primary">Sign in</button></form>`)
	}
	info := func(r *web.Req) {
		l := web.A{}
		for _, n := range jobNames(r) {
			if r.Q("tree") != "" { // which may ask for more than there is without it
				l = append(l, jobJSON(r, n, true))
			} else {
				l = append(l, web.O{"_class", "hudson.model.FreeStyleProject", "name", n, "url", jobURL(r, n), "color", jobColour(r, n)})
			}
		}
		tell(r, web.O{"_class", "hudson.model.Hudson", "assignedLabels", web.A{web.O{"name", "built-in"}}, "mode", "NORMAL", "nodeDescription", "the Jenkins controller's built-in node", "nodeName", "", "numExecutors", 2, "description", nil, "jobs", l, "overallLoad", web.O{}, "primaryView", web.O{"_class", "hudson.model.AllView", "name", "all", "url", "http://" + r.Host + "/"}, "quietDownReason", nil, "quietingDown", false, "slaveAgentPort", 50000, "unlabeledLoad", web.O{"_class", "jenkins.model.UnlabeledLoadStatistics"}, "url", "http://" + r.Host + "/", "useCrumbs", true, "useSecurity", false, "views", web.A{web.O{"_class", "hudson.model.AllView", "name", "all", "url", "http://" + r.Host + "/"}}})
	}
	cli := &jenkinsCLI{sides: map[string]*cliSide{}, who: who}
	return &web.App{Style: style, MaxBody: 1 << 20, Live: func(r *http.Request) bool {
		return r.Method == http.MethodPost && r.URL.Path == "/cli" && r.Header.Get("Side") == "upload"
	}, Room: web.Uploads(32<<20, "/pluginManager/"), Missing: missing,
		Before: func(r *web.Req) bool {
			r.W.Set("Expires", "Thu, 01 Jan 1970 00:00:00 GMT")
			r.W.Set("X-Hudson", "1.395")
			r.W.Set("X-Jenkins", r.M.Story.Release("jenkins").Version)
			r.W.Set("X-Jenkins-Session", r.M.Seed.Hex("jenkins/session", 8))
			return true
		},
		Routes: []web.Route{
			web.Icon("/favicon.ico", "jenkins.ico"),
			web.On("GET", "/", func(r *web.Req) {
				var b strings.Builder
				b.WriteString(`<h1>Dashboard</h1><table id="projectstatus" class="jenkins-table sortable"><tr><th>S</th><th>W</th><th>Name</th></tr>`)
				for _, j := range jobNames(r) {
					n := html.EscapeString(j)
					b.WriteString(`<tr id="job_` + n + `"><td>` + jobColour(r, j) + `</td><td></td><td><a href="job/` + n + `/" class="jenkins-table__link model-link inside"><span>` + n + `</span></a></td></tr>`)
				}
				page(r, 200, "Dashboard", b.String()+"</table>")
			}),
			web.On("GET", "/login", func(r *web.Req) { signIn(r, 200, "") }),
			web.On("GET", "/loginError", func(r *web.Req) {
				signIn(r, 401, `<div class="alert alert-danger">Invalid username or password</div>`)
			}),
			web.On("POST", "/j_spring_security_check", func(r *web.Req) {
				f := r.Form()
				if !r.Login(f.Get("j_username"), f.Get("j_password"), "jenkins") {
					r.Redirect(302, "http://"+r.Host+"/loginError")
					return
				}
				id := "node0" + strings.ToLower(web.RandomToken(26)) + ".node0"
				sessions.For(r).keep(id, f.Get("j_username"))
				r.W.Set("Set-Cookie", cookie(r)+"="+id+"; Path=/; HttpOnly; SameSite=Lax")
				r.Redirect(302, "http://"+r.Host+"/")
			}),
			web.On("GET,POST", "/script", script), web.On("POST", "/scriptText", scriptText), web.On("GET,POST", "/manage/script", script), web.On("GET,POST", "/computer/{node}/script", script), web.On("POST", "/computer/{node}/scriptText", scriptText),
			web.On("GET", "/api/json", info), web.On("GET", "/api/python", info),
			web.On("GET", "/crumbIssuer/api/json", func(r *web.Req) {
				r.JSON(200, web.O{"_class", "hudson.security.csrf.DefaultCrumbIssuer", "crumb", crumb(r), "crumbRequestField", "Jenkins-Crumb"})
			}),
			web.On("GET", "/whoAmI/api/json", func(r *web.Req) {
				u := who(r)
				tell(r, web.O{"_class", "hudson.security.WhoAmI", "anonymous", u == "", "authenticated", true, "authorities", web.A{pick(u == "", "anonymous", "authenticated")}, "name", pick(u == "", "anonymous", u)})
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
				why := ""
				if from := jobConfig(r, r.Q("from")); jobConfig(r, n) != "" {
					why = "A job already exists with the name ‘" + n + "’"
				} else if r.Q("mode") == "copy" && from == "" {
					why = "No such job: " + event.Cut(r.Q("from"), 100)
				} else if !keepJob(r, n, pick(r.Q("mode") == "copy", from, string(r.Body))) {
					why = pick(n == "", "No name is specified", "‘"+n+"’ is an unsafe name")
				}
				if why != "" {
					r.W.Set("X-Error", why)
					page(r, 400, "Error", `<h1>Error</h1><p>`+html.EscapeString(why)+`</p>`)
					return
				}
				r.W.WriteHeader(200)
			}),
			web.On("POST,GET", "/job/{job}/build", build), web.On("POST,GET", "/job/{job}/buildWithParameters", build),
			web.On("GET", "/job/{job}/", job(func(r *web.Req, name, _ string) {
				n := html.EscapeString(name)
				page(r, 200, n, `<h1 class="job-index-headline page-headline">`+n+`</h1><a href="build">Build Now</a> <a href="configure">Configure</a>`)
			})),
			web.On("GET", "/job/{job}/config.xml", job(func(r *web.Req, _, conf string) { r.W.Send(200, "application/xml", conf) })),
			web.On("POST", "/job/{job}/config.xml", job(func(r *web.Req, name, _ string) {
				r.Log(event.Event{Kind: event.Command, Command: "update job " + name, Data: map[string]any{"config": string(r.Body)}})
				keepJob(r, name, string(r.Body))
				r.W.WriteHeader(200)
			})),
			web.On("POST", "/job/{job}/doDelete", job(func(r *web.Req, name, _ string) {
				r.Command("delete job "+name, nil)
				dropJob(r, name)
				r.Redirect(302, "http://"+r.Host+"/")
			})),
			web.On("GET", "/job/{job}/api/json", job(func(r *web.Req, name, _ string) { tell(r, jobJSON(r, name, r.Q("tree") != "")) })),
			web.On("GET", "/job/{job}/{n}/", ran(func(r *web.Req, x world.JenkinsBuild) {
				n := html.EscapeString(x.Job) + " #" + strconv.Itoa(x.N)
				page(r, 200, n, `<h1 class="build-caption page-headline">`+pick(x.OK, "Success", "Failed")+` Build #`+strconv.Itoa(x.N)+` (`+x.At.UTC().Format("Jan 2, 2006, 3:04:05 PM")+`)</h1><a href="console">Console Output</a>`)
			})),
			web.On("GET", "/job/{job}/{n}/console", ran(func(r *web.Req, x world.JenkinsBuild) {
				page(r, 200, html.EscapeString(x.Job)+" #"+strconv.Itoa(x.N)+" Console", `<h1 class="build-caption page-headline">Console Output</h1><pre class="console-output">`+html.EscapeString(buildLog(r, x))+`</pre>`)
			})),
			web.On("GET", "/job/{job}/{n}/consoleText", ran(func(r *web.Req, x world.JenkinsBuild) { r.W.Send(200, "text/plain;charset=utf-8", buildLog(r, x)) })),
			web.On("GET,POST", "/job/{job}/{n}/logText/progressiveText", ran(func(r *web.Req, x world.JenkinsBuild) {
				text := buildLog(r, x)
				from, _ := strconv.Atoi(r.Q("start"))
				r.W.Set("X-Text-Size", strconv.Itoa(len(text)))
				r.W.Send(200, "text/plain;charset=utf-8", text[min(max(from, 0), len(text)):])
			})),
			web.On("GET", "/job/{job}/{n}/api/json", ran(func(r *web.Req, x world.JenkinsBuild) { tell(r, buildJSON(r, x, true)) })),
			web.On("GET", "/queue/api/json", func(r *web.Req) {
				tell(r, web.O{"_class", "hudson.model.Queue", "discoverableItems", web.A{}, "items", web.A{}})
			}),
			web.On("GET", "/pluginManager/api/json", func(r *web.Req) {
				l := web.A{}
				for range world.JenkinsPlugins {
					l = append(l, web.O{})
				}
				if d := r.Q("depth"); d != "" && d != "0" || strings.Contains(r.Q("tree"), "plugins") {
					l = web.A{}
					for _, p := range world.JenkinsPlugins {
						l = append(l, web.O{"active", true, "backupVersion", nil, "bundled", false, "deleted", false, "dependencies", web.A{}, "detached", false, "downgradable", false, "enabled", true, "hasUpdate", false, "longName", p[2], "minimumJavaVersion", "11", "pinned", false, "requiredCoreVersion", "2.387.3", "shortName", p[0], "supportsDynamicLoad", "MAYBE", "url", "https://plugins.jenkins.io/" + p[0], "version", p[1]})
					}
				}
				tell(r, web.O{"_class", "hudson.LocalPluginManager", "plugins", l})
			}),
			web.On("GET", "/computer/api/json", func(r *web.Req) {
				tell(r, web.O{"_class", "hudson.model.ComputerSet", "busyExecutors", 0, "computer", web.A{web.O{"_class", "hudson.model.Hudson$MasterComputer", "actions", web.A{}, "assignedLabels", web.A{web.O{"name", "built-in"}}, "description", "the Jenkins controller's built-in node", "displayName", "Built-In Node", "executors", web.A{web.O{}, web.O{}}, "icon", "symbol-computer", "iconClassName", "symbol-computer", "idle", true, "jnlpAgent", false, "launchSupported", true, "loadStatistics", web.O{"_class", "hudson.model.Label$1"}, "manualLaunchAllowed", true, "monitorData", web.O{"hudson.node_monitors.ArchitectureMonitor", "Linux (amd64)"}, "numExecutors", 2, "offline", false, "offlineCause", nil, "offlineCauseReason", "", "oneOffExecutors", web.A{}, "temporarilyOffline", false}}, "displayName", "Nodes", "totalExecutors", 2})
			}),
			web.On("GET", "/systemInfo", func(r *web.Req) {
				var b strings.Builder
				table := func(title string, l [][2]string) {
					b.WriteString(`<h2>` + title + `</h2><table class="jenkins-table sortable"><thead><tr><th initialSortDir="down">Name</th><th>Value</th></tr></thead><tbody>`)
					for _, x := range l {
						b.WriteString(`<tr><td>` + html.EscapeString(x[0]) + `</td><td>` + html.EscapeString(x[1]) + `</td></tr>`)
					}
					b.WriteString(`</tbody></table>`)
				}
				table("System Properties", javaProps(r.M))
				env := jenkinsEnv(r.M)
				var l [][2]string
				for _, k := range slices.Sorted(maps.Keys(env)) {
					l = append(l, [2]string{k, env[k]})
				}
				table("Environment Variables", l)
				page(r, 200, "System Information", `<h1>System Information</h1>`+b.String())
			}),
			// The jar is Jenkins' own and cannot be here.
			web.On("GET,HEAD", "/jnlpJars/{jar}", func(r *web.Req) {
				r.Command("download "+r.Arg("jar"), nil)
				missing(r)
			}),
			web.On("POST", "/cli", cli.post), web.On("GET", "/cli/ws", cli.socket),
			web.On("GET", "/cli/", func(r *web.Req) {
				page(r, 200, "Jenkins CLI", `<h1>Jenkins CLI</h1><p>You can access various features in Jenkins through a command-line tool. See <a href="https://www.jenkins.io/doc/book/managing/cli/">the documentation</a> for more details of this feature. To get started, download <a href="/jnlpJars/jenkins-cli.jar">jenkins-cli.jar</a>, and run it as follows:</p><pre>java -jar jenkins-cli.jar -s http://`+html.EscapeString(r.Host)+`/ help</pre>`)
			}),
		}}
}
