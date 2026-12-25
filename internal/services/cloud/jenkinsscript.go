package cloud

import (
	"bytes"
	"context"
	"io/fs"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/cloud/groovy"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// jenkinsPlugins are the short name, version and long name of what is installed.
var jenkinsPlugins = [][3]string{{"ant", "497.v94e7d9fffa_b_9", "Ant Plugin"}, {"credentials", "1319.v7eb_51b_3a_c97b_", "Credentials Plugin"}, {"credentials-binding", "642.v737c34dea_6c2", "Credentials Binding Plugin"}, {"git", "5.2.1", "Git plugin"}, {"git-client", "4.6.0", "Git client plugin"},
	{"mailer", "463.vedf8358e006b_", "Mailer Plugin"}, {"matrix-auth", "3.2.1", "Matrix Authorization Strategy Plugin"}, {"plain-credentials", "143.v1b_df8b_d3b_e48", "Plain Credentials Plugin"}, {"script-security", "1326.vdb_c154de8669", "Script Security Plugin"},
	{"ssh-credentials", "308.ve4497b_ccd8f4", "SSH Credentials Plugin"}, {"ssh-slaves", "2.948.vb_8050d697fec", "SSH Build Agents plugin"}, {"workflow-aggregator", "596.v8c21c963d92d", "Pipeline"}, {"workflow-cps", "3853.vb_a_490d892963", "Pipeline: Groovy"}, {"ws-cleanup", "0.45", "Workspace Cleanup Plugin"}}

// jenkinsUser is whom Jenkins runs as, if the machine knows it.
func jenkinsUser(m *identity.Machine) (name string, uid, gid int) {
	for _, a := range world.Accounts(m) {
		if a.Name == "jenkins" {
			return a.Name, a.UID, a.GID
		}
	}
	return "root", 0, 0
}

func jenkinsFS(r *web.Req) *vfs.FS {
	_, uid, gid := jenkinsUser(r.M)
	return r.Deps.Homes.For(shell.HomeKey(r.Sess.Src.Addr())).As(uid, gid)
}

// jenkinsOutput runs a command as Jenkins' user and returns both its streams.
func jenkinsOutput(r *web.Req, src, via string) (string, int) {
	b := &web.Buffer{Max: 1 << 20}
	user, _, _ := jenkinsUser(r.M)
	st := web.Run(r.Context(), r.Deps, r.Sess, src, web.Cmd{Via: via, User: user, Env: jenkinsEnv(r.M), Out: b})
	return b.String(), st
}

func jenkinsEnv(m *identity.Machine) map[string]string {
	user, _, _ := jenkinsUser(m)
	return map[string]string{"HOME": world.JenkinsHome, "JENKINS_HOME": world.JenkinsHome, "LANG": "C.UTF-8", "LOGNAME": user, "USER": user, "SHELL": "/bin/bash", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "JENKINS_WAR": "/usr/share/java/jenkins.war"}
}

// javaProps are the system properties of the JVM.
func javaProps(m *identity.Machine) [][2]string {
	user, _, _ := jenkinsUser(m)
	return [][2]string{{"executable-war", "/usr/share/java/jenkins.war"}, {"file.encoding", "UTF-8"}, {"file.separator", "/"}, {"java.awt.headless", "true"}, {"java.class.path", "/usr/share/java/jenkins.war"}, {"java.home", "/usr/lib/jvm/java-21-openjdk-amd64"}, {"java.io.tmpdir", "/tmp"},
		{"java.runtime.name", "OpenJDK Runtime Environment"}, {"java.specification.version", "21"}, {"java.vendor", "Ubuntu"}, {"java.version", world.Java.Version}, {"java.vm.name", "OpenJDK 64-Bit Server VM"}, {"line.separator", "\n"}, {"os.arch", "amd64"}, {"os.name", "Linux"}, {"os.version", m.Versions.Kernel},
		{"path.separator", ":"}, {"user.dir", "/"}, {"user.home", world.JenkinsHome}, {"user.language", "en"}, {"user.name", user}, {"user.timezone", "Etc/UTC"}}
}

// scriptTrace is how a script's exception goes on below its first line.
const scriptTrace = "\n\tat Script1.run(Script1.groovy:{line})\n\tat groovy.lang.GroovyShell.evaluate(GroovyShell.java:574)\n\tat groovy.lang.GroovyShell.evaluate(GroovyShell.java:612)\n\tat groovy.lang.GroovyShell.evaluate(GroovyShell.java:583)\n\tat hudson.util.RemotingDiagnostics$Script.call(RemotingDiagnostics.java:149)\n\tat hudson.util.RemotingDiagnostics$Script.call(RemotingDiagnostics.java:118)\n\tat hudson.remoting.LocalChannel.call(LocalChannel.java:47)\n\tat hudson.util.RemotingDiagnostics.executeGroovy(RemotingDiagnostics.java:115)\n"

// runScript runs Groovy source. What the interpreter does not know is searched for plain commands instead, which run
// without an answer that could be wrong.
func runScript(ctx context.Context, r *web.Req, src, via string, out func(string) error) groovy.Result {
	r.Log(event.Event{Kind: event.Command, Command: event.Cut(src, 16<<10), Data: map[string]any{"language": "groovy", "commands": javaCommands(src), "via": via}, Tags: []string{"exploit"}})
	ran := map[string]bool{}
	h := scriptHost(ctx, r, via, out, func(line string) { ran[line] = true })
	var res groovy.Result
	budget.Work(ctx, 10*time.Second, func(ctx context.Context) {
		run, fetch := h.Run, h.Fetch
		h.Ctx = ctx
		h.Run = func(argv []string, dir string) (string, string, int) { defer budget.Away(ctx)(); return run(argv, dir) }
		h.Fetch = func(u string) (string, bool) { defer budget.Away(ctx)(); return fetch(u) }
		res = groovy.Run(h, src)
	})
	switch b := res.Bad; {
	case res.Gave:
		if len(ran) > 0 {
			break // it got to what matters
		}
		for _, c := range javaCommands(src) {
			s, _ := jenkinsOutput(r, c, via)
			_ = out(s)
		}
	case b != nil:
		line := max(b.Line, 1)
		_ = out(b.String() + strings.Replace(scriptTrace, "{line}", strconv.Itoa(line), 1))
	case res.Shown:
		_ = out("Result: " + res.Value + "\n")
	}
	return res
}

func scriptHost(ctx context.Context, r *web.Req, via string, out func(string) error, ran func(line string)) groovy.Host {
	files := jenkinsFS(r)
	user, _, _ := jenkinsUser(r.M)
	env := jenkinsEnv(r.M)
	run := func(line, dir string, quiet bool) (string, string, int) {
		o, e := &web.Buffer{Max: 1 << 20}, &web.Buffer{Max: 256 << 10}
		st := web.Run(ctx, r.Deps, r.Sess, line, web.Cmd{Via: via, User: user, Dir: dir, Env: env, Out: o, Err: e, Quiet: quiet})
		return o.String(), e.String(), st
	}
	return groovy.Host{Ctx: ctx, Out: out, Env: env, Now: func() time.Time { return time.Now().UTC() },
		Run: func(argv []string, dir string) (string, string, int) {
			line := web.Join(argv)
			ran(line)
			return run(line, dir, false)
		},
		Dial: func(host string, port int64) string { // as the shell would: refused, unreachable, or there
			to := net.JoinHostPort(host, strconv.FormatInt(port, 10))
			ran("connect " + to)
			r.Log(event.Event{Kind: event.Forward, Data: map[string]any{"target": to, "via": via}})
			_, e, st := run("bash -c "+web.Quote("exec 3<>/dev/tcp/"+host+"/"+strconv.FormatInt(port, 10)), "", true)
			for _, why := range []string{"Name or service not known", "No route to host", "Connection refused", "Connection timed out"} {
				if strings.Contains(e, why) {
					return why
				}
			}
			if st != 0 {
				return "Connection timed out"
			}
			return ""
		},
		Fetch: func(u string) (string, bool) {
			line := "curl -fsSL " + web.Quote(u)
			if x, err := url.Parse(u); err == nil && x.Scheme == "file" {
				b, err := files.ReadFile(x.Path)
				return string(b), err == nil
			}
			ran(line)
			o, _, st := run(line, "", false)
			return o, st == 0
		},
		Prop: func(name string) (string, bool) {
			switch name {
			case "host.name":
				return r.M.Hostname, true
			case "host.address":
				return r.M.PrivateIP.String(), true
			}
			for _, p := range javaProps(r.M) {
				if p[0] == name {
					return p[1], true
				}
			}
			return "", false
		},
		Class: func(class, member string, args []any) (any, bool) { return jenkinsClass(r, class, member, args) },
		Read: func(name string) ([]byte, error) {
			i, err := files.Stat(name)
			if err != nil {
				return nil, err
			}
			if i.Mode.IsDir() {
				return nil, fs.ErrInvalid
			}
			b, err := files.ReadFile(name)
			return bytes.Clone(b[:min(len(b), 1<<20)]), err
		},
		Stat: func(name string) (groovy.Stat, error) {
			i, err := files.Stat(name)
			if err != nil {
				return groovy.Stat{}, err
			}
			return groovy.Stat{Mode: i.Mode, Size: i.Len(), Time: i.MTime}, nil
		},
		List: func(name string) (l []string, err error) {
			d, err := files.ReadDir(name)
			for _, i := range d {
				l = append(l, i.Name)
			}
			return l, err
		},
		Write: func(name string, b []byte, add bool) error {
			if add {
				return files.AppendFile(name, b, 0o644)
			}
			return files.WriteFile(name, b, 0o644)
		},
		Del: files.RemoveAll,
	}
}

// jenkinsClass answers for the classes of Jenkins and its plugins that scripts use.
func jenkinsClass(r *web.Req, class, member string, args []any) (any, bool) {
	secret := func(s string) *groovy.Obj {
		sealed := world.JenkinsSeal(r.M, s)
		return &groovy.Obj{Class: "hudson.util.Secret", Str: s, Props: map[string]any{"plainText": s, "encryptedValue": sealed}}
	}
	text := func() string {
		if len(args) == 0 {
			return ""
		}
		s, _ := args[0].(string)
		return s
	}
	creds := func() any {
		l := groovy.NewList()
		for _, c := range world.JenkinsCredentials(r.M) {
			p := map[string]any{"id": c.ID, "description": c.Description, "scope": "GLOBAL"}
			if c.User != "" {
				p["username"] = c.User
			}
			switch {
			case strings.HasSuffix(c.Class, "UserPrivateKey"):
				p["privateKey"], p["privateKeys"], p["passphrase"] = c.Secret, groovy.NewList(c.Secret), nil
			case c.User != "":
				p["password"] = secret(c.Secret)
			default:
				p["secret"] = secret(c.Secret)
			}
			l.L = append(l.L, &groovy.Obj{Class: c.Class, Str: c.Class + "@" + r.M.Seed.Hex("jenkins/hash/"+c.ID, 8), Props: p})
		}
		return l
	}
	switch class {
	case "Jenkins", "Hudson":
		switch member {
		case "instance", "getInstance", "get", "getInstanceOrNull", "getActiveInstance":
			return jenkinsRoot(r), true
		case "VERSION", "getVersion", "version":
			return r.M.Story.Release("jenkins").Version, true
		}
	case "Secret":
		switch member {
		case "decrypt":
			if s, ok := world.JenkinsOpen(r.M, text()); ok {
				return secret(s), true
			}
			return nil, true
		case "fromString":
			if s, ok := world.JenkinsOpen(r.M, text()); ok {
				return secret(s), true
			}
			return secret(text()), true
		case "toString":
			return text(), true
		}
	case "CredentialsProvider":
		if member == "lookupCredentials" || member == "lookupCredentialsInItemGroup" {
			return creds(), true
		}
	case "SystemCredentialsProvider":
		if member == "getInstance" || member == "instance" {
			return &groovy.Obj{Class: "com.cloudbees.plugins.credentials.SystemCredentialsProvider", Props: map[string]any{"credentials": creds()}}, true
		}
	case "User":
		if member == "getAll" || member == "all" {
			return groovy.NewList(&groovy.Obj{Class: "hudson.model.User", Str: "admin", Props: map[string]any{"id": "admin", "fullName": "admin"}}), true
		}
	}
	return nil, false
}

func jenkinsRoot(r *web.Req) *groovy.Obj {
	jobs, plugins := groovy.NewList(), groovy.NewList()
	for _, n := range world.JenkinsJobs(r.M) {
		jobs.L = append(jobs.L, &groovy.Obj{Class: "hudson.model.FreeStyleProject", Str: "hudson.model.FreeStyleProject@" + r.M.Seed.Hex("jenkins/hash/"+n, 8) + "[" + n + "]", Props: map[string]any{"name": n, "fullName": n, "displayName": n, "buildable": true, "disabled": false}})
	}
	for _, p := range jenkinsPlugins {
		plugins.L = append(plugins.L, &groovy.Obj{Class: "hudson.PluginWrapper", Str: "Plugin:" + p[0], Props: map[string]any{"shortName": p[0], "version": p[1], "longName": p[2], "displayName": p[2], "active": true, "enabled": true}})
	}
	node := &groovy.Obj{Class: "hudson.model.Hudson$MasterComputer", Str: "hudson.model.Hudson$MasterComputer@" + r.M.Seed.Hex("jenkins/hash/node", 8), Props: map[string]any{"name": "", "displayName": "Built-In Node", "online": true, "hostName": r.M.Hostname, "numExecutors": int32(2)}}
	return &groovy.Obj{Class: "hudson.model.Hudson", Str: "hudson.model.Hudson@" + r.M.Seed.Hex("jenkins/hash/root", 8), Props: map[string]any{
		"version": r.M.Story.Release("jenkins").Version, "items": jobs, "allItems": jobs, "jobNames": groovy.NewList(), "computers": groovy.NewList(node), "nodes": groovy.NewList(), "rootDir": world.JenkinsHome, "rootUrl": "http://" + r.Host + "/", "rootPath": world.JenkinsHome,
		"pluginManager": &groovy.Obj{Class: "hudson.LocalPluginManager", Props: map[string]any{"plugins": plugins}}, "useSecurity": false, "slaveAgentPort": int32(50000), "numExecutors": int32(2), "nodeName": "",
	}, Call: func(name string, _ []any) (any, bool) {
		switch name {
		case "getAllItems", "getItems":
			return jobs, true
		case "save", "doSafeRestart", "safeRestart", "setSecurityRealm", "setAuthorizationStrategy", "reload":
			return nil, true
		}
		return nil, false
	}}
}
