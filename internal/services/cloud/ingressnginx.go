package cloud

import (
	"cmp"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

func init() { web.Register("ingress-nginx", ingressNginx) } // 8443, TLS

// ingressNginx is the webhook with which ingress-nginx looks at an Ingress before the cluster takes it. Up to 1.11.4 it
// put what is in the annotations into a configuration as it was and had nginx test that, for anybody who asked
// (CVE-2025-1974). The test really went on to load libraries; ours says what nginx says when it finds none.
func ingressNginx(d svc.Deps) *web.App {
	review := func(r *web.Req) {
		v, err := web.Parse(r.Body)
		in, _ := v.(web.O)
		switch {
		case err != nil || web.Str(in, "kind") == "" || web.Str(in, "apiVersion") == "": // what Go cannot decode
			r.Bare(400, "")
			return
		case web.Str(in, "kind") != "AdmissionReview" || web.Str(in, "apiVersion") != "admission.k8s.io/v1" || web.Str(in, "request", "kind", "kind") != "Ingress" || web.Str(in, "request", "kind", "group") != "networking.k8s.io":
			r.Bare(500, "")
			return
		}
		ask, _ := in.Get("request").(web.O)
		answer := web.O{"uid", web.Str(ask, "uid")}
		o, _ := ask.Get("object").(web.O)
		bad := ingressFault(r, o)
		if !r.Work(time.Duration(180+r.M.Seed.Int("ingress/test", 90)) * time.Millisecond) { // nginx reads its whole configuration
			return
		}
		if bad == "" {
			answer = append(answer, "allowed", true)
		} else {
			answer = append(answer, "allowed", false, "status", web.O{"metadata", web.O{}, "status", "Failure", "message", bad, "reason", "BadRequest", "code", 400})
		}
		// The answer is the question again, with what the program's own type has.
		whole := web.O{}
		for _, k := range []string{"uid", "kind", "resource", "subResource", "requestKind", "requestResource", "requestSubResource", "name", "namespace", "operation", "userInfo", "object", "oldObject", "dryRun", "options"} {
			x := ask.Get(k)
			switch {
			case x == nil && slices.Contains([]string{"kind", "resource"}, k), x == nil && k == "userInfo":
				x = web.O{}
			case x == nil && !slices.Contains([]string{"object", "oldObject", "options"}, k):
				continue
			}
			whole = append(whole, k, x)
		}
		r.W.Send(200, "text/plain; charset=utf-8", web.Go.JSON(web.O{"kind", "AdmissionReview", "apiVersion", "admission.k8s.io/v1", "request", whole, "response", answer})+"\n")
	}
	return &web.App{Style: web.GoHTTP.Waits(10*time.Second, 120*time.Second), TLS: web.TLSFor(d.Machine, certs.Webhook), MaxBody: 3 << 20, Missing: review}
}

// flaws are the annotations whose text came into the configuration as it was, and what that is known as.
var flaws = map[string]string{
	"auth-url": "cve-2025-24514", "auth-tls-match-cn": "cve-2025-1097", "mirror-target": "cve-2025-1098", "mirror-host": "cve-2025-1098", "auth-method": "cve-2026-1580", "rewrite-target": "cve-2026-3288",
}

// directive is a line of nginx's configuration at the end of another: its name and what follows. That begins with
// something else than a space, or a text of nothing but spaces could be read in a thousand ways, all of which count.
var directive = regexp.MustCompile(`(?:^|[;{}\n])[ \t\r]*([a-z_][a-z0-9_]{2,40})[ \t]+([^;{}\n \t][^;{}\n]{0,999})[;{]`)

// ingressFault is what the test of the configuration for an Ingress would find, if there is anything. What somebody put into it is recorded.
func ingressFault(r *web.Req, o web.O) string {
	if o == nil {
		return "unexpected end of JSON input"
	}
	if class := cmp.Or(web.Str(o, "spec", "ingressClassName"), web.Str(o, "metadata", "annotations", "kubernetes.io/ingress.class"), "nginx"); class != "nginx" {
		return "" // some other controller's
	}
	type text struct{ name, in string }
	var l []text
	notes, _ := web.At(o, "metadata", "annotations").(web.O)
	for i := 0; i+1 < len(notes) && i < 200; i += 2 {
		k, _ := notes[i].(string)
		s, _ := notes[i+1].(string)
		note, ok := strings.CutPrefix(k, cluster.IngressNote)
		if ok && strings.HasSuffix(note, "-snippet") {
			return event.Cut(k, 300) + " annotation cannot be used. Snippet directives are disabled by the Ingress administrator"
		}
		if ok {
			l = append(l, text{note, s})
		}
	}
	l = append(l, text{"uid", web.Str(o, "metadata", "uid")})
	rules := web.List(o, "spec", "rules")
	for _, x := range rules[:min(len(rules), 100)] {
		l = append(l, text{"host", web.Str(x, "host")})
		paths := web.List(x, "http", "paths")
		for _, p := range paths[:min(len(paths), 100)] {
			l = append(l, text{"path", web.Str(p, "path")})
		}
	}
	for _, t := range l {
		if !strings.ContainsAny(t.in, "\n;{}") {
			continue
		}
		if budget.Rest(r.Context()) != nil { // each takes some milliseconds
			return ""
		}
		t.in = event.Cut(t.in, 64<<10)
		for _, m := range directive.FindAllStringSubmatchIndex(t.in, 32) {
			name, arg := t.in[m[2]:m[3]], strings.Trim(strings.TrimSpace(t.in[m[4]:m[5]]), `"'`)
			before := t.in[:m[2]]
			top := strings.Count(before, "}")-strings.Count(before, "{") >= pick(t.name == "auth-tls-match-cn", 2, 3) // out of the location, unless it was in none, the server and http
			file := fmt.Sprintf("/tmp/nginx/nginx-cfg%d", 100_000_000+r.Now.UnixNano()/1000%3_000_000_000)
			says := nginxSays(name, arg, fmt.Sprintf(" in %s:%d", file, 480+r.M.Seed.Int("ingress/line", 90)), top)
			if says == "" {
				continue
			}
			tags := []string{"cve-2025-1974"}
			if n := flaws[t.name]; n != "" {
				tags = append(tags, n)
			} else if t.name == "uid" {
				tags = append(tags, "cve-2025-1098")
			} else if t.name == "path" {
				tags = append(tags, "cve-2026-24512")
			}
			r.Log(event.Event{Kind: event.Command, Command: event.Cut(name+" "+arg, 1000), Tags: append([]string{"exploit"}, tags...), Data: map[string]any{"tool": "ingress-nginx admission", "manifest": event.Cut(string(r.Body), 32<<10)}})
			return nginxFailed(r, file, says)
		}
	}
	return ""
}

// nginxSays is nginx's complaint of a directive that somebody brings, "" if it has none.
func nginxSays(name, arg, file string, top bool) string {
	switch name {
	case "load_module":
		return pick(top, `"load_module" directive is specified too late`, `"load_module" directive is not allowed here`) + file
	case "ssl_engine":
		if !top {
			return `"ssl_engine" directive is not allowed here` + file
		}
		lib, why := arg, "No such file or directory"
		if !strings.HasPrefix(arg, "/") {
			lib = "/usr/lib/engines-3/" + arg
		}
		if s := path.Clean(lib); slices.Contains([]string{"/etc/passwd", "/etc/hostname", "/etc/hosts", "/etc/nginx/nginx.conf"}, s) {
			why = "Exec format error"
		}
		const dso = "error:12800067:DSO support routines::could not load the shared library"
		return fmt.Sprintf("ENGINE_by_id(%q) failed (SSL: %s:filename(%s): Error loading shared library %s: %s %s error:13000084:engine routines::dso not found error:13000074:engine routines::no such engine:id=%s)", arg, dso, lib, lib, why, dso, arg)
	case "set", "return", "proxy_pass", "rewrite", "location", "include", "access_log", "error_log", "root", "alias", "server_name", "listen", "if", "add_header", "proxy_set_header", "default_type", "content_by_lua_block", "server", "upstream", "map", "http", "events", "internal", "deny", "allow":
		return ""
	}
	return `unknown directive "` + name + `"` + file
}

// nginxFailed is what the webhook makes of a test that failed.
func nginxFailed(r *web.Req, file, says string) string {
	pid := 40 + r.Now.Unix()%9000
	const rule = "-------------------------------------------------------------------------------"
	return fmt.Sprintf("\n%s\nError: exit status 1\n%s [emerg] %d#%d: %s\nnginx: [emerg] %s\nnginx: configuration file %s test failed\n\n%s\n", rule, r.Now.UTC().Format("2006/01/02 15:04:05"), pid, pid, says, says, file, rule)
}
