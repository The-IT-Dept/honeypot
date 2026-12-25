package sys

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/web/php"
	"github.com/the-it-dept/honeypot/internal/services/web/phpinfo"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { unix.ServePHP = servePHP }

const (
	phpCLI  = "8.3.6"
	maxForm = 1 << 20 // of a request to one of the visitor's own pages
)

// servePHP is the web server in php, which is how a page of theirs with a shell in it is put on a port by hand.
func servePHP(ctx context.Context, p *shell.Proc) int {
	at, _ := optionOf(p.Args, "-S")
	dir, given := optionOf(p.Args, "-t")
	host, port, _ := strings.Cut(at, ":")
	n, ok := portOf(port)
	if !ok {
		warn(p, "Invalid address: %s", clip(at, 200))
		return 1
	}
	root := p.Path(dir)
	if i, err := p.FS.Stat(root); given && (err != nil || !i.Mode.IsDir()) {
		warn(p, "Directory %s does not exist.", clip(dir, 1000))
		return 1
	}
	router := ""
	if last := p.Args[len(p.Args)-1]; len(p.Args) > 1 && !strings.HasPrefix(last, "-") && last != at && last != dir {
		router = p.Path(last)
	}
	a, err := netip.ParseAddr(host)
	if err != nil && host != "localhost" {
		warn(p, "[%s] Failed to listen on %s (reason: php_network_getaddresses: getaddrinfo for %s failed: Name or service not known)", phpTime(p), clip(at, 200), clip(host, 200))
		return 1
	} else if err != nil {
		a = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	l, bad := hark(p, a, n, 4096)
	if bad != "" {
		warn(p, "[%s] Failed to listen on %s (reason: %s)", phpTime(p), clip(at, 200), bad)
		return 1
	}
	defer l.Close()
	warn(p, "[%s] PHP %s Development Server (http://%s) started", phpTime(p), phpCLI, at)
	for {
		c, from, ok := pickUp(ctx, l)
		if !ok {
			return 130
		}
		warn(p, "[%s] %s Accepted", phpTime(p), from)
		phpAnswer(ctx, p, c, from, root, router)
		warn(p, "[%s] %s Closing", phpTime(p), from)
	}
}

func phpTime(p *shell.Proc) string { return p.Now().UTC().Format("Mon Jan 02 15:04:05 2006") }

// phpAnswer serves one connection, which is for one request.
func phpAnswer(ctx context.Context, p *shell.Proc, c net.Conn, from netip.AddrPort, root, router string) {
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	q, err := http.ReadRequest(bufio.NewReader(io.LimitReader(c, 2*maxForm)))
	if err != nil {
		return
	}
	if budget.From(ctx).Charge(maxForm) != nil {
		return
	}
	defer budget.From(ctx).Release(maxForm)
	body, _ := io.ReadAll(io.LimitReader(q.Body, maxForm))
	head := "Host: " + clip(q.Host, 300) + "\r\nDate: " + p.Now().UTC().Format(http.TimeFormat) + "\r\nConnection: close\r\n"
	said := func(code int, why string) {
		warn(p, "[%s] %s [%d]: %s %s%s", phpTime(p), from, code, q.Method, event.Safe(clip(q.RequestURI, 2000)), why)
	}
	name := path.Clean("/" + q.URL.Path)
	file := root + name
	i, err := p.FS.Stat(file)
	for at := file; err == nil && i.Mode.IsDir() || err != nil && path.Ext(name) == ""; at = path.Dir(at) { // the index of the nearest directory
		err = errNoIndex
		for _, x := range []string{"index.php", "index.html"} {
			if k, e := p.FS.Stat(at + "/" + x); e == nil && !k.Mode.IsDir() {
				file, i, err = at+"/"+x, k, nil
				break
			}
		}
		if err == nil || len(at) <= len(root) {
			break
		}
	}
	run := func(file string) bool {
		b, e := p.FS.ReadFile(file)
		if e != nil {
			return false
		}
		r := phpRun(ctx, p, q, body, from, root, file, string(b[:min(len(b), maxForm)]))
		if router == file && r.Out == "" && r.Status == 200 && len(r.Header) == 0 {
			return false // it leaves this one to the server
		}
		ctype, more := "text/html; charset=UTF-8", ""
		for _, h := range r.Header {
			if strings.EqualFold(h[0], "Content-Type") {
				ctype = h[1]
			} else if !strings.EqualFold(h[0], "Content-Length") {
				more += h[0] + ": " + h[1] + "\r\n"
			}
		}
		code, why := r.Status, ""
		if r.Fault != "" {
			why = " - " + event.Safe(clip(r.Fault, 1000))
			if r.Out == "" && code == 200 {
				code = 500
			}
		}
		said(code, why)
		_, _ = io.WriteString(c, fmt.Sprintf("HTTP/1.1 %d %s\r\n%sX-Powered-By: PHP/%s\r\n%sContent-type: %s\r\n\r\n%s", code, http.StatusText(code), head, phpCLI, more, ctype, r.Out))
		return true
	}
	if router != "" && run(router) || err == nil && path.Ext(file) == ".php" && run(file) {
		return
	}
	if err != nil {
		said(404, " - No such file or directory")
		s := "<!doctype html><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested resource <code class=\"url\">" + strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(q.URL.Path) + "</code> was not found on this server.</p></body></html>"
		_, _ = io.WriteString(c, fmt.Sprintf("HTTP/1.1 404 Not Found\r\n%sContent-Type: text/html; charset=UTF-8\r\nContent-Length: %d\r\n\r\n%s", head, len(s), s))
		return
	}
	f, err := p.FS.Open(file)
	if err != nil {
		said(404, " - Permission denied")
		return
	}
	kind := map[string]string{".html": "text/html; charset=UTF-8", ".txt": "text/plain; charset=UTF-8", ".css": "text/css; charset=UTF-8", ".js": "application/javascript; charset=UTF-8", ".json": "application/json"}[path.Ext(file)]
	said(200, "")
	_, _ = io.WriteString(c, fmt.Sprintf("HTTP/1.1 200 OK\r\n%sContent-Type: %s\r\nContent-Length: %d\r\n\r\n", head, pick(kind == "", "application/octet-stream", kind), i.Len()))
	if q.Method != http.MethodHead {
		_, _ = io.Copy(c, f)
	}
}

var errNoIndex = fmt.Errorf("no index")

// phpRun runs a page as the user whose server it is.
func phpRun(ctx context.Context, p *shell.Proc, q *http.Request, body []byte, from netip.AddrPort, root, file, src string) php.Result {
	form := ""
	var files []php.File
	if kind := q.Header.Get("Content-Type"); strings.Contains(kind, "urlencoded") {
		form = string(body)
	} else if _, mark, ok := strings.Cut(kind, "boundary="); ok && strings.HasPrefix(kind, "multipart/form-data") {
		for r := multipart.NewReader(bytes.NewReader(body), strings.Trim(mark, `"`)); len(files) < 20; {
			part, err := r.NextPart()
			if err != nil {
				break
			}
			b, _ := io.ReadAll(part)
			if part.FileName() == "" {
				form += "&" + url.QueryEscape(part.FormName()) + "=" + url.QueryEscape(string(b))
				continue
			}
			files = append(files, php.File{Field: part.FormName(), Name: path.Base(part.FileName()), Type: part.Header.Get("Content-Type"), Data: b})
		}
	}
	cookies, server := &php.Array{}, &php.Array{}
	for _, k := range q.Cookies() {
		cookies.Set(k.Name, k.Value)
	}
	m := p.Deps.Machine
	for _, kv := range [][2]string{{"DOCUMENT_ROOT", root}, {"REMOTE_ADDR", from.Addr().String()}, {"REMOTE_PORT", fmt.Sprint(from.Port())}, {"SERVER_SOFTWARE", "PHP/" + phpCLI + " (Development Server)"}, {"SERVER_PROTOCOL", q.Proto}, {"SERVER_NAME", "0.0.0.0"},
		{"REQUEST_URI", q.RequestURI}, {"REQUEST_METHOD", q.Method}, {"SCRIPT_NAME", strings.TrimPrefix(file, root)}, {"SCRIPT_FILENAME", file}, {"PHP_SELF", strings.TrimPrefix(file, root)}, {"QUERY_STRING", q.URL.RawQuery}, {"HTTP_HOST", q.Host}} {
		server.Set(kv[0], kv[1])
	}
	for k := range q.Header {
		server.Set("HTTP_"+strings.ToUpper(strings.ReplaceAll(k, "-", "_")), q.Header.Get(k))
	}
	server.Set("REQUEST_TIME", p.Now().Unix())
	return php.Run(ctx, php.Env{Version: phpCLI, FS: p.FS, Script: file, Get: php.Query(q.URL.RawQuery), Post: php.Query(strings.TrimPrefix(form, "&")), Cookie: cookies, Server: server, Files: files, Body: body,
		Uname:   map[string]string{"a": "Linux " + m.Hostname + " " + m.Versions.Kernel + " " + world.KernelBuild + " x86_64", "s": "Linux", "n": m.Hostname, "r": m.Versions.Kernel, "v": world.KernelBuild, "m": "x86_64"},
		Session: "/tmp/sess_" + m.Seed.Hex("php/"+from.Addr().String(), 26), Now: p.Now, Hold: budget.From(ctx), PID: p.PID,
		Run: func(line string) (string, int) {
			record(p, event.Event{Kind: event.Command, Command: event.Safe(clip(line, 8192)), Data: map[string]any{"via": "a port of the visitor's", "to": "php"}})
			tag(p, "bind-shell")
			o := *p
			var b bytes.Buffer
			o.Stdin, o.Stdout, o.Dir = strings.NewReader(""), &shortOf{&b, maxForm}, path.Dir(file)
			st := o.Exec(ctx, "sh", "-c", line)
			return b.String(), st
		},
		Dialled: func(to string) {
			record(p, event.Event{Kind: event.Forward, Data: map[string]any{"target": clip(to, 1000), "via": "php"}})
		},
		Info: func() string {
			vars := []string{"$_SERVER['DOCUMENT_ROOT']", root, "$_SERVER['REMOTE_ADDR']", from.Addr().String(), "$_SERVER['SERVER_SOFTWARE']", "PHP/" + phpCLI + " (Development Server)", "$_SERVER['SERVER_PROTOCOL']", q.Proto,
				"$_SERVER['REQUEST_URI']", q.RequestURI, "$_SERVER['REQUEST_METHOD']", q.Method, "$_SERVER['SCRIPT_NAME']", strings.TrimPrefix(file, root), "$_SERVER['SCRIPT_FILENAME']", file, "$_SERVER['HTTP_HOST']", q.Host}
			return phpinfo.Page(phpCLI, "Linux "+m.Hostname+" "+m.Versions.Kernel+" "+world.KernelBuild+" x86_64", "Built-in HTTP server", "/etc/php/8.3/cli", vars)
		},
		Disk: func() (total, free float64) {
			for _, x := range world.Mounts(m) {
				if x.Target == "/" {
					return float64(x.Size), float64(x.Avail)
				}
			}
			return 0, 0
		}}, src)
}

// shortOf takes what a command prints up to a limit, after which it is refused.
type shortOf struct {
	b    *bytes.Buffer
	left int
}

func (s *shortOf) Write(b []byte) (int, error) {
	if len(b) > s.left {
		return 0, io.ErrShortWrite
	}
	s.left -= len(b)
	return s.b.Write(b)
}
