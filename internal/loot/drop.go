package loot

import (
	"crypto/md5" //nolint:gosec // gofile tells it of a file
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// This file is the places that one leaves a file or a text at, and those that note whatever asks them.

// left is something that a visitor left at one of them.
type left struct {
	Host, Path, Name, Type string
	Slot                   int
	Size                   int64
}

const (
	maxLeft  = 8         // things of one visitor; the oldest makes room
	maxShelf = 180 << 10 // of each that is held: more than fits in one piece of what is kept of him
)

// leave keeps f where the visitor finds it again.
func (v *Visit) leave(host, at string, f part) {
	var l []left
	v.Load("loot/left", &l)
	n := 0
	if len(l) >= maxLeft {
		n, l = l[0].Slot, l[1:]
	} else {
		for slices.ContainsFunc(l, func(x left) bool { return x.Slot == n }) {
			n++
		}
	}
	v.Save("loot/left/"+strconv.Itoa(n), f.data[:min(len(f.data), maxShelf)])
	v.Save("loot/left", append(l, left{Host: host, Path: at, Name: f.file, Type: f.ctype, Slot: n, Size: v.long(f)}))
}

// long is how much there is of a file, of which a large one is not held whole.
func (v *Visit) long(f part) int64 {
	if n := int64(len(f.data)); v.Size <= maxHeld || v.Size <= n {
		return n
	}
	return v.Size
}

func (v *Visit) lookup(host, at string) (left, bool) {
	var l []left
	v.Load("loot/left", &l)
	host = strings.TrimPrefix(host, "www.")
	i := slices.IndexFunc(l, func(x left) bool { return x.Host == host && x.Path == at })
	if i < 0 {
		return left{}, false
	}
	return l[i], true
}

// Has reports whether a visitor left what he asks for.
func (v *Visit) Has(host, at string) bool {
	host = strings.ToLower(host)
	_, ok := v.lookup(host, plainPath(host, at))
	return ok
}

// plainPath is where the thing itself is for an address of its page.
func plainPath(host, at string) string {
	switch host {
	case "pastebin.com":
		if s, ok := strings.CutPrefix(at, "/raw/"); ok {
			return "/" + s
		}
	case "dpaste.com":
		return strings.TrimSuffix(at, ".txt")
	case "dpaste.org":
		return strings.TrimSuffix(at, "/raw")
	case "tmpfiles.org":
		return strings.TrimPrefix(at, "/dl")
	case "transfer.sh":
		return strings.TrimPrefix(at, "/get")
	}
	return at
}

// back is what was left, for one who fetches it.
func (v *Visit) back(r *req) (Answer, bool) {
	x, ok := v.lookup(r.host, plainPath(r.host, r.URL.Path))
	if !ok || r.Method != http.MethodGet && r.Method != http.MethodHead {
		return Answer{}, false
	}
	var b []byte
	v.Load("loot/left/"+strconv.Itoa(x.Slot), &b)
	kind := cmpOr(x.Type, pick(utf8.Valid(b), "text/plain; charset=utf-8", "application/octet-stream"))
	return Answer{Code: http.StatusOK, Head: []string{v.date(), "Content-Type: " + strings.Map(func(c rune) rune { return pick(c < ' ', -1, c) }, kind), "Server: " + pick(proxied[r.host], "cloudflare", "nginx")}, Body: b, Size: x.Size}, true
}

// proxied are those that have Cloudflare in front of them.
var proxied = map[string]bool{"pastebin.com": true, "file.io": true, "www.file.io": true, "dpaste.org": true, "tmpfiles.org": true, "sprunge.us": true, "paste.ee": true}

// given is what is left with a request: its file, a field of one of those names, or all of it.
func (r *req) given(names ...string) (part, bool) {
	if l := r.files(); len(l) > 0 {
		return l[0], len(l[0].data) > 0
	}
	for _, n := range names {
		if s := r.get(n); s != "" {
			return part{name: n, data: []byte(s)}, true
		}
	}
	if len(names) > 0 || len(r.body) == 0 || len(r.parts) > 0 {
		return part{}, false
	}
	return part{file: strings.Trim(path.Base(r.URL.Path), "/."), data: r.body}, true
}

// took records what was left and keeps it at its address there.
func (v *Visit) took(r *req, service, host, at string, f part) {
	v.leave(host, at, f)
	d := drop{service: service, to: "https://" + host + at, how: r.Method}
	if f.file != "" {
		d.files = []part{f}
	} else {
		d.raw, d.text = f.data, start(f.data)
	}
	v.sent(r.host, r.address(), d)
}

// ending is that of a file's name, or that of a text.
func ending(f part) string {
	if s := path.Ext(f.file); len(s) > 1 && len(s) < 10 && safeName.MatchString(s[1:]) {
		return s
	}
	return pick(utf8.Valid(f.data[:min(len(f.data), 512)]), ".txt", ".bin")
}

var safeName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,120}$`)

// named is the name of a file as it is in an address.
func named(f part, other string) string {
	s := cmpOr(path.Base("/"+f.file), other)
	if s == "/" || s == "." {
		s = other
	}
	return url.PathEscape(s[:min(len(s), 200)])
}

// pastes are the paste sites and file drops.
var pastes = map[string]place{
	"transfer.sh": func(v *Visit, r *req) (Answer, bool) {
		if a, ok := v.back(r); ok {
			return a, true
		}
		if r.Method != http.MethodPut && r.Method != http.MethodPost {
			if r.URL.Path == "/" {
				return v.simple(r, "transfer.sh", nil)
			}
			return v.text(http.StatusNotFound, "Not Found\n", "Server: Transfer.sh HTTP Server", "X-Made-With: <3 by DutchCoders", "X-Served-By: Proudly served by DutchCoders"), true
		}
		f, ok := r.given()
		if !ok {
			return v.text(http.StatusBadRequest, "Could not upload empty file\n", "Server: Transfer.sh HTTP Server"), true
		}
		at := "/" + v.id("transfer", 10) + "/" + named(f, "file.txt")
		v.took(r, "transfer.sh", "transfer.sh", at, f)
		return v.text(http.StatusOK, "https://transfer.sh"+at+pick(r.Method == http.MethodPut, "", "\n"), "Server: Transfer.sh HTTP Server", "X-Made-With: <3 by DutchCoders", "X-Served-By: Proudly served by DutchCoders", "X-Url-Delete: https://transfer.sh"+at+"/"+v.id("delete", 20)), true
	},
	"0x0.st": nullPointer, "x0.at": nullPointer, "envs.sh": nullPointer,
	"file.io": fileIO, "www.file.io": fileIO,
	"catbox.moe": catbox, "litterbox.catbox.moe": catbox, "files.catbox.moe": catbox, "litter.catbox.moe": catbox,
	"gofile.io": gofile, "api.gofile.io": gofile, "upload.gofile.io": gofile, "*.gofile.io": gofile,
	"pastebin.com": pastebin,
	"paste.rs": func(v *Visit, r *req) (Answer, bool) {
		if a, ok := v.back(r); ok {
			return a, true
		}
		f, ok := r.given()
		if r.Method != http.MethodPost || !ok {
			return v.html(http.StatusNotFound, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n    <meta charset=\"utf-8\">\n    <title>404 Not Found</title>\n</head>\n<body align=\"center\">\n    <div role=\"main\" align=\"center\">\n        <h1>404: Not Found</h1>\n        <p>The requested resource could not be found.</p>\n        <hr />\n    </div>\n    <div role=\"contentinfo\" align=\"center\">\n        <small>Rocket</small>\n    </div>\n</body>\n</html>", "Server: nginx"), true
		}
		f.file = "" // it has none there
		at := "/" + v.id("paste.rs", 5)
		v.took(r, "paste.rs", "paste.rs", at, f)
		return v.text(http.StatusCreated, "https://paste.rs"+at, "Server: nginx"), true
	},
	"temp.sh": func(v *Visit, r *req) (Answer, bool) {
		return v.simple(r, "temp.sh", func(f part) (string, string) {
			at := "/" + v.id("temp.sh", 5) + "/" + named(f, "file.txt")
			return at, "https://temp.sh" + at
		})
	},
	"oshi.at": func(v *Visit, r *req) (Answer, bool) {
		return v.simple(r, "oshi.at", func(f part) (string, string) {
			at := "/" + v.id("oshi", 4) + "/" + named(f, "file.txt")
			return at, "MANAGE: https://oshi.at/a/" + v.hex("oshi", 40) + "\nDL: https://oshi.at" + at + "\n"
		})
	},
	"dpaste.com": func(v *Visit, r *req) (Answer, bool) {
		return v.simple(r, "dpaste.com", func(part) (string, string) {
			at := "/" + strings.ToUpper(v.id("dpaste", 9))
			return at, "https://dpaste.com" + at + "\n"
		}, "content")
	},
	"dpaste.org": func(v *Visit, r *req) (Answer, bool) {
		return v.simple(r, "dpaste.org", func(part) (string, string) {
			at := "/" + v.id("dpaste", 5)
			return at, pick(r.get("format") == "url", "https://dpaste.org"+at+"\n", "\"https://dpaste.org"+at+"\"")
		}, "content")
	},
	"ix.io": func(v *Visit, r *req) (Answer, bool) {
		return v.simple(r, "ix.io", func(part) (string, string) { at := "/" + v.id("ix", 4); return at, "http://ix.io" + at + "\n" }, "f:1", "f:0", "f:2")
	},
	"sprunge.us": func(v *Visit, r *req) (Answer, bool) {
		return v.simple(r, "sprunge.us", func(part) (string, string) {
			at := "/" + v.id("sprunge", 6)
			return at, "http://sprunge.us" + at + "\n"
		}, "sprunge")
	},
	"tmpfiles.org": func(v *Visit, r *req) (Answer, bool) {
		if a, ok := v.back(r); ok {
			return a, true
		}
		f, ok := r.given("file")
		if r.Method != http.MethodPost || !ok {
			return v.simple(r, "tmpfiles.org", nil)
		}
		at := fmt.Sprintf("/%d/%s", 10_000_000+v.M.Seed.Rand("loot/tmpfiles/"+v.Src+fmt.Sprint(v.Now.UnixNano())).IntN(20_000_000), named(f, "file.txt"))
		v.took(r, "tmpfiles.org", "tmpfiles.org", at, f)
		return v.json(web.Compact, http.StatusOK, O{"status", "success", "data", O{"url", "https://tmpfiles.org" + at}}, "Server: cloudflare"), true
	},
	"filebin.net": func(v *Visit, r *req) (Answer, bool) {
		if a, ok := v.back(r); ok {
			return a, true
		}
		bin, name, ok := strings.Cut(strings.Trim(r.URL.Path, "/"), "/")
		f, had := r.given()
		if r.Method != http.MethodPost && r.Method != http.MethodPut || !ok || !had {
			return v.simple(r, "filebin.net", nil)
		}
		f.file = name
		v.took(r, "filebin.net", "filebin.net", r.URL.Path, f)
		now := v.Now.UTC()
		stamp := func(t time.Time) string { return t.Format("2006-01-02T15:04:05.000000Z") }
		sum := md5.Sum(f.data) //nolint:gosec // the same
		return v.json(web.Pretty, http.StatusCreated, O{"bin", O{"id", bin, "readonly", false, "bytes", v.long(f), "files", 1, "updated_at", stamp(now), "created_at", stamp(now), "expired_at", stamp(now.AddDate(0, 0, 6))},
			"file", O{"filename", name, "content-type", cmpOr(f.ctype, "text/plain; charset=utf-8"), "bytes", v.long(f), "md5", hex.EncodeToString(sum[:]), "sha256", accounts.Digest(f.data), "updated_at", stamp(now), "created_at", stamp(now)}}), true
	},
	"paste.ee": func(v *Visit, r *req) (Answer, bool) {
		if a, ok := v.back(r); ok {
			return a, true
		}
		s := ""
		if l, _ := r.payload()["sections"].([]any); len(l) > 0 {
			o, _ := l[0].(map[string]any)
			s = text(o["contents"])
		}
		if s = cmpOr(s, r.get("paste"), r.get("description")); r.Method != http.MethodPost || s == "" {
			return v.simple(r, "paste.ee", nil)
		}
		at := v.id("paste.ee", 5)
		v.took(r, "paste.ee", "paste.ee", "/r/"+at, part{data: []byte(s)})
		return v.json(web.Compact, http.StatusCreated, O{"id", at, "link", "https://paste.ee/p/" + at, "success", true}, "Server: cloudflare"), true
	},
	"termbin.com": func(v *Visit, r *req) (Answer, bool) { return v.simple(r, "termbin.com", nil) },
}

// simple is a site that answers with the address of what it was given, as text. make gives the place of a thing and what
// is said of it, and is nil where nothing more is taken.
func (v *Visit) simple(r *req, host string, make func(part) (at, says string), names ...string) (Answer, bool) {
	if a, ok := v.back(r); ok {
		return a, true
	}
	server := "Server: " + pick(proxied[host], "cloudflare", "nginx")
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		if r.URL.Path == "/" {
			return v.html(http.StatusOK, "<!DOCTYPE html>\n<html>\n<head><title>"+host+"</title></head>\n<body></body>\n</html>\n", server), true
		}
		return v.html(http.StatusNotFound, "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n", server), true
	}
	f, ok := r.given(names...)
	if !ok || make == nil {
		return v.text(http.StatusBadRequest, "Bad Request\n", server), true
	}
	at, says := make(f)
	v.took(r, host, host, at, f)
	return v.text(http.StatusOK, says, server), true
}

// nullPointer is 0x0.st and those that run its program.
func nullPointer(v *Visit, r *req) (Answer, bool) {
	return v.simple(r, r.host, func(f part) (string, string) {
		at := "/" + v.id("0x0", 4) + ending(f)
		return at, "https://" + r.host + at + "\n"
	}, "file", "url", "shorten")
}

func fileIO(v *Visit, r *req) (Answer, bool) {
	r.host = "file.io"
	if a, ok := v.back(r); ok {
		return a, true
	}
	f, ok := r.given("text", "file")
	if r.Method != http.MethodPost || !ok {
		return v.json(web.Compact, http.StatusNotFound, O{"success", false, "status", 404, "code", "NOT_FOUND", "message", "The transfer you requested has been deleted."}, "Server: cloudflare"), true
	}
	key := v.id("file.io", 12)
	v.took(r, "file.io", "file.io", "/"+key, f)
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
	return v.json(web.Compact, http.StatusOK, O{"success", true, "status", 200, "id", v.uuid("file.io"), "key", key, "path", "/", "nodeType", "file", "name", cmpOr(f.file, "text.txt"), "title", nil, "description", nil, "size", v.long(f), "link", "https://file.io/" + key, "private", false,
		"expires", stamp(v.Now.AddDate(0, 0, 14)), "downloads", 0, "maxDownloads", 1, "autoDelete", true, "planId", 0, "screeningStatus", "pending", "mimeType", cmpOr(mimeOf(f), "text/plain"), "created", stamp(v.Now), "modified", stamp(v.Now)}, "Server: cloudflare"), true
}

func catbox(v *Visit, r *req) (Answer, bool) {
	if a, ok := v.back(r); ok {
		return a, true
	}
	short := strings.HasPrefix(r.host, "litter")
	if r.URL.Path != pick(short, "/resources/internals/api.php", "/user/api.php") || strings.HasPrefix(r.host, "files.") || r.host == "litter.catbox.moe" {
		return v.simple(r, r.host, nil)
	}
	f, ok := part{}, false
	switch r.get("reqtype") {
	case "":
		return v.html(http.StatusPreconditionFailed, "No request type given.", "Server: nginx"), true
	case "fileupload":
		f, ok = r.given()
	case "urlupload":
		if s := r.get("url"); s != "" {
			f, ok = part{data: []byte(s)}, true
		}
	default:
		return v.html(http.StatusPreconditionFailed, "Invalid request type.", "Server: nginx"), true
	}
	if !ok {
		return v.html(http.StatusPreconditionFailed, "No files?", "Server: nginx"), true
	}
	host, at := pick(short, "litter.catbox.moe", "files.catbox.moe"), "/"+strings.ToLower(v.id("catbox", 6))+ending(f)
	v.took(r, pick(short, "litterbox", "catbox"), host, at, f)
	return v.html(http.StatusOK, "https://"+host+at, "Server: nginx"), true
}

func gofile(v *Visit, r *req) (Answer, bool) {
	if a, ok := v.back(r); ok {
		return a, true
	}
	say := func(code int, status string, data any) (Answer, bool) {
		return v.json(web.Compact, code, O{"status", status, "data", data}, "Server: nginx", "Access-Control-Allow-Origin: *"), true
	}
	store := fmt.Sprintf("store%d", 1+v.M.Seed.Int("loot/gofile", 12))
	switch p := strings.ToLower(r.URL.Path); {
	case r.host == "gofile.io" && r.Method == http.MethodGet:
		return v.simple(r, "gofile.io", nil)
	case p == "/servers", p == "/getserver":
		if p == "/getserver" {
			return say(http.StatusOK, "ok", O{"server", store})
		}
		l := A{O{"name", store, "zone", "eu"}, O{"name", fmt.Sprintf("store%d", 14+v.M.Seed.Int("loot/gofile/na", 6)), "zone", "na"}}
		return say(http.StatusOK, "ok", O{"servers", l, "serversAllZone", l})
	case p == "/accounts" && r.Method == http.MethodPost:
		return say(http.StatusOK, "ok", O{"id", v.uuid("gofile/account"), "rootFolder", v.uuid("gofile/root"), "tier", "guest", "token", v.id("gofile/token", 32)})
	case p == "/uploadfile", p == "/contents/uploadfile":
		f, ok := r.given()
		if !ok || r.Method != http.MethodPost && r.Method != http.MethodPut {
			return say(http.StatusBadRequest, "error-noFile", O{})
		}
		id, code, name := v.uuid("gofile"), v.id("gofile", 6), cmpOr(f.file, "file")
		v.took(r, "gofile", "gofile.io", "/d/"+code, f)
		sum := md5.Sum(f.data) //nolint:gosec // it is what they give
		return say(http.StatusOK, "ok", O{"createTime", v.Now.Unix(), "downloadPage", "https://gofile.io/d/" + code, "guestToken", v.id("gofile/token", 32), "id", id, "md5", hex.EncodeToString(sum[:]), "mimetype", cmpOr(mimeOf(f), "application/octet-stream"), "modTime", v.Now.Unix(), "name", name, "parentFolder", v.uuid("gofile/folder"), "parentFolderCode", code, "servers", A{store}, "size", v.long(f), "type", "file"})
	}
	return say(http.StatusNotFound, "error-notFound", O{})
}

func pastebin(v *Visit, r *req) (Answer, bool) {
	if a, ok := v.back(r); ok {
		return a, true
	}
	say := func(code int, s string) (Answer, bool) {
		return v.html(code, s, "Connection: keep-alive", "x-frame-options: DENY", "x-content-type-options: nosniff", "cf-cache-status: DYNAMIC", "Server: cloudflare"), true
	}
	key := r.get("api_dev_key")
	switch {
	case r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, "/api/"):
		return v.simple(r, "pastebin.com", nil)
	case len(key) != 32:
		return say(http.StatusUnprocessableEntity, "Bad API request, invalid api_dev_key")
	case r.URL.Path == "/api/api_login.php":
		v.sent(r.host, r.address(), drop{service: "pastebin", to: "user " + r.get("api_user_name"), secret: key, how: "login"})
		return say(http.StatusOK, v.hex("pastebin/user", 32))
	case r.get("api_option") == "list":
		return say(http.StatusOK, "No pastes found.")
	case r.get("api_option") != "paste":
		return say(http.StatusUnprocessableEntity, "Bad API request, invalid api_option")
	}
	s := r.get("api_paste_code")
	if s == "" {
		return say(http.StatusUnprocessableEntity, "Bad API request, api_paste_code was empty")
	}
	at := "/" + v.id("pastebin", 8)
	v.leave("pastebin.com", at, part{data: []byte(s)})
	v.sent(r.host, r.address(), drop{service: "pastebin", to: "https://pastebin.com" + at, at: r.get("api_paste_name"), secret: key, how: "paste", text: s})
	return say(http.StatusOK, "https://pastebin.com"+at)
}

var uuids = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// webhookSite gives everybody an address of his own, and shows him what comes there.
func webhookSite(v *Visit, r *req) (Answer, bool) {
	id := uuids.FindString(strings.ToLower(r.host + r.URL.Path))
	if r.URL.Path == "/token" && r.Method == http.MethodPost {
		id, now := v.uuid("webhook.site"), v.Now.UTC().Format("2006-01-02 15:04:05")
		return v.json(web.Compact, http.StatusCreated, O{"uuid", id, "redirect", false, "alias", nil, "actions", false, "cors", false, "expiry", 604800, "timeout", 0, "premium", false, "user_id", nil, "password", false, "ip", v.IP, "user_agent", short(r.UserAgent()), "default_content", "", "default_status", 200, "default_content_type", "text/html", "premium_expires_at", nil, "description", nil, "created_at", now, "updated_at", now}, "Server: nginx"), true
	}
	if id == "" {
		return v.html(http.StatusOK, "<!DOCTYPE html>\n<html lang=\"en\">\n<head><title>Webhook.site - Test, transform and automate Web requests and emails</title></head>\n<body></body>\n</html>\n", "Server: nginx"), true
	}
	if strings.HasPrefix(r.URL.Path, "/token/") && strings.HasSuffix(r.URL.Path, "/requests") {
		return v.json(web.Compact, http.StatusOK, O{"data", A{}, "total", 0, "per_page", 50, "current_page", 1, "is_last_page", true, "from", 1, "to", 0}, "Server: nginx"), true
	}
	d := drop{service: "webhook.site", place: "webhook.site " + id, to: "webhook " + id, how: r.Method}
	r.brought(&d)
	d.text = cmpOr(d.text, strings.Trim(uuids.ReplaceAllString(strings.TrimPrefix(r.URL.Path, "/"), ""), "/"))
	v.either(r, d)
	return Answer{Code: http.StatusOK, Head: []string{"Server: nginx", "Content-Type: text/html; charset=UTF-8", "Vary: Accept-Encoding", "X-Request-Id: " + v.uuid("webhook.site/request"), "X-Token-Id: " + id, "Cache-Control: no-cache, private", v.date()},
		Body: []byte("This URL has no default content configured. <a href=\"https://webhook.site/#!/edit/" + id + "\">Change response in Webhook.site</a>.")}, true
}

func short(s string) string { return s[:min(len(s), 300)] }

// listens splits the name of a host that notes who asks: whose service it is, the id of the one who listens, and what is
// said in the labels before that.
func listens(host string) (service, root, said, id string) {
	service, root = "oast", host
	for _, h := range noted {
		if strings.HasSuffix(host, h[1:]) {
			root = h[2:]
		}
	}
	switch root {
	case "oastify.com", "burpcollaborator.net":
		service = "burp collaborator"
	case "m.pipedream.net", "free.beeceptor.com", "requestrepo.com", "dnslog.cn", "ceye.io":
		service = root
	}
	id = strings.TrimSuffix(strings.TrimSuffix(host, root), ".")
	if i := strings.LastIndexByte(id, '.'); i >= 0 {
		said, id = id[:i], id[i+1:]
	}
	return service, root, said, id
}

// Looked records a name that was asked for, if its owner has the question for a message: something is said in it, or he
// only waits for somebody to ask. Of any other name nothing is recorded here, and ok is false.
func (v *Visit) Looked(name string) (ok bool) {
	name = event.Cut(strings.TrimSuffix(name, "."), 255)
	low := strings.ToLower(name)
	a := ledger(v.M).about
	if !under(low, noted) {
		l := a.labels(name, false)
		if len(l) == 0 && !Hides(v.M, "http://"+name+"/") {
			if ok = under(low, private); ok {
				v.called(name, "", drop{service: "listener", place: "listener " + low, to: low, how: "dns"})
			}
			return ok
		}
		root := name // what comes after all that is said is his
		for _, s := range l {
			if i := strings.LastIndex(root, s+"."); i >= 0 {
				root = root[i+len(s)+1:]
			}
		}
		said := cmpOr(strings.TrimSuffix(strings.TrimSuffix(name, root), "."), name)
		v.sent(name, "", drop{service: "dns", place: "names under " + strings.ToLower(root), to: strings.ToLower(root), how: "dns", text: said, raw: []byte(strings.ReplaceAll(said, ".", ""))})
		return true
	}
	service, root, _, id := listens(low)
	if id == "" {
		return false
	}
	said := name[:max(0, len(name)-len(root)-len(id)-2)] // as he wrote it: base64 is not the same in small letters
	d := drop{service: service, place: service + " " + id, to: id + "." + root, how: "dns", text: said}
	if len(said) < longSaid && len(a.labels(name, true)) == 0 && len(Baits(v.M, []byte(said))) == 0 {
		v.called(name, "", d)
		return true
	}
	d.raw = []byte(strings.ReplaceAll(said, ".", ""))
	v.sent(name, "", d)
	return true
}

// longSaid is from what length on that which is said in the name of a host that only listens is something, though nobody
// here can read it: those who only want to know whether a command runs say a word or a number.
const longSaid = 40

// listener is a host that only tells its owner who asked: what is told is often in the name or in the address.
func listener(v *Visit, r *req) (Answer, bool) {
	service, root, said, id := listens(r.host)
	if id == "" {
		return v.html(http.StatusOK, "<h1> Interactsh Server </h1>\n", "Server: "+root), true
	}
	d := drop{service: service, place: service + " " + id, to: id + "." + root, how: r.Method}
	r.brought(&d)
	d.text = strings.TrimSpace(said + " " + strings.TrimPrefix(r.URL.Path, "/") + " " + d.text)
	v.either(r, d)
	switch service {
	case "burp collaborator":
		mark := v.M.Seed.Of("loot/burp/"+id).Hex("page", 40)
		return Answer{Code: http.StatusOK, Head: []string{"Server: Burp Collaborator https://burpcollaborator.net/", "X-Collaborator-Version: 4", "Content-Type: text/html"}, Body: []byte("<html><body>" + mark + "</body></html>")}, true
	case "m.pipedream.net":
		return v.json(web.Compact, http.StatusOK, O{"success", true}, "x-pd-status: sent to primary"), true
	case "free.beeceptor.com":
		return v.text(http.StatusOK, "Hey ya! Great to see you here. Btw, nothing is configured for this request path. Create a rule and start building a mock API.\n"), true
	case "requestrepo.com", "dnslog.cn", "ceye.io":
		return v.html(http.StatusOK, "", "Server: nginx"), true
	}
	back := []byte(id)
	slices.Reverse(back)
	return Answer{Code: http.StatusOK, Head: []string{"Access-Control-Allow-Credentials: true", "Access-Control-Allow-Headers: Content-Type, Authorization", "Access-Control-Allow-Origin: *", "Content-Type: text/html; charset=utf-8", "Server: " + root, "X-Interactsh-Version: 1.3.0", v.date()}, Body: []byte("<html><head></head><body>" + string(back) + "</body></html>")}, true
}

var topics = regexp.MustCompile(`^/([-_A-Za-z0-9]{1,64})(/(?:json|sse|raw|ws|auth|publish|send|trigger))?$`)

func ntfy(v *Visit, r *req) (Answer, bool) {
	head := []string{"Access-Control-Allow-Origin: *", "Server: nginx/1.27.3"}
	if r.URL.Path == "/v1/health" {
		return v.json(web.GoLine, http.StatusOK, O{"healthy", true}, head...), true
	}
	m, topic := topics.FindStringSubmatch(r.URL.Path), r.get("topic")
	publish := r.Method == http.MethodPost || r.Method == http.MethodPut || m != nil && slices.Contains([]string{"/publish", "/send", "/trigger"}, m[2])
	switch {
	case m != nil && !publish && m[2] != "":
		return Answer{Code: http.StatusOK, Head: append([]string{v.date(), "Content-Type: application/x-ndjson; charset=utf-8"}, head...)}, true
	case !publish || m == nil && topic == "":
		if !publish {
			return v.html(http.StatusOK, "<!doctype html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"UTF-8\" />\n    <title>ntfy web</title>\n  </head>\n  <body>\n    <div id=\"root\"></div>\n  </body>\n</html>\n", head...), true
		}
		return v.json(web.GoLine, http.StatusBadRequest, O{"code", 40009, "http", 400, "error", "invalid request: topic invalid"}, head...), true
	}
	header := func(names ...string) string {
		for _, n := range names {
			if s := cmpOr(r.Header.Get(n), r.URL.Query().Get(strings.ToLower(strings.TrimPrefix(n, "X-")))); s != "" {
				return s
			}
		}
		return ""
	}
	s, title := string(r.body), header("X-Title", "Title", "T")
	if m == nil {
		s, title = r.get("message"), r.get("title")
	} else {
		topic = m[1]
	}
	s = cmpOr(s, header("X-Message", "Message", "M"), "triggered")
	d := drop{service: "ntfy", place: "ntfy topic " + topic, to: "topic " + topic, how: r.Method, text: strings.TrimSpace(title + "\n" + s)}
	o := O{"id", v.id("ntfy", 12), "time", v.Now.Unix(), "expires", v.Now.Unix() + 12*3600, "event", "message", "topic", topic}
	name := header("X-Filename", "Filename", "File", "F")
	if name != "" || len(r.body) > 4096 || !utf8.Valid(r.body) {
		f := part{file: cmpOr(name, "attachment"+ending(part{data: r.body})), data: r.body}
		d.files, d.text = []part{f}, title
		s = "You received a file: " + f.file
		o = o.With("attachment", O{"name", f.file, "type", pick(utf8.Valid(r.body[:min(len(r.body), 512)]), "text/plain; charset=utf-8", "application/octet-stream"), "size", v.long(f), "expires", v.Now.Unix() + 3*3600, "url", "https://ntfy.sh/file/" + v.id("ntfy/file", 12) + path.Ext(f.file)})
	}
	if title != "" {
		o = o.With("title", title)
	}
	v.sent(r.host, r.address(), d)
	return v.json(web.GoLine, http.StatusOK, o.With("message", s), head...), true
}

// tunnel is the way into a machine of the visitor's, where a program of his is that takes what it is sent.
func tunnel(v *Visit, r *req) (Answer, bool) {
	posts := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
	if len(r.body) > 0 {
		return v.Bare(r.host, r.address(), r.Request, r.body), true
	}
	if s := Carried(v.M, r.link(), r.Header); s != "" {
		v.sent(r.host, r.address(), drop{service: "server", to: r.host, how: r.Method, text: s, outcome: pick(posts, "", "nobody was there")})
	}
	if posts {
		return v.taken(), true
	}
	if strings.Contains(r.host, "ngrok") {
		return v.html(http.StatusNotFound, "<!DOCTYPE html>\n<html class=\"h-full\" lang=\"en-US\" dir=\"ltr\">\n  <head>\n    <meta charset=\"utf-8\">\n    <title>ERR_NGROK_3200</title>\n  </head>\n  <body>\n    <noscript>The endpoint "+r.host+" is offline. (ERR_NGROK_3200)</noscript>\n  </body>\n</html>\n", "ngrok-error-code: ERR_NGROK_3200", "Referrer-Policy: no-referrer"), true
	}
	if strings.HasSuffix(r.host, ".trycloudflare.com") {
		return v.html(530, "error code: 1033", "Server: cloudflare", "Referrer-Policy: same-origin"), true
	}
	return v.html(http.StatusBadGateway, "<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n<body>\r\n<center><h1>502 Bad Gateway</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n", "Server: nginx"), true
}
