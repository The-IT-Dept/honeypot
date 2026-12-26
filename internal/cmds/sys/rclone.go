package sys

import (
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5" //nolint:gosec // rclone shows it
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	aijson "github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is rclone, with which files are taken away: it works between here and the account at Amazon. Any other place
// is one of theirs, which cannot be reached; what they wanted to bring there is in the log.

// rcloneTakes are the options that something follows.
var rcloneTakes = strings.Fields("--config --transfers --checkers --include --exclude --filter --filter-from --include-from --exclude-from --files-from --max-size --min-size --max-age --min-age --max-depth --bwlimit --retries --low-level-retries --timeout --contimeout --log-file --log-level --stats --buffer-size --multi-thread-streams --multi-thread-cutoff --drive-chunk-size --user-agent --format --separator -F -s --s3-provider --s3-access-key-id --s3-secret-access-key --s3-session-token --s3-region --s3-endpoint --s3-env-auth --s3-chunk-size --s3-upload-concurrency --s3-acl --s3-storage-class --expire --order-by --backup-dir --suffix --compare-dest --copy-dest --tpslimit --max-transfer --max-duration --cutoff-mode --stats-one-line-date-format --hash --head --tail --offset --count")

// rcloneNeeds are the commands, and how many places each is told.
var rcloneNeeds = map[string]int{"ls": 1, "lsl": 1, "lsd": 1, "lsf": 1, "lsjson": 1, "size": 1, "tree": 1, "cat": 1, "md5sum": 1, "delete": 1, "deletefile": 1, "purge": 1, "mkdir": 1, "rmdir": 1, "about": 1, "link": 1, "touch": 1, "obscure": 1, "rcat": 1, "copy": 2, "sync": 2, "move": 2, "copyto": 2, "moveto": 2, "check": 2, "mount": 2}

// rcloneKinds are the kinds of places that a remote can be set up for.
var rcloneKinds = strings.Fields("alias amazon azureblob b2 box cache chunker combine compress crypt drive dropbox fichier filefabric ftp gcs gphotos hasher hdfs hidrive http internetarchive jottacloud koofr local mailru mega memory netstorage onedrive opendrive oos pcloud premiumizeme putio qingstor s3 seafile sftp sharefile sia smb storj sugarsync swift tardigrade union uptobox webdav yandex zoho")

type rcloneRun struct {
	awsCLI
	o       map[string]string
	filters [][2]string // + or -, and the pattern
	file    string      // the settings
	sets    map[string]map[string]string
	order   []string
	verbose bool
}

// spot is a place that a command is told: one here, or one in a remote.
type spot struct {
	said, at string // as it was typed, and what comes after the name of the remote
	kind     string // that of the remote, or "" for one here
	set      map[string]string
}

func rclone(ctx context.Context, p *shell.Proc) int {
	r := &rcloneRun{awsCLI: awsCLI{ctx: ctx, p: p, opts: map[string]string{}, v: visits(p, "rclone")}, o: map[string]string{}, file: p.User.Home + "/.config/rclone/rclone.conf", sets: map[string]map[string]string{}}
	var args []string
	for i := 0; i < len(p.Args); i++ {
		a := p.Args[i]
		if !strings.HasPrefix(a, "-") || a == "-" {
			args = append(args, a)
			continue
		}
		name, v, given := strings.Cut(a, "=")
		if !given && slices.Contains(rcloneTakes, name) && i+1 < len(p.Args) {
			i++
			v = p.Args[i]
		}
		switch name {
		case "--include", "--exclude":
			r.filters = append(r.filters, [2]string{pick(name == "--include", "+", "-"), clip(v, 500)})
		case "--filter":
			if how, pat, ok := strings.Cut(v, " "); ok && len(r.filters) < 100 {
				r.filters = append(r.filters, [2]string{how, clip(pat, 500)})
			}
		case "-v", "-vv", "--verbose", "-P", "--progress":
			r.verbose = r.verbose || name != "-P" && name != "--progress"
		}
		r.o[name] = clip(v, 4096)
	}
	if f := cmp.Or(r.o["--config"], p.Getenv("RCLONE_CONFIG")); f != "" {
		r.file = p.Path(f)
	}
	r.read()
	op, rest := word1(args), after1(args)
	n, known := rcloneNeeds[op]
	switch {
	case op == "version", r.o["--version"] != "" || slices.Contains(p.Args, "--version"):
		say(p, "rclone v1.60.1-DEV\n- os/version: ubuntu 24.04 (64 bit)\n- os/kernel: %s (x86_64)\n- os/type: linux\n- os/arch: amd64\n- go/version: go1.22.2\n- go/linking: dynamic\n- go/tags: none\n", p.Deps.Machine.Versions.Kernel)
		return 0
	case op == "" || op == "help":
		put(p, usage(p, "\nRclone syncs files to and from cloud storage providers as well as\nmounting them, listing them in lots of different ways.\n\nSee the home page (https://rclone.org/) for installation, usage,\ndocumentation, changelog and configuration walkthroughs.\n\nUsage:\n  rclone [flags]\n  rclone [command]\n\nUse \"rclone [command] --help\" for more information about a command.\nUse \"rclone help flags\" for to see the global flags.\nUse \"rclone help backends\" for a list of supported services.\n"))
		return 0
	case op == "config":
		return r.configure(rest)
	case op == "listremotes":
		r.missing()
		for _, x := range r.order {
			say(p, "%s:\n", x)
		}
		return 0
	case !known:
		warn(p, "Error: unknown command \"%s\" for \"rclone\"\nRun 'rclone --help' for usage.\nYou could use 'rclone selfupdate' to get latest features.\n", clip(op, 200))
		r.note("Fatal error: unknown command \"%s\" for \"rclone\"", clip(op, 200))
		return 1
	case len(rest) != n:
		warn(p, "Usage:\n  rclone %s %s [flags]\n\nFlags:\n  -h, --help   help for %[1]s\n\nUse \"rclone [command] --help\" for more information about a command.\nUse \"rclone help flags\" for to see the global flags.\nUse \"rclone help backends\" for a list of supported services.\nCommand %[1]s needs %[3]d arguments %s: you provided %[5]d non flag arguments: %[6]q", op, pick(n == 2, "source:path dest:path", "remote:path"), n, pick(len(rest) < n, "minimum", "maximum"), len(rest), rest)
		return 1
	case op == "obscure":
		say(p, "%s\n", obscured(rest[0]))
		return 0
	}
	r.missing()
	var l []spot
	for _, a := range rest {
		s, why := r.spot(a)
		if why != "" {
			r.note("Failed to create file system for \"%s\": %s", clip(a, 300), why)
			return 1
		}
		l = append(l, s)
	}
	for i, s := range l {
		if s.kind != "" && s.kind != "s3" || s.kind == "s3" && !r.keysOf(s) {
			return r.unreached(op, l, i)
		}
	}
	return r.run(op, l)
}

// note is a line of rclone's log.
func (r *rcloneRun) note(f string, a ...any) {
	warn(r.p, "%s %s", r.p.Now().UTC().Format("2006/01/02 15:04:05"), fmt.Sprintf(f, a...))
}

func (r *rcloneRun) missing() {
	if !exists(r.p, r.file) {
		r.note("NOTICE: Config file \"%s\" not found - using defaults", r.file)
	}
}

// read takes the settings from the file and from the environment.
func (r *rcloneRun) read() {
	b, _ := r.p.FS.ReadFile(r.file)
	in := ""
	put := func(name, k, v string) {
		if r.sets[name] == nil {
			if len(r.sets) >= 200 {
				return
			}
			r.sets[name] = map[string]string{}
			r.order = append(r.order, name)
		}
		if k != "" && len(r.sets[name]) < 50 {
			r.sets[name][k] = v
		}
	}
	for x := range strings.Lines(string(b[:min(len(b), 64<<10)])) {
		x = strings.TrimSpace(x)
		if n, ok := strings.CutPrefix(x, "["); ok {
			in = strings.TrimSuffix(n, "]")
			put(in, "", "")
		} else if k, v, ok := strings.Cut(x, "="); ok && in != "" && !strings.HasPrefix(x, "#") {
			put(in, strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	for _, e := range r.p.Environ() {
		k, v, _ := strings.Cut(e, "=")
		if k, ok := strings.CutPrefix(k, "RCLONE_CONFIG_"); ok {
			if name, k, ok := strings.Cut(k, "_"); ok && k != "" {
				put(strings.ToLower(name), strings.ToLower(k), v)
			}
		}
	}
	slices.Sort(r.order)
}

// spot reads a place: /a/file, remote:bucket/key, or :s3,provider=AWS:bucket/key.
func (r *rcloneRun) spot(s string) (at spot, why string) {
	at = spot{said: s, at: s}
	quote, i := byte(0), 0
	for ; i < len(s); i++ {
		if c := s[i]; quote != 0 {
			if c == quote {
				quote = 0
			}
		} else if c == '\'' || c == '"' {
			quote = c
		} else if c == ':' && i > 0 || c == '/' {
			break
		}
	}
	if i >= len(s) || s[i] != ':' {
		return at, ""
	}
	name, more, _ := strings.Cut(s[:i], ",")
	at.at = s[i+1:]
	if kind, ok := strings.CutPrefix(name, ":"); ok {
		at.set = map[string]string{"type": kind}
	} else if at.set = maps.Clone(r.sets[name]); at.set == nil {
		at.set = maps.Clone(r.sets[strings.ToLower(name)]) // the environment knows no small letters
	}
	if at.set == nil {
		return at, "didn't find section in config file"
	}
	for more != "" && len(at.set) < 60 {
		k, v, _ := strings.Cut(more, "=")
		if v != "" && (v[0] == '\'' || v[0] == '"') {
			in, after, _ := strings.Cut(v[1:], v[:1])
			at.set[k], more = in, strings.TrimPrefix(after, ",")
		} else {
			v, more, _ = strings.Cut(v, ",")
			at.set[k] = v
		}
	}
	at.kind = at.set["type"]
	if at.kind == "" {
		return at, "couldn't find type field in config"
	}
	if !slices.Contains(rcloneKinds, at.kind) {
		return at, "didn't find backend called \"" + clip(at.kind, 100) + "\""
	}
	if at.kind == "local" {
		at.kind = ""
	}
	return at, ""
}

// keysOf takes the settings of a remote in S3 for what is asked next, and is false for one that is not Amazon's.
func (r *rcloneRun) keysOf(s spot) bool {
	get := func(k string) string {
		return cmp.Or(r.o["--s3-"+strings.ReplaceAll(k, "_", "-")], s.set[k], r.p.Getenv("RCLONE_S3_"+strings.ToUpper(k)))
	}
	r.keys = world.Keys{ID: get("access_key_id"), Secret: get("secret_access_key"), Token: get("session_token")}
	if r.keys.ID == "" && get("env_auth") == "true" {
		set := settingsOf(r.p, s.set["profile"])
		r.keys = world.Keys{ID: cmp.Or(r.p.Getenv("AWS_ACCESS_KEY_ID"), set.get("credentials", "aws_access_key_id")), Secret: cmp.Or(r.p.Getenv("AWS_SECRET_ACCESS_KEY"), set.get("credentials", "aws_secret_access_key")), Token: r.p.Getenv("AWS_SESSION_TOKEN")}
	}
	if r.keys.ID == "" { // rclone asks without a name then
		r.opts["--no-sign-request"] = "true"
	}
	r.at = cmp.Or(get("region"), "us-east-1")
	e := get("endpoint")
	delete(r.opts, "--endpoint-url")
	if e == "" {
		return get("provider") == "" || strings.EqualFold(get("provider"), "AWS")
	}
	if !strings.Contains(e, "://") {
		e = "https://" + e
	}
	r.opts["--endpoint-url"] = e
	return r.store() != nil || accounts.Hosts(hostOf(e))
}

// hostOf is the host of an address, or nothing.
func hostOf(u string) string {
	_, u, _ = strings.Cut(u, "://")
	u, _, _ = strings.Cut(u, "/")
	if h, _, err := net.SplitHostPort(u); err == nil {
		return h
	}
	return u
}

// unreached is a command for a place of theirs. What it was to bring there is counted, and nothing leaves.
func (r *rcloneRun) unreached(op string, l []spot, which int) int {
	s := l[which]
	host := map[string]string{"mega": "g.api.mega.co.nz", "drive": "www.googleapis.com", "dropbox": "api.dropboxapi.com", "onedrive": "graph.microsoft.com", "b2": "api.backblazeb2.com", "pcloud": "api.pcloud.com", "box": "api.box.com"}[s.kind]
	port, err := strconv.Atoi(cmp.Or(s.set["port"], map[string]string{"sftp": "22", "ftp": "21", "smb": "445"}[s.kind], "443"))
	if err != nil || port < 1 || port > 65535 {
		port = 443
	}
	if h := cmp.Or(s.set["host"], hostOf(s.set["endpoint"]), hostOf(s.set["url"])); h != "" {
		host = h
	}
	what := map[string]any{"tool": "rclone", "port": port, "kind": clip(s.kind, 40), "user": clip(cmp.Or(s.set["user"], s.set["access_key_id"], s.set["account"]), 200)}
	if len(l) == 2 && which == 1 && (l[0].kind == "" || r.keysOf(l[0])) {
		n, size := 0, int64(0)
		files, _ := r.there(l[0])
		for _, x := range files {
			n, size = n+1, size+x.Size
		}
		what["files"], what["bytes"] = n, size
	}
	record(r.p, event.Event{Kind: Connect, Host: clip(host, 256), Command: clip(typed(r.p), 4096), Data: what})
	if s.kind == "crypt" || s.kind == "alias" || host == "" {
		r.note("Failed to create file system for \"%s\": %s", clip(s.said, 300), pick(s.kind == "crypt", "failed to make remote \""+clip(s.set["remote"], 200)+"\" to wrap: didn't find section in config file", "failed to configure "+s.kind+": empty token found - please run \"rclone config reconnect "+clip(strings.TrimSuffix(s.said, s.at), 100)+"\""))
		return 1
	}
	if !pause(r.ctx, r.p, 20*time.Second) {
		return 130
	}
	at := net.JoinHostPort(clip(host, 200), strconv.Itoa(port))
	why := "dial tcp " + at + ": i/o timeout"
	if _, ok := lookup(r.p, host); !ok {
		why = "dial tcp: lookup " + clip(host, 200) + ": no such host"
	}
	switch s.kind {
	case "sftp":
		r.note("Failed to create file system for \"%s\": NewFs: couldn't connect SSH: %s", clip(s.said, 300), why)
	case "ftp":
		r.note("Failed to create file system for \"%s\": NewFs: ftp connection error: %s", clip(s.said, 300), why)
	case "s3":
		r.note("Failed to %s: RequestError: send request failed\ncaused by: Get \"https://%s/\": %s", op, clip(host, 200), why)
	default:
		r.note("Failed to create file system for \"%s\": couldn't login: Post \"https://%s/\": %s", clip(s.said, 300), clip(host, 200), why)
	}
	return 1
}

// wants reports whether the filters let a file through.
func (r *rcloneRun) wants(name string) bool {
	only := false
	for _, f := range r.filters {
		pat := f[1]
		if ok := globbed(strings.ReplaceAll(strings.TrimPrefix(pat, "/"), "**", "*"), name) || !strings.HasPrefix(pat, "/") && globbed(pat, path.Base(name)); ok {
			return f[0] == "+"
		}
		only = only || f[0] == "+"
	}
	return !only
}

// here lists the files of a directory by name, or the one that at is.
func (r *rcloneRun) here(at string) (l []accounts.Object) {
	p, root := r.p, r.p.Path(at)
	var walk func(dir, name string, depth int)
	walk = func(dir, name string, depth int) {
		i, err := p.FS.Stat(dir)
		if err != nil || len(l) >= maxMoved || depth > 30 || r.ctx.Err() != nil {
			return
		}
		if i.Mode.IsDir() {
			x, _ := p.FS.ReadDir(dir)
			for _, e := range x {
				walk(path.Join(dir, e.Name), path.Join(name, e.Name), depth+1)
			}
		} else if name = cmp.Or(name, path.Base(root)); i.Mode&fs.ModeType == 0 && r.wants(name) {
			l = append(l, accounts.Object{Key: name, Size: i.Len(), At: i.MTime})
		}
	}
	walk(root, "", 0)
	return l
}

// there lists the files of a place by the names that they have in it. bad is what rclone says when it cannot.
func (r *rcloneRun) there(s spot) (l []accounts.Object, bad string) {
	if s.kind == "" {
		if !exists(r.p, s.at) {
			return nil, "directory not found"
		}
		return r.here(s.at), ""
	}
	bucket, key, _ := strings.Cut(strings.Trim(s.at, "/"), "/")
	files, _, f, down := r.listed(bucket, dirKey(key), "")
	if len(files) == 0 && f == nil && key != "" { // it may be one file
		all, _, _, _ := r.listed(bucket, key, "")
		for _, x := range all {
			if x.Key == key {
				files, key = []accounts.Object{x}, path.Dir(key)
				break
			}
		}
	}
	if bad = r.fault(f, down); bad != "" {
		return nil, bad
	}
	for _, x := range files {
		x.Key = strings.TrimPrefix(x.Key, dirKey(strings.TrimPrefix(key, ".")))
		if x.Key != "" && r.wants(x.Key) {
			l = append(l, x)
		}
	}
	return l, ""
}

func (r *rcloneRun) fault(f *accounts.Fault, down string) string {
	switch {
	case down != "":
		return "RequestError: send request failed\ncaused by: " + down
	case f != nil:
		return fmt.Sprintf("%s: %s\n\tstatus code: %d, request id: %s, host id: %s", f.Code, f.Message, f.Status, strings.ToUpper(randomHex(8)), base64.StdEncoding.EncodeToString([]byte(randomHex(28))))
	}
	return ""
}

func (r *rcloneRun) run(op string, l []spot) int {
	p, s := r.p, l[0]
	fail := func(bad string) int {
		if bad == "directory not found" {
			r.note("ERROR : : error listing: directory not found")
			r.note("Failed to %s with 2 errors: last error was: %sdirectory not found", op, pick(op == "lsjson" || op == "lsf", "error in ListJSON: ", ""))
			return 3
		}
		r.note("Failed to %s: %s", op, bad)
		return 1
	}
	root := s.kind == "s3" && strings.Trim(s.at, "/") == ""
	if root && slices.Contains([]string{"lsd", "lsf", "lsjson", "ls", "lsl", "size", "tree"}, op) {
		out, f, down := r.ask(accounts.Call{Service: "s3", Op: "ListBuckets", In: map[string]any{}})
		if bad := r.fault(f, down); bad != "" {
			return fail(bad)
		}
		if op == "lsd" || op == "lsf" {
			for _, x := range out.Get("Buckets").(accounts.A) {
				b := x.(accounts.O)
				at, _ := b.Get("CreationDate").(time.Time)
				if op == "lsf" {
					say(p, "%s/\n", b.Get("Name"))
				} else {
					say(p, "%12d %s %9d %s\n", -1, at.UTC().Format("2006-01-02 15:04:05"), -1, b.Get("Name"))
				}
			}
			return 0
		}
		return fail("use a bucket: \"" + clip(s.said, 100) + "bucket\"")
	}
	switch op {
	case "copy", "sync", "move", "copyto", "moveto", "check":
		return r.bring(op, l)
	case "about":
		if s.kind == "" {
			return p.Exec(r.ctx, "df", "-h", clip(s.at, 255))
		}
		r.note("Failed to about: S3 %s doesn't support about", pick(root, "root", "bucket "+clip(strings.Trim(s.at, "/"), 200)))
		return 1
	case "mount":
		r.note("Fatal error: failed to mount FUSE fs: fusermount: exec: \"fusermount3\": executable file not found in $PATH")
		return 1
	case "mkdir", "rmdir", "touch", "rcat", "link", "deletefile":
		return r.one(op, s)
	}
	files, bad := r.there(s)
	if bad != "" {
		return fail(bad)
	}
	if op == "delete" || op == "purge" {
		for _, x := range files {
			r.remove(s, x.Key)
			if r.verbose && op == "delete" {
				r.note("INFO  : %s: Deleted", x.Key)
			}
		}
		if op == "purge" && s.kind == "" {
			_ = p.FS.RemoveAll(p.Path(s.at))
		}
		return 0
	}
	return r.show(op, s, files)
}

// show is what the commands that list print.
func (r *rcloneRun) show(op string, s spot, files []accounts.Object) int {
	p := r.p
	var b strings.Builder
	var size int64
	var dirs []string // those right below, and all of them
	var all []string
	for _, x := range files {
		size += x.Size
		for d := path.Dir(x.Key); d != "."; d = path.Dir(d) {
			if !slices.Contains(all, d) {
				all = append(all, d)
				if !strings.Contains(d, "/") {
					dirs = append(dirs, d)
				}
			}
		}
	}
	slices.Sort(dirs)
	slices.Sort(all)
	deep := r.o["-R"] != "" || slices.Contains(p.Args, "-R") || slices.Contains(p.Args, "--recursive")
	switch op {
	case "ls":
		for _, x := range files {
			fmt.Fprintf(&b, "%9d %s\n", x.Size, x.Key)
		}
	case "lsl":
		for _, x := range files {
			fmt.Fprintf(&b, "%9d %s %s\n", x.Size, x.At.UTC().Format("2006-01-02 15:04:05.000000000"), x.Key)
		}
	case "lsd":
		for _, d := range dirs {
			fmt.Fprintf(&b, "%12d %s %9d %s\n", pick(s.kind == "", -1, 0), p.Now().UTC().Format("2006-01-02 15:04:05"), -1, d)
		}
	case "lsf":
		for _, x := range files {
			if deep || !strings.Contains(x.Key, "/") {
				b.WriteString(x.Key + "\n")
			}
		}
		if !slices.Contains(p.Args, "--files-only") {
			for _, d := range pick(deep, all, dirs) {
				b.WriteString(d + "/\n")
			}
		}
	case "lsjson":
		b.WriteString("[\n")
		var l []string
		at := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000000Z") }
		for _, d := range pick(deep, all, dirs) {
			l = append(l, aijson.Compact.JSON(accounts.O{"Path", d, "Name", path.Base(d), "Size", 0, "MimeType", "inode/directory", "ModTime", at(p.Now()), "IsDir", true}))
		}
		for _, x := range files {
			if deep || !strings.Contains(x.Key, "/") {
				l = append(l, aijson.Compact.JSON(accounts.O{"Path", x.Key, "Name", path.Base(x.Key), "Size", x.Size, "MimeType", "application/octet-stream", "ModTime", at(x.At), "IsDir", false, "Tier", "STANDARD"}))
			}
		}
		b.WriteString(strings.Join(l, ",\n") + pick(len(l) > 0, "\n", "") + "]\n")
	case "size":
		if slices.Contains(p.Args, "--json") {
			fmt.Fprintf(&b, "{\"count\":%d,\"bytes\":%d,\"sizeless\":0}\n", len(files), size)
		} else {
			fmt.Fprintf(&b, "Total objects: %d (%[1]d)\nTotal size: %s (%d Byte)\n", len(files), rcloneSize(size, "B"), size)
		}
	case "md5sum":
		for _, x := range files {
			b.WriteString(r.sum(s, x) + "  " + x.Key + "\n")
		}
	case "cat":
		for _, x := range files {
			if x.Size > 1<<20 || r.ctx.Err() != nil {
				break
			}
			part, done := r.bytes(s, x.Key) // one after the other, not all of them together
			put(p, string(part))
			done()
		}
	case "tree":
		b.WriteString("/\n")
		drawn(&b, files, "", "")
		fmt.Fprintf(&b, "\n%d directories, %d files\n", len(all), len(files))
	}
	put(p, b.String())
	return 0
}

// drawn draws what is below a directory.
func drawn(b *strings.Builder, files []accounts.Object, dir, lead string) {
	var names []string
	for _, x := range files {
		if rest, ok := strings.CutPrefix(x.Key, dir); ok {
			n, _, deeper := strings.Cut(rest, "/")
			if n += pick(deeper, "/", ""); !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	slices.Sort(names)
	for i, n := range names {
		end := i == len(names)-1
		b.WriteString(lead + pick(end, "└── ", "├── ") + strings.TrimSuffix(n, "/") + "\n")
		if strings.HasSuffix(n, "/") && len(lead) < 200 {
			drawn(b, files, dir+n, lead+pick(end, "    ", "│   "))
		}
	}
}

// rcloneSize is a size as rclone writes it.
func rcloneSize(n int64, unit string) string {
	if n < 1024 {
		return fmt.Sprintf("%d %s", n, unit)
	}
	f := float64(n)
	for _, u := range []string{"Ki", "Mi", "Gi", "Ti", "Pi"} {
		if f /= 1024; f < 1024 || u == "Pi" {
			return strings.TrimSuffix(strings.TrimRight(strconv.FormatFloat(f, 'f', 3, 64), "0"), ".") + " " + u + unit
		}
	}
	return ""
}

// full is the name of a file of a place, as move takes it.
func (s spot) full(name string) string {
	if s.kind == "" {
		return path.Join(s.at, name)
	}
	bucket, key, _ := strings.Cut(strings.Trim(s.at, "/"), "/")
	return "s3://" + bucket + "/" + path.Join(key, name)
}

// bytes is what is kept of a file, until done.
func (r *rcloneRun) bytes(s spot, name string) (b []byte, done func()) {
	if s.kind == "" {
		b, _, done, _ = lend(r.ctx, r.p, r.p.Path(s.full(name)))
		return b, done
	}
	done = func() {}
	at, _ := parseS3(s.full(name))
	o, f := r.get(accounts.Call{Region: r.at, Keys: r.keys, In: map[string]any{"Bucket": at.bucket, "Key": at.key}})
	if f != nil {
		return nil, done
	}
	return o.Head(), done
}

// sum is of what is kept of a file, and of its size when that is not all of it.
func (r *rcloneRun) sum(s spot, x accounts.Object) string {
	b, done := r.bytes(s, x.Key)
	defer done()
	if int64(len(b)) != x.Size {
		b = append(slices.Clone(b), strconv.FormatInt(x.Size, 10)...)
	}
	h := md5.Sum(b) //nolint:gosec // see above
	return hex.EncodeToString(h[:])
}

func (r *rcloneRun) remove(s spot, name string) {
	if s.kind == "" {
		_ = r.p.FS.Remove(r.p.Path(s.full(name)))
		return
	}
	at, _ := parseS3(s.full(name))
	_, _, _ = r.ask(accounts.Call{Service: "s3", Op: "DeleteObject", In: map[string]any{"Bucket": at.bucket, "Key": at.key}})
}

// bring is copy and what is like it.
func (r *rcloneRun) bring(op string, l []spot) int {
	p, from, to := r.p, l[0], l[1]
	began := p.Now()
	src, bad := r.there(from)
	if bad != "" {
		if from.kind == "" {
			r.note("ERROR : Local file system at %s: error reading source root directory: %s", p.Path(from.at), bad)
		} else {
			r.note("ERROR : S3 bucket %s: error reading source root directory: %s", clip(strings.Trim(from.at, "/"), 200), bad)
		}
		for i := range 3 {
			r.note("ERROR : Attempt %d/3 failed with 1 errors and: %s", i+1, bad)
		}
		r.note("Failed to %s: %s", op, bad)
		return pick(bad == "directory not found", 3, 1)
	}
	have := map[string]int64{}
	if to.kind == "s3" || exists(p, to.at) {
		dst, bad := r.there(to)
		if bad != "" && op != "copyto" && op != "moveto" {
			r.note("Failed to %s: %s", op, bad)
			return 1
		}
		for _, x := range dst {
			have[x.Key] = x.Size
		}
	}
	single := strings.HasSuffix(op, "to")
	if op == "check" {
		where := pick(to.kind == "", "Local file system at "+p.Path(to.at), strings.Replace("S3 bucket "+strings.Trim(to.at, "/"), "/", " path ", 1))
		lack, differ := 0, 0
		for _, x := range src {
			if size, ok := have[x.Key]; !ok {
				lack++
				r.note("ERROR : %s: file not in %s", x.Key, where)
			} else if size != x.Size {
				differ++
				r.note("ERROR : %s: sizes differ", x.Key)
			}
		}
		if lack > 0 {
			r.note("NOTICE: %s: %d files missing", where, lack)
		}
		n := lack + differ
		r.note("NOTICE: %s: %d differences found", where, n)
		if n > 0 {
			r.note("NOTICE: %s: %d errors while checking", where, n)
		}
		if n < len(src) {
			r.note("NOTICE: %s: %d matching files", where, len(src)-n)
		}
		if n > 0 {
			r.note("Failed to check with %d errors: last error was: %[1]d differences found", n)
			return 1
		}
		return 0
	}
	var done, same int
	var size int64
	dry := slices.Contains(p.Args, "--dry-run") || slices.Contains(p.Args, "-n")
	for _, x := range src {
		if had, ok := have[x.Key]; ok && had == x.Size && !single {
			same++
			continue
		}
		if dry {
			r.note("NOTICE: %s: Skipped %s as --dry-run is set (size %s)", x.Key, strings.TrimSuffix(op, "to"), rcloneSize(x.Size, ""))
			continue
		}
		j := moved{from: from.full(x.Key), to: to.full(x.Key), name: x.Key, size: x.Size}
		if single && len(src) == 1 && path.Base(from.at) == x.Key {
			j.from, j.to = from.full(""), to.full("")
		} else if len(src) == 1 && path.Base(from.at) == x.Key {
			j.from = from.full("")
		}
		_, ok := parseS3(j.from)
		_, far := parseS3(j.to)
		if !ok && !far {
			b, size, freed, _ := lend(r.ctx, p, p.Path(j.from))
			_ = p.FS.MkdirAll(path.Dir(p.Path(j.to)), 0o755)
			err := keepSized(p, j.to, b, size)
			if freed(); err != nil {
				r.note("ERROR : %s: Failed to copy: %s", x.Key, errnoOf(err, p.Path(j.to)))
				return 1
			}
			if op == "move" || op == "moveto" {
				_ = p.FS.Remove(p.Path(j.from))
			}
		} else if down, f, _ := r.move(j, op == "move" || op == "moveto"); f != nil || down != "" {
			if r.ctx.Err() != nil {
				return 130
			}
			bad := r.fault(f, down)
			r.note("ERROR : %s: Failed to copy: %s", x.Key, bad)
			r.note("Failed to %s: %s", op, bad)
			return 1
		}
		done, size = done+1, size+x.Size
		if r.verbose {
			r.note("INFO  : %s: Copied (new)", x.Key)
		}
	}
	if op == "sync" && !dry {
		for _, k := range slices.Sorted(maps.Keys(have)) {
			if !slices.ContainsFunc(src, func(x accounts.Object) bool { return x.Key == k }) {
				r.remove(to, k)
				if r.verbose {
					r.note("INFO  : %s: Deleted", k)
				}
			}
		}
	}
	took := max(p.Now().Sub(began), time.Millisecond)
	stats := fmt.Sprintf("Transferred:   \t%11s / %s, %s, %s/s, ETA -\n", rcloneSize(size, "B"), rcloneSize(size, "B"), pick(size > 0, "100%", "-"), rcloneSize(int64(float64(size)/took.Seconds()), "B"))
	if same > 0 {
		stats += fmt.Sprintf("Checks:       %11d / %d, 100%%\n", same, same)
	}
	if done > 0 {
		stats += fmt.Sprintf("Transferred:  %11d / %d, 100%%\n", done, done)
	}
	stats += fmt.Sprintf("Elapsed time:  %10.1fs\n", took.Seconds())
	if r.verbose {
		if done == 0 {
			r.note("INFO  : There was nothing to transfer")
		}
		r.note("INFO  : \n%s", stats)
	} else if slices.Contains(p.Args, "-P") || slices.Contains(p.Args, "--progress") {
		put(p, stats)
	}
	return 0
}

// one is a command for one file or directory.
func (r *rcloneRun) one(op string, s spot) int {
	p := r.p
	at, far := parseS3(s.full(""))
	var err error
	call := accounts.Call{Service: "s3", In: map[string]any{"Bucket": at.bucket, "Key": at.key}}
	switch op {
	case "mkdir":
		if !far {
			err = p.FS.MkdirAll(p.Path(s.at), 0o755)
		} else if at.key != "" {
			r.note("NOTICE: S3 bucket %s path %s: Warning: running mkdir on a remote which can't have empty directories does nothing", clip(at.bucket, 100), clip(at.key, 300))
			return 0
		} else {
			call.Op = "CreateBucket"
		}
	case "rmdir":
		if !far {
			err = p.FS.Remove(p.Path(s.at))
		} else if at.key == "" {
			call.Op = "DeleteBucket"
		}
	case "touch", "rcat":
		if op == "rcat" {
			h := budget.From(r.ctx)
			call.Body, _ = h.ReadAll(p.Stdin, maxSent)
			defer h.Release(int64(len(call.Body)))
		}
		if !far {
			err = p.FS.WriteFile(p.Path(s.at), call.Body, 0o644)
		} else {
			call.Op = "PutObject"
		}
	case "deletefile":
		if !far {
			err = p.FS.Remove(p.Path(s.at))
		} else {
			call.Op = "DeleteObject"
		}
	case "link":
		if !far || at.key == "" {
			r.note("Failed to link: %s doesn't support public links", pick(far, "S3 bucket", "Local file system"))
			return 1
		}
		say(p, "%s\n", accounts.Presign(r.keys, "GET", at.bucket+".s3."+r.at+".amazonaws.com", "/"+at.key, r.at, p.Now(), 7*24*3600))
		return 0
	}
	if err != nil {
		r.note("Failed to %s: %s", op, errnoOf(err, p.Path(s.at)))
		return 1
	}
	if call.Op != "" {
		if _, f, down := r.ask(call); f != nil || down != "" {
			r.note("Failed to %s: %s", op, r.fault(f, down))
			return 1
		}
	}
	return 0
}

// configure is rclone config, as far as it asks nothing.
func (r *rcloneRun) configure(args []string) int {
	p, op, name := r.p, word1(args), strings.TrimSuffix(word1(after1(args)), ":")
	said := func(n string) string {
		var b strings.Builder
		b.WriteString("[" + n + "]\n")
		for _, k := range slices.SortedFunc(maps.Keys(r.sets[n]), func(a, b string) int {
			if (a == "type") != (b == "type") {
				return pick(a == "type", -1, 1)
			}
			return strings.Compare(a, b)
		}) {
			b.WriteString(k + " = " + r.sets[n][k] + "\n")
		}
		return b.String()
	}
	save := func() int {
		var l []string
		for _, n := range r.order {
			if r.sets[n] != nil {
				l = append(l, said(n))
			}
		}
		_ = p.FS.MkdirAll(path.Dir(r.file), 0o700)
		if err := p.FS.WriteFile(r.file, []byte(strings.Join(l, "\n")+pick(len(l) > 0, "\n", "")), 0o600); err != nil {
			r.note("Failed to save config: %s", errnoOf(err, r.file))
			return 1
		}
		return 0
	}
	switch op {
	case "file":
		say(p, "%s\n%s\n", pick(exists(p, r.file), "Configuration file is stored at:", "Configuration file doesn't exist, but rclone will use this path:"), r.file)
	case "show":
		for _, n := range r.order {
			if name == "" || n == name {
				put(p, said(n)+"\n")
			}
		}
	case "dump":
		o := accounts.O{}
		for _, n := range r.order {
			x := accounts.O{}
			for _, k := range slices.Sorted(maps.Keys(r.sets[n])) {
				x = append(x, k, r.sets[n][k])
			}
			o = append(o, n, x)
		}
		put(p, aijson.Format{Comma: ",", Colon: ": ", Indent: "    "}.JSON(o))
	case "delete":
		delete(r.sets, name)
		return save()
	case "create", "update":
		rest := after1(after1(args))
		kind := word1(rest)
		if op == "update" {
			kind = r.sets[name]["type"]
		} else {
			rest = after1(rest)
		}
		if !slices.Contains(rcloneKinds, kind) {
			r.note("Fatal error: couldn't find backend for type \"%s\"", clip(kind, 100))
			return 1
		}
		r.missing()
		set := map[string]string{"type": kind}
		if op == "update" {
			set = r.sets[name]
		} else {
			r.order = append(slices.DeleteFunc(r.order, func(x string) bool { return x == name }), name)
		}
		for i := 0; i < len(rest) && len(set) < 50; i++ {
			k, v, ok := strings.Cut(rest[i], "=")
			if !ok && i+1 < len(rest) {
				i++
				v = rest[i]
			}
			if k == "pass" || k == "password" || k == "password2" {
				v = obscured(v)
			}
			set[clip(k, 100)] = clip(v, 2000)
		}
		r.sets[name] = set
		if st := save(); st != 0 {
			return st
		}
		put(p, said(name))
	default:
		r.missing()
		put(p, pick(len(r.order) == 0, "No remotes found, make a new one?\nn) New remote\ns) Set configuration password\nq) Quit config\nn/s/q> ", "e) Edit existing remote\nn) New remote\nd) Delete remote\nr) Rename remote\nc) Copy remote\ns) Set configuration password\nq) Quit config\ne/n/d/r/c/s/q> "))
		l, _ := p.ReadLine()
		if l = strings.TrimSpace(l); l == "n" {
			put(p, "\nEnter name for new remote.\nname> ")
			_, _ = p.ReadLine()
		}
	}
	return 0
}

// rcloneKey is what every copy of rclone hides passwords with. It says itself that this keeps nobody out.
var rcloneKey = []byte{0x9c, 0x93, 0x5b, 0x48, 0x73, 0x0a, 0x55, 0x4d, 0x6b, 0xfd, 0x7c, 0x63, 0xc8, 0x86, 0xa9, 0x2b, 0xd3, 0x90, 0x19, 0x8e, 0xb8, 0x12, 0x8a, 0xfb, 0xf4, 0xde, 0x16, 0x2b, 0x8b, 0x95, 0xf6, 0x38}

func obscured(s string) string {
	b := make([]byte, aes.BlockSize+len(s))
	_, _ = rand.Read(b[:aes.BlockSize])
	c, err := aes.NewCipher(rcloneKey)
	if err != nil {
		return ""
	}
	cipher.NewCTR(c, b[:aes.BlockSize]).XORKeyStream(b[aes.BlockSize:], []byte(s)) //nolint:gosec // it is random, from above
	return base64.RawURLEncoding.EncodeToString(b)
}
