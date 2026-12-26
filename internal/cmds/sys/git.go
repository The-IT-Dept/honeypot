package sys

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/git"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// gitDisk is a .git directory in the visitor's files. What git writes there is git's, not something they brought.
type gitDisk struct {
	fs  *vfs.FS
	dir string
	ctx context.Context //nolint:containedctx // a repository of a visitor's may take long to read, and git.Disk has no other way to say stop
}

func (d gitDisk) Read(n string) ([]byte, error) {
	if err := d.ctx.Err(); err != nil {
		return nil, err
	}
	return d.fs.ReadFile(d.dir + "/" + n)
}

func (d gitDisk) Remove(n string) error { return d.fs.Remove(d.dir + "/" + n) }

func (d gitDisk) Write(n string, b []byte) error {
	p := d.dir + "/" + n
	if err := d.fs.WriteFile(p, b, 0o644); err == nil {
		return nil
	}
	if err := d.fs.MkdirAll(path.Dir(p), 0o755); err != nil {
		return err
	}
	return d.fs.WriteFile(p, b, pick[fs.FileMode](strings.HasPrefix(n, "objects/"), 0o444, 0o644))
}

func (d gitDisk) List(dir string) (l []string) {
	infos, err := d.fs.ReadDir(d.dir + "/" + dir)
	if err != nil {
		return nil
	}
	for _, i := range infos {
		l = append(l, i.Name+pick(i.Mode.IsDir(), "/", ""))
	}
	return l
}

// gitRepo is a repository of a visitor's, for a command that pays for what it holds of it.
func gitRepo(ctx context.Context, d git.Disk) git.Repo {
	return git.Repo{Disk: d, Rest: func() error { return budget.Rest(ctx) }, Room: func(n int) bool {
		if n < 0 {
			shell.Release(ctx, int64(-n))
			return true
		}
		return shell.Charge(ctx, int64(n))
	}}
}

// work is a command that runs in a repository.
type work struct {
	*shell.Proc
	git.Repo
	top  string // the working tree
	dir  string // where in it the command was started: "" or "src/"
	conf map[string]string
	out  strings.Builder // what git would send through its pager
	date string          // as --date says to write times
	tty  bool
}

// gitCommands are git's own, for those it has and we have not: it never says that they do not exist.
const gitCommands = "add am annotate apply archive bisect blame branch bugreport bundle cat-file check-attr check-ignore check-mailmap check-ref-format checkout checkout-index cherry cherry-pick clean clone column commit commit-graph commit-tree config count-objects credential credential-cache credential-store daemon describe diagnose diff diff-files diff-index diff-tree difftool fast-export fast-import fetch fetch-pack filter-branch fmt-merge-msg for-each-ref for-each-repo format-patch fsck fsck-objects gc get-tar-commit-id grep hash-object help hook http-backend http-fetch http-push imap-send index-pack init init-db instaweb interpret-trailers log ls-files ls-remote ls-tree mailinfo mailsplit maintenance merge merge-base merge-file merge-index merge-octopus merge-one-file merge-ours merge-recursive merge-resolve merge-subtree merge-tree mergetool mktag mktree multi-pack-index mv name-rev notes pack-objects pack-redundant pack-refs patch-id prune prune-packed pull push quiltimport range-diff read-tree rebase receive-pack reflog remote remote-ext remote-fd remote-ftp remote-ftps remote-http remote-https repack replace request-pull rerere reset restore rev-list rev-parse revert rm send-pack sh-i18n sh-prompt sh-setup shell shortlog show show-branch show-index show-ref sparse-checkout stage stash status stripspace submodule subtree switch symbolic-ref tag unpack-file unpack-objects update-index update-ref update-server-info upload-archive upload-pack var verify-commit verify-pack verify-tag version whatchanged worktree write-tree"

func gitCommand(ctx context.Context, p *shell.Proc) int {
	args := p.Args
	dir := p.Dir
	conf := map[string]string{}
	pager := true
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		a := args[0]
		args = args[1:]
		switch {
		case a == "--help" || a == "-h":
			put(p, usage(p, gitUsage))
			return 0
		case a == "--version" || a == "-v":
			put(p, "git version 2.43.0\n")
			return 0
		case a == "-P" || a == "--no-pager":
			pager = false
		case (a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree") && len(args) > 0:
			switch k, v, _ := strings.Cut(args[0], "="); a {
			case "-C":
				if dir = vfsJoin(dir, args[0]); !exists(p, dir) {
					warn(p, "fatal: cannot change to '%s': No such file or directory", clip(args[0], 300))
					return 128
				}
			case "-c":
				conf[strings.ToLower(k)] = v
			case "--git-dir", "--work-tree":
				dir = strings.TrimSuffix(vfsJoin(dir, args[0]), "/.git")
			}
			args = args[1:]
		case strings.HasPrefix(a, "--git-dir=") || strings.HasPrefix(a, "--work-tree="):
			_, v, _ := strings.Cut(a, "=")
			dir = strings.TrimSuffix(vfsJoin(dir, v), "/.git")
		case a == "--exec-path":
			put(p, "/usr/lib/git-core\n")
			return 0
		case a == "-p" || a == "--paginate" || a == "--bare" || a == "--no-optional-locks" || strings.HasPrefix(a, "--exec-path="):
		default:
			warn(p, "unknown option: %s\n%s", clip(a, 200), strings.TrimSuffix(gitUsage, "\n"))
			return 129
		}
	}
	if len(args) == 0 {
		put(p, usage(p, gitUsage))
		return 1
	}
	verb, args := args[0], args[1:]
	switch verb {
	case "version":
		put(p, "git version 2.43.0\n")
		return 0
	case "help":
		put(p, usage(p, gitUsage))
		return 0
	case "clone":
		return gitClone(ctx, p, dir, args)
	case "ls-remote":
		return gitRemoteList(ctx, p, dir, args)
	case "init", "init-db":
		return gitInit(p, dir, args, conf)
	}
	run, ok := gitVerbs[verb]
	if !ok && !slices.Contains(strings.Fields(gitCommands), verb) {
		if a := gitAlias(p, dir, conf, verb); a != "" {
			if s, sh := strings.CutPrefix(a, "!"); sh {
				return p.Script(ctx, s+" "+quoted(args))
			}
			q := *p
			q.Args = append(strings.Fields(a), args...)
			if q.Args[0] != verb && len(q.Args) < 200 && !strings.Contains(verb, " ") {
				return q.Exec(ctx, "git", q.Args...)
			}
		}
		warn(p, "git: '%s' is not a git command. See 'git --help'.%s", clip(verb, 200), gitLike(verb))
		return 1
	}
	top := repoRoot(p, dir)
	if verb == "config" && (top == "" || slices.Contains(args, "--global") || slices.Contains(args, "--system")) {
		return gitConfig(p, "", args, conf)
	}
	if top == "" {
		if verb == "diff" && len(args) >= 2 { // as with --no-index
			return p.Exec(ctx, "diff", append([]string{"-u"}, args[len(args)-2:]...)...)
		}
		if verb == "hash-object" {
			w := &work{Proc: p, conf: conf}
			return gitHash(w, args)
		}
		warn(p, "fatal: not a git repository (or any of the parent directories): .git")
		return 128
	}
	store := top + "/.git"
	if !exists(p, store) { // a bare one
		store = top
	} else if b, err := p.FS.ReadFile(store); err == nil { // of a work tree or a submodule
		if s, ok := strings.CutPrefix(strings.TrimSpace(string(b[:min(len(b), 4096)])), "gitdir: "); ok {
			store = vfsJoin(top, s)
		}
	}
	quick, stop := context.WithTimeout(ctx, gitTime)
	defer stop()
	global := gitGlobal(p)
	if i, err := p.FS.Stat(store); err == nil && i.UID != p.User.UID && strconv.Itoa(i.UID) != p.Getenv("SUDO_UID") {
		if !slices.ContainsFunc(global, func(s git.Setting) bool {
			return s.Key == "safe.directory" && (s.Value == "*" || strings.TrimSuffix(s.Value, "/") == top)
		}) && conf["safe.directory"] != "*" {
			warn(p, "fatal: detected dubious ownership in repository at '%s'\nTo add an exception for this directory, call:\n\n\tgit config --global --add safe.directory %[1]s", clip(top, 1000))
			return 128
		}
	}
	w := &work{Proc: p, Repo: gitRepo(quick, gitDisk{ownFS(p), store, quick}), top: top, conf: map[string]string{}, tty: p.IsTTY(1)}
	if rel, ok := strings.CutPrefix(dir+"/", top+"/"); ok {
		w.dir = rel
	}
	local, _ := w.Disk.Read("config")
	for _, s := range append(global, git.Settings(local)...) {
		w.conf[s.Key] = s.Value
	}
	maps.Copy(w.conf, conf)
	if verb == "config" {
		return gitConfig(p, store, args, conf)
	}
	status := 0
	if ok {
		status = run(ctx, w, args)
	}
	if w.out.Len() > 0 {
		if w.tty && pager && p.Has("less") && strings.Count(w.out.String(), "\n") >= second(p.Size()) {
			q := *p
			q.Stdin = strings.NewReader(w.out.String())
			q.Exec(ctx, "less", "-FRX")
		} else {
			put(p, w.out.String())
		}
	}
	return status
}

func second(_, b int) int { return b }

// gitCommon are the commands that git takes a first letter or two for when it guesses what was meant.
const gitCommon = "add bisect branch clone commit diff fetch grep init log merge mv pull push rebase reset restore rm show status switch tag"

// gitLike names the commands that a word may have been meant for, as git finds them: those it begins, and those that
// are the fewest changes away.
func gitLike(verb string) string {
	if len(verb) > 40 {
		return ""
	}
	var l []string
	best, near := 7, []string(nil)
	for _, n := range strings.Fields(gitCommands) {
		if strings.HasPrefix(n, verb) && slices.Contains(strings.Fields(gitCommon), n) {
			l = append(l, n)
			continue
		}
		if d := letters(verb, n) + 1; d < best {
			best, near = d, []string{n}
		} else if d == best && d < 7 {
			near = append(near, n)
		}
	}
	if l = append(l, near...); len(near) == 0 {
		return ""
	}
	return "\n\nThe most similar command" + plural(len(l), " is", "s are") + "\n\t" + strings.Join(l, "\n\t")
}

// letters is what it costs to make b of a: 1 for a letter that is put in, 2 for one that is another, 3 for one that is
// taken out, and nothing for two that change places.
func letters(a, b string) int {
	var older []int
	prev, row := []int(nil), make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := 1; i <= len(a); i++ {
		older, prev, row = prev, row, make([]int, len(b)+1)
		row[0] = 3 * i
		for j := 1; j <= len(b); j++ {
			row[j] = min(prev[j]+3, row[j-1]+1, prev[j-1]+pick(a[i-1] == b[j-1], 0, 2))
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				row[j] = min(row[j], older[j-2])
			}
		}
	}
	return row[len(b)]
}

func gitAlias(p *shell.Proc, dir string, conf map[string]string, verb string) string {
	if a := conf["alias."+strings.ToLower(verb)]; a != "" {
		return a
	}
	l := gitGlobal(p)
	if top := repoRoot(p, dir); top != "" {
		b, _ := p.FS.ReadFile(top + "/.git/config")
		l = append(l, git.Settings(b)...)
	}
	for _, s := range slices.Backward(l) {
		if s.Key == "alias."+strings.ToLower(verb) {
			return s.Value
		}
	}
	return ""
}

func gitGlobal(p *shell.Proc) []git.Setting {
	home := p.Getenv("HOME")
	sys, _ := p.FS.ReadFile("/etc/gitconfig")
	xdg, _ := p.FS.ReadFile(home + "/.config/git/config")
	own, _ := p.FS.ReadFile(home + "/.gitconfig")
	return slices.Concat(git.Settings(sys), git.Settings(xdg), git.Settings(own))
}

func gitInit(p *shell.Proc, dir string, args []string, conf map[string]string) int {
	o, bad := getopt("q,quiet bare b:,initial-branch template: separate-git-dir: shared", args)
	if bad != "" {
		warn(p, "error: unknown option `%s'\nusage: git init [-q | --quiet] [--bare] [--template=<template-directory>]\n                [--separate-git-dir <git-dir>] [--object-format=<format>]\n                [-b <branch-name> | --initial-branch=<branch-name>]\n                [--shared[=<permissions>]] [<directory>]", strings.TrimLeft(bad, "-"))
		return 129
	}
	at := vfsJoin(dir, append(o.args, ".")[0])
	store := pick(o.has("bare"), at, at+"/.git")
	if exists(p, store+"/HEAD") {
		if !o.has("q") {
			say(p, "Reinitialized existing Git repository in %s/\n", clip(store, 4096))
		}
		return 0
	}
	branch := cmpOr(o.get("b", ""), conf["init.defaultbranch"])
	for _, s := range gitGlobal(p) {
		if s.Key == "init.defaultbranch" && branch == "" {
			branch = s.Value
		}
	}
	if err := newRepo(p, store, cmpOr(clip(branch, 200), "master"), pick(o.has("bare"), "bare", "")); err != nil {
		warn(p, "fatal: cannot mkdir %s: Permission denied", clip(at, 300))
		return 128
	}
	if branch == "" && !o.has("q") {
		warn(p, "hint: Using 'master' as the name for the initial branch. This default branch name\nhint: is subject to change. To configure the initial branch name to use in all\nhint: of your new repositories, which will suppress this warning, call:\nhint: \nhint: \tgit config --global init.defaultBranch <name>\nhint: \nhint: Names commonly chosen instead of 'master' are 'main', 'trunk' and\nhint: 'development'. The just-created branch can be renamed via this command:\nhint: \nhint: \tgit branch -m <name>")
	}
	if !o.has("q") {
		say(p, "Initialized empty Git repository in %s/\n", clip(store, 4096))
	}
	return 0
}

// newRepo makes a repository whose .git is store.
func newRepo(p *shell.Proc, store, branch, conf string) error {
	f := ownFS(p)
	for _, d := range []string{"/branches", "/hooks", "/info", "/objects/info", "/objects/pack", "/refs/heads", "/refs/tags"} {
		if err := f.MkdirAll(store+d, 0o755); err != nil {
			return err
		}
	}
	for _, h := range git.Hooks {
		_ = f.WriteFile(store+"/hooks/"+h+".sample", []byte(git.Sample(h)), 0o755)
	}
	return git.Create(gitDisk{f, store, context.Background()}, branch, conf)
}

func gitConfig(p *shell.Proc, store string, args []string, conf map[string]string) int {
	o, bad := getopt("global local system worktree l,list get get-all unset unset-all add z,null e,edit show-origin show-scope type: bool int path f:,file name-only default: replace-all remove-section get-regexp", args)
	if bad != "" {
		warn(p, "error: unknown option `%s'\nusage: git config [<options>]", strings.TrimLeft(bad, "-"))
		return 129
	}
	file := store + "/config"
	switch {
	case o.get("f", "") != "":
		file = p.Path(o.get("f", ""))
	case o.has("global"):
		file = p.Getenv("HOME") + "/.gitconfig"
	case o.has("system"):
		file = "/etc/gitconfig"
	case store == "" && (len(o.args) > 1 || o.has("unset")):
		warn(p, "fatal: not in a git directory")
		return 128
	}
	one := o.has("global", "system", "local", "f")
	var l []git.Setting
	if b, err := p.FS.ReadFile(file); err == nil {
		l = git.Settings(b)
	} else if one && o.has("l") {
		warn(p, "fatal: unable to read config file '%s': No such file or directory", clip(file, 300))
		return 128
	}
	if !one {
		l = append(gitGlobal(p), l...)
		for _, k := range slices.Sorted(maps.Keys(conf)) {
			l = append(l, git.Setting{Key: k, Value: conf[k]})
		}
	}
	key := append(slices.Clone(o.args), "")[0]
	switch {
	case o.has("l"):
		for _, s := range l {
			put(p, clip(s.Key, 500)+pick(o.has("name-only"), "", "="+s.Value)+"\n")
		}
		return 0
	case key == "":
		warn(p, "usage: git config [<options>]")
		return 129
	case o.has("get-regexp"):
		for _, s := range l {
			if strings.Contains(s.Key, strings.Trim(key, "^$.*")) {
				put(p, s.Key+" "+s.Value+"\n")
			}
		}
		return 0
	case strings.IndexByte(key, '.') < 1:
		warn(p, "error: key does not contain a section: %s", clip(key, 300))
		return 1
	case len(o.args) > 1 && !o.has("get", "unset", "get-all"), o.has("unset", "unset-all"):
		b, _ := p.FS.ReadFile(file)
		var ok bool
		if o.has("add") && !o.has("unset") {
			have := strings.Count(string(b), "\n")
			b, ok = git.SetSetting(append(b, "["+strings.Replace(key, ".", "]\n\t", 1)+" = "+clip(o.args[1], 4096)+"\n"...), "x.y", "", true)
			ok = ok || strings.Count(string(b), "\n") > have
		} else {
			b, ok = git.SetSetting(b, clip(key, 500), clip(append(o.args, "")[1], 4096), o.has("unset", "unset-all"))
		}
		if !ok {
			return 5
		}
		if err := p.FS.WriteFile(file, b, 0o644); err != nil { // it may hold a hook or an alias that runs something
			warn(p, "error: could not lock config file %s: Permission denied", clip(file, 300))
			return 4
		}
		return 0
	}
	at := strings.ToLower(key[:strings.IndexByte(key, '.')]) + key[strings.IndexByte(key, '.'):strings.LastIndexByte(key, '.')] + strings.ToLower(key[strings.LastIndexByte(key, '.'):])
	found := false
	for i, s := range l {
		if s.Key != at {
			continue
		}
		if found = true; o.has("get-all") || !slices.ContainsFunc(l[i+1:], func(x git.Setting) bool { return x.Key == at }) {
			put(p, s.Value+"\n")
		}
	}
	if !found && o.has("default") {
		put(p, o.get("default", "")+"\n")
		return 0
	}
	return pick(found, 0, 1)
}

func gitRemoteList(ctx context.Context, p *shell.Proc, dir string, args []string) int {
	o, _ := getopt("h,heads t,tags refs q,quiet exit-code symref sort: get-url", args)
	url := append(slices.Clone(o.args), "")[0]
	if url == "" || !strings.ContainsAny(url, ":/") {
		if top := repoRoot(p, dir); top != "" {
			b, _ := p.FS.ReadFile(top + "/.git/config")
			for _, s := range git.Settings(b) {
				if s.Key == "remote."+cmpOr(url, "origin")+".url" {
					url = s.Value
				}
			}
		}
	}
	if !strings.ContainsAny(url, ":/") {
		warn(p, "fatal: %s", pick(url == "", "No remote configured to list refs from.", "'"+clip(url, 200)+"' does not appear to be a git repository\nfatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists."))
		return 128
	}
	if s := gitSmart(ctx, p, url, "git-upload-pack"); s != nil {
		if s.why != "" {
			warn(p, "fatal: %s", s.why)
			return 128
		}
		for _, n := range slices.Sorted(maps.Keys(s.refs)) {
			if (!o.has("h") || strings.HasPrefix(n, "refs/heads/")) && (!o.has("t") || strings.HasPrefix(n, "refs/tags/")) {
				put(p, s.refs[n]+"\t"+n+"\n")
			}
		}
		return 0
	}
	fetched(p, url, "", "pretended")
	if why := gitReach(ctx, p, url); why != "" {
		warn(p, "fatal: %s", why)
		return 128
	}
	r := git.Repo{Disk: git.Memory{}}
	id := gitOrigin(p, r, url)
	if !o.has("h") {
		put(p, id+"\tHEAD\n")
	}
	put(p, id+"\trefs/heads/main\n")
	return 0
}

// fetched records what is brought from a repository somewhere else, or sent to one.
func fetched(p *shell.Proc, url, file, outcome string) {
	record(p, event.Event{Kind: event.Download, URL: clip(url, 2048), File: file, Data: map[string]any{"tool": "git", "outcome": outcome, "args": clip(strings.Join(p.Args, " "), 4096)}})
}

// gitClone pretends for a repository somewhere else: nothing is fetched, and the copy holds a README. One of this machine
// is copied.
func gitClone(ctx context.Context, p *shell.Proc, dir string, args []string) int {
	o, bad := getopt("depth: b:,branch recursive,recurse-submodules q,quiet single-branch no-single-branch no-tags j:,jobs no-checkout,n bare mirror shallow-submodules c:,config progress v,verbose filter: o:,origin l,local no-hardlinks s,shared", args)
	if bad != "" || len(o.args) == 0 {
		warn(p, "%s\n\nusage: git clone [<options>] [--] <repo> [<dir>]", pick(bad != "", "error: unknown option `"+strings.TrimLeft(bad, "-")+"'", "fatal: You must specify a repository to clone."))
		return 129
	}
	url := clip(strings.ReplaceAll(o.args[0], "\n", ""), 2048)
	name := strings.TrimSuffix(path.Base(strings.TrimSuffix(strings.TrimRight(url, "/"), "/.git")), ".git")
	name = name[strings.LastIndexByte(name, ':')+1:]
	bare := o.has("bare", "mirror")
	if name += pick(bare, ".git", ""); len(o.args) > 1 {
		name = o.args[1]
	}
	at := vfsJoin(dir, name)
	fetched(p, url, at, "pretended")
	if l, err := p.FS.ReadDir(at); err == nil && len(l) > 0 {
		warn(p, "fatal: destination path '%s' already exists and is not an empty directory.", clip(name, 300))
		return 128
	}
	from := "" // the .git of one that is here
	if local := strings.TrimPrefix(url, "file://"); !strings.Contains(local, ":") {
		if url = vfsJoin(dir, local); exists(p, url+"/.git/HEAD") {
			from = url + "/.git"
		} else if from = url; !exists(p, url+"/HEAD") {
			warn(p, "fatal: repository '%s' does not exist", local)
			return 128
		}
	}
	if !o.has("q") {
		warn(p, "Cloning into %s'%s'...", pick(bare, "bare repository ", ""), clip(name, 300))
	}
	r := git.Repo{Disk: git.Memory{}}
	far := (*smart)(nil) // one that is on a server of the site
	if from == "" {
		if far = gitSmart(ctx, p, url, "git-upload-pack"); far == nil {
			if why := gitReach(ctx, p, url); why != "" {
				warn(p, "fatal: %s", why)
				return 128
			}
		} else {
			r = gitRepo(ctx, git.Memory{})
			if far.why != "" || !far.clone(ctx, r, o.has("depth"), o.has("q")) {
				warn(p, "fatal: %s", far.why)
				return 128
			}
			from = "far"
		}
	}
	branch, id := "main", ""
	if from != "" {
		if far == nil {
			r.Disk = gitDisk{p.FS, from, ctx}
		}
		ref, _ := r.Head()
		branch = git.Branch(ref)
	} else {
		id = gitOrigin(p, r, url)
	}
	remote := cmpOr(o.get("o", ""), "origin")
	conf := "bare[remote \"" + remote + "\"]\n\turl = " + url + "\n"
	if !bare {
		conf = "[remote \"" + remote + "\"]\n\turl = " + url + "\n\tfetch = +refs/heads/*:refs/remotes/" + remote + "/*\n[branch \"" + branch + "\"]\n\tremote = " + remote + "\n\tmerge = refs/heads/" + branch + "\n"
	}
	store := at + pick(bare, "", "/.git")
	if b := o.get("b", ""); b != "" && from == "" { // for all that we know it has that one
		conf, branch = strings.ReplaceAll(conf, "\""+branch+"\"]", "\""+b+"\"]"), clip(b, 200)
	}
	if err := newRepo(p, store, branch, conf); err != nil {
		warn(p, "fatal: could not create work tree dir '%s': Permission denied", clip(name, 300))
		return 128
	}
	w := &work{Proc: p, Repo: gitRepo(ctx, gitDisk{ownFS(p), store, ctx}), top: at, conf: map[string]string{}}
	for _, s := range gitGlobal(p) {
		w.conf[s.Key] = s.Value
	}
	for _, x := range r.Objects() {
		if kind, b, err := r.Object(x); err == nil {
			_, _ = w.Put(kind, b)
		}
	}
	by, _ := w.person("committer")
	under := pick(bare, "refs/heads/", "refs/remotes/"+remote+"/")
	refs := map[string]string{}
	for n, x := range r.Refs("refs/heads") {
		refs[under+git.Branch(n)] = x
	}
	maps.Copy(refs, r.Refs("refs/tags"))
	if from == "" {
		refs[under+branch] = id
	}
	_ = w.Pack(refs)
	if from != "" {
		if b, ok := r.Disk.Read("shallow"); ok == nil {
			_ = w.Disk.Write("shallow", b)
		}
		if id = r.Ref("refs/heads/" + cmpOr(o.get("b", ""), branch)); id == "" {
			warn(p, "warning: You appear to have cloned an empty repository.")
			return 0
		}
		if b := o.get("b", ""); b != "" {
			branch = b
			_ = w.Disk.Write("HEAD", []byte("ref: refs/heads/"+b+"\n"))
		}
	}
	if !bare {
		_ = w.Disk.Write("refs/remotes/"+remote+"/HEAD", []byte("ref: refs/remotes/"+remote+"/"+branch+"\n"))
		_ = w.SetRef("refs/heads/"+branch, id, by, "clone: from "+url)
		if !o.has("no-checkout") {
			w.checkout(w.head(), func(string) bool { return true }, true)
		}
	}
	if o.has("q") {
		return 0
	}
	if from != "" {
		if far == nil {
			warn(p, "done.")
		}
		return 0
	}
	if !p.IsTTY(2) { // git shows how far it is to people only
		return 0
	}
	n := 90 + p.Deps.Machine.Seed.Int("git/n/"+url, 4000)
	warn(p, "remote: Enumerating objects: %d, done.\nremote: Counting objects: 100%% (%[1]d/%[1]d), done.\nremote: Compressing objects: 100%% (%[2]d/%[2]d), done.\nremote: Total %[1]d (delta %[3]d), reused %[4]d (delta %[3]d), pack-reused 0\nReceiving objects: 100%% (%[1]d/%[1]d), %.2[5]f MiB | 11.42 MiB/s, done.\nResolving deltas: 100%% (%[3]d/%[3]d), done.", n, n*2/3, n/3, n*3/4, float64(n)/310)
	return 0
}

// gitOrigin makes the history that a repository somewhere else has, for all that we know: a commit with a README. It is
// the same each time that it is asked for.
func gitOrigin(p *shell.Proc, r git.Repo, url string) string {
	name := clip(strings.TrimSuffix(path.Base(strings.TrimRight(url, "/")), ".git"), 200)
	name = name[strings.LastIndexByte(name, ':')+1:]
	owner := path.Base(path.Dir(strings.TrimRight(strings.ReplaceAll(url, ":", "/"), "/")))
	if owner == "." || owner == "/" || strings.Contains(owner, ".") {
		owner = name
	}
	owner = strings.Map(func(c rune) rune { return pick(c < ' ' || c == '<' || c == '>', '-', c) }, clip(owner, 60))
	m := p.Deps.Machine
	by := git.Person{Name: owner, Email: strings.ToLower(owner) + "@users.noreply.github.com", At: m.First.UTC().Add(-time.Duration(3+m.Seed.Int("git/at/"+url, 400*24*3600)) * time.Second).Truncate(time.Second)}
	blob, _ := r.Put("blob", []byte("# "+name+"\n"))
	files := map[string]git.File{"README.md": {Mode: git.Plain, ID: blob}}
	for f, text := range filesOf(url) {
		id, _ := r.Put("blob", []byte(text))
		files[f] = git.File{Mode: git.Plain, ID: id}
	}
	tree, _ := r.PutTree(files)
	id, _ := r.PutCommit(git.Commit{Tree: tree, Author: by, Committer: by, Message: "Initial commit\n"})
	return id
}

func (w *work) say(f string, a ...any) {
	if n := w.out.Len(); n < maxGitOut {
		fmt.Fprintf(&w.out, f, a...)
		if w.Room != nil {
			w.Room(2 * (w.out.Len() - n))
		}
	}
}

// ink colours s as git does on a terminal.
func (w *work) ink(code, s string) string {
	if !w.tty || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[m"
}

func (w *work) fail(status int, f string, a ...any) int {
	warn(w.Proc, f, a...)
	return status
}

func (w *work) unknown(rev string) int {
	return w.fail(128, "fatal: ambiguous argument '%s': unknown revision or path not in the working tree.\nUse '--' to separate paths from revisions, like this:\n'git <command> [<revision>...] -- [<file>...]'", clip(rev, 300))
}

// person is who runs git, as it finds out. ok is false when it cannot.
func (w *work) person(what string) (git.Person, bool) {
	up := strings.ToUpper(what)
	x := git.Person{Name: cmpOr(w.Getenv("GIT_"+up+"_NAME"), w.conf["user.name"]), Email: cmpOr(w.Getenv("GIT_"+up+"_EMAIL"), cmpOr(w.conf["user.email"], w.Getenv("EMAIL"))), At: w.Now().UTC().Truncate(time.Second)}
	if s := w.Getenv("GIT_" + up + "_DATE"); s != "" {
		x.At = gitDate(s, x.At)
	}
	clean := func(s string) string {
		return strings.TrimSpace(strings.Map(func(c rune) rune { return pick(c < ' ' || c == '<' || c == '>', -1, c) }, clip(s, 300)))
	}
	x.Name, x.Email = clean(cmpOr(x.Name, w.User.Name)), clean(x.Email)
	if x.Email == "" {
		m := w.Deps.Machine
		if m.Domain == "" || w.conf["user.useconfigonly"] == "true" {
			return x, false
		}
		x.Email = w.User.Name + "@" + m.FQDN()
	}
	return x, true
}

func gitDate(s string, now time.Time) time.Time {
	s = strings.TrimPrefix(s, "@")
	sec, zone, _ := strings.Cut(s, " ")
	if n, err := strconv.ParseInt(sec, 10, 64); err == nil && n > 1e8 && n < 1<<40 {
		if z, err := time.Parse("-0700", zone); err == nil && zone != "+0000" {
			return time.Unix(n, 0).In(z.Location())
		}
		return time.Unix(n, 0).UTC()
	}
	for _, f := range []string{"2006-01-02 15:04:05 -0700", "2006-01-02T15:04:05Z07:00", "2006-01-02T15:04:05-0700", "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02 15:04", "Mon Jan 2 15:04:05 2006 -0700", "Mon, 2 Jan 2006 15:04:05 -0700"} {
		if t, err := time.Parse(f, s); err == nil {
			if _, off := t.Zone(); off == 0 {
				return t.UTC()
			}
			return t
		}
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Add(time.Duration(now.Hour())*time.Hour + time.Duration(now.Minute())*time.Minute + time.Duration(now.Second())*time.Second)
	}
	return now
}

const (
	maxWork   = 20000    // files of a working tree that are looked at
	maxGitOut = 16 << 20 // bytes that one command says
	gitTime   = 20 * time.Second
)

// ignores are the patterns of the .gitignore files, with the directory each is for.
type ignores []struct{ dir, pattern string }

func (l ignores) match(file string, dir bool) bool {
	out := false
	for _, x := range l {
		rel, ok := strings.CutPrefix(file, x.dir)
		if !ok {
			continue
		}
		s, not := strings.CutPrefix(x.pattern, "!")
		s, only := strings.CutSuffix(s, "/")
		if only && !dir {
			continue
		}
		hit := false
		if anchored := strings.Contains(s, "/"); anchored {
			hit, _ = path.Match(strings.TrimPrefix(strings.TrimSuffix(s, "/**"), "/"), rel)
			if s, ok := strings.CutPrefix(s, "**/"); ok && !hit {
				hit, _ = path.Match(s, path.Base(rel))
			}
		} else {
			hit, _ = path.Match(s, path.Base(rel))
		}
		if hit {
			out = !not
		}
	}
	return out
}

func (w *work) ignore(l ignores, dir string) ignores {
	read := func(file string) {
		b, _ := w.FS.ReadFile(file)
		for s := range strings.SplitSeq(string(b[:min(len(b), 64<<10)]), "\n") {
			if s = strings.TrimRight(s, " \r\t"); s != "" && s[0] != '#' && len(l) < 1000 {
				l = append(slices.Clip(l), struct{ dir, pattern string }{dir, s})
			}
		}
	}
	if dir == "" {
		read(w.Disk.(gitDisk).dir + "/info/exclude")
	}
	read(w.top + "/" + dir + ".gitignore")
	return l
}

// walk looks at the working tree. f gets each file, and what is ignored too when all is set. A directory without a file
// that known has is given as one, with a slash at its end, unless each is set.
func (w *work) walk(known func(string) bool, each, all bool, f func(name string, i vfs.Info, ignored bool)) {
	n := 0
	var visit func(dir string, l ignores, depth int, hidden bool)
	visit = func(dir string, l ignores, depth int, hidden bool) {
		l = w.ignore(l, dir)
		infos, err := w.FS.ReadDir(w.top + "/" + strings.TrimSuffix(dir, "/"))
		if err != nil || depth > 40 {
			return
		}
		for _, i := range infos {
			name := dir + i.Name
			if n++; n > maxWork {
				return
			}
			if i.Name == ".git" {
				continue
			}
			tracked := i.Mode.IsDir() && known(name+"/")
			ignored := hidden || !known(name) && !tracked && l.match(name, i.Mode.IsDir())
			if ignored && !all {
				continue
			}
			if i.Mode.IsDir() {
				if !tracked && !each {
					if w.holds(name, 0) {
						f(name+"/", i, ignored)
					}
					continue
				}
				visit(name+"/", l, depth+1, ignored)
				continue
			}
			f(name, i, ignored)
		}
	}
	visit("", nil, 0, false)
}

// holds reports whether a directory has any file in it: git does not know of empty ones.
func (w *work) holds(dir string, depth int) bool {
	l, _ := w.FS.ReadDir(w.top + "/" + dir)
	for _, i := range l {
		if !i.Mode.IsDir() || depth < 20 && w.holds(dir+"/"+i.Name, depth+1) {
			return true
		}
	}
	return false
}

func fileMode(i vfs.Info) string {
	switch {
	case i.Mode&fs.ModeSymlink != 0:
		return git.Link
	case i.Mode.Perm()&0o100 != 0:
		return git.Exec
	}
	return git.Plain
}

// file reads one of the working tree. ok is false when it is not there.
func (w *work) file(name string) (b []byte, i vfs.Info, ok bool) {
	i, err := w.FS.Lstat(w.top + "/" + name)
	if err != nil || i.Mode.IsDir() || w.Disk.(gitDisk).ctx.Err() != nil {
		return nil, i, false
	}
	if i.Mode&fs.ModeSymlink != 0 {
		return []byte(i.Target), i, true
	}
	b, err = w.FS.ReadFile(w.top + "/" + name)
	return b, i, err == nil
}

// state is what the index has, and tree what the files are now: those that the index knows.
func (w *work) state() (index, tree map[string]git.File) {
	index, tree = map[string]git.File{}, map[string]git.File{}
	for _, e := range w.Index() {
		index[e.Path] = e.File
		i, err := w.FS.Lstat(w.top + "/" + e.Path)
		if err != nil || i.Mode.IsDir() {
			continue
		}
		if i.Len() == e.Size && i.MTime.Unix() == e.At.Unix() && i.MTime.Nanosecond() == e.At.Nanosecond() && fileMode(i) == e.Mode {
			tree[e.Path] = e.File
			continue
		}
		if b, i, ok := w.file(e.Path); ok {
			tree[e.Path] = git.File{Mode: fileMode(i), ID: git.ID("blob", b)}
		}
	}
	return index, tree
}

// head are the files of the last commit.
func (w *work) head() map[string]git.File {
	if _, id := w.Head(); id != "" {
		if c, err := w.Commit(id); err == nil {
			return w.Files(c.Tree)
		}
	}
	return map[string]git.File{}
}

// read is for git.Between: the content of a file as it was stored, or as it lies there.
func (w *work) read(name string, f git.File, _ bool) []byte {
	if _, b, err := w.Object(f.ID); err == nil {
		return b
	}
	b, _, _ := w.file(name)
	return b
}

// path is an argument as the index has it.
func (w *work) path(a string) (string, bool) {
	full := vfsJoin(w.top+"/"+w.dir, a)
	if strings.HasPrefix(a, "/") {
		full = path.Clean(a)
	}
	if full == w.top {
		return "", true
	}
	rel, ok := strings.CutPrefix(full, w.top+"/")
	return rel, ok
}

// match says which files the arguments mean: themselves, what is below them, or by a pattern.
func (w *work) match(args []string) func(string) bool {
	if len(args) == 0 {
		return func(string) bool { return true }
	}
	var l []string
	for _, a := range args {
		if a == ":/" || a == ":" {
			l = append(l, "")
		} else if s, ok := w.path(a); ok {
			l = append(l, s)
		}
	}
	return func(f string) bool {
		return slices.ContainsFunc(l, func(s string) bool {
			if s == "" || f == s || strings.HasPrefix(f, s+"/") {
				return true
			}
			ok, _ := path.Match(s, f)
			return ok || strings.HasPrefix(s, "*") && matchLast(s, f)
		})
	}
}

func matchLast(s, f string) bool { ok, _ := path.Match(s, path.Base(f)); return ok }

// checkout makes the working tree and the index what files says, for those that only has, and leaves the rest alone.
func (w *work) checkout(files map[string]git.File, only func(string) bool, index bool) {
	have := map[string]git.Staged{}
	for _, e := range w.Index() {
		have[e.Path] = e
	}
	own := ownFS(w.Proc)
	for p := range have {
		if _, ok := files[p]; !ok && only(p) {
			_ = own.Remove(w.top + "/" + p)
			for d := path.Dir(p); d != "." && own.Remove(w.top+"/"+d) == nil; d = path.Dir(d) {
			}
			delete(have, p)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(files)) {
		f := files[p]
		if !only(p) {
			continue
		}
		if b, i, ok := w.file(p); !ok || git.ID("blob", b) != f.ID || fileMode(i) != f.Mode {
			_, b, err := w.Object(f.ID)
			if err != nil {
				continue
			}
			full := w.top + "/" + p
			_ = own.MkdirAll(path.Dir(full), 0o755)
			_ = own.Remove(full)
			if f.Mode == git.Link {
				_ = own.Symlink(string(b), full)
			} else {
				_ = own.WriteFile(full, b, pick[fs.FileMode](f.Mode == git.Exec, 0o755, 0o644))
			}
		}
		have[p] = w.staged(p, f)
	}
	if index {
		_ = w.SetIndex(slices.Collect(maps.Values(have)))
	}
}

// staged is the entry for a file as it lies there.
func (w *work) staged(name string, f git.File) git.Staged {
	e := git.Staged{Path: name, File: f, UID: w.User.UID, GID: w.User.GID}
	if i, err := w.FS.Lstat(w.top + "/" + name); err == nil {
		e.Size, e.At, e.Inode, e.UID, e.GID = i.Len(), i.MTime, int(uint32(i.Ino)), i.UID, i.GID
	}
	return e
}
