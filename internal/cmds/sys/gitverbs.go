package sys

import (
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/git"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// gitVerbs are the commands that work on a repository. Those that git has and that are not here do nothing.
var gitVerbs map[string]func(context.Context, *work, []string) int

func init() {
	gitVerbs = map[string]func(context.Context, *work, []string) int{
		"add": gitAdd, "stage": gitAdd, "commit": gitCommit, "status": gitStatus, "log": gitLog, "whatchanged": gitLog, "show": gitShow, "diff": gitDiff,
		"branch": gitBranch, "checkout": gitCheckout, "switch": gitCheckout, "restore": gitRestore, "reset": gitReset, "rm": gitRemove, "mv": gitMove, "tag": gitTag,
		"remote": gitRemote, "fetch": gitFetch, "pull": gitFetch, "push": gitPush, "rev-parse": gitRevParse, "rev-list": gitLog, "reflog": gitReflog, "ls-files": gitFiles,
		"ls-tree": gitTree, "cat-file": gitCat, "hash-object": func(_ context.Context, w *work, a []string) int { return gitHash(w, a) }, "show-ref": gitRefs, "for-each-ref": gitRefs,
		"symbolic-ref": gitSymbolic, "blame": gitBlame, "annotate": gitBlame, "shortlog": gitShort, "describe": gitDescribe, "clean": gitClean, "grep": gitGrep, "stash": gitStash,
		"merge": gitMerge, "rebase": gitMerge, "cherry-pick": gitPick, "revert": gitPick, "merge-base": gitBase, "write-tree": gitWriteTree, "count-objects": gitCount, "var": gitVar, "fsck": gitCheck,
		"worktree": gitWorktree, "format-patch": gitPatch, "bisect": gitBisect, "name-rev": gitNameRev, "update-ref": gitUpdateRef, "check-ignore": gitIgnored,
	}
}

func (w *work) badOption(verb, bad string) int {
	if strings.HasPrefix(bad, "--") {
		return w.fail(129, "error: unknown option `%s'\nusage: git %s [<options>]", clip(bad[2:], 200), verb)
	}
	return w.fail(129, "error: unknown switch `%s'\nusage: git %s [<options>]", clip(bad[1:], 10), verb)
}

func gitAdd(_ context.Context, w *work, args []string) int {
	o, bad := getopt("A,all u,update f,force n,dry-run v,verbose p,patch N,intent-to-add ignore-errors chmod:", args)
	if bad != "" {
		return w.badOption("add", bad)
	}
	if len(o.args) == 0 && !o.has("A", "u") {
		return w.fail(0, "Nothing specified, nothing added.\nhint: Maybe you wanted to say 'git add .'?\nhint: Turn this message off by running\nhint: \"git config advice.addEmptyPathspec false\"")
	}
	have := map[string]git.Staged{}
	for _, e := range w.Index() {
		have[e.Path] = e
	}
	known := knows(have)
	match := w.match(o.args)
	_, tree := w.state()
	hits := map[string]bool{}
	hit := func(name string) bool {
		if !match(name) {
			return false
		}
		for _, a := range o.args {
			if !hits[a] && w.match([]string{a})(name) {
				hits[a] = true
			}
		}
		return true
	}
	var hidden []string
	fresh := map[string]git.File{}
	for p := range have {
		if hit(p) {
			fresh[p] = tree[p]
		}
	}
	if !o.has("u") {
		w.walk(known, true, len(o.args) > 0, func(name string, i vfs.Info, ignored bool) {
			if _, ok := have[name]; ok || !match(name) {
				return
			}
			if ignored && !o.has("f") {
				if slices.ContainsFunc(o.args, func(a string) bool { s, _ := w.path(a); return s == name }) {
					hidden = append(hidden, name)
				}
				return
			}
			hit(name)
			fresh[name] = git.File{Mode: fileMode(i)}
		})
	}
	for _, a := range o.args {
		s, inside := w.path(a)
		if !inside {
			return w.fail(128, "fatal: %s: '%[1]s' is outside repository at '%s'", clip(a, 300), w.top)
		}
		if !hits[a] && s != "" && !slices.Contains(hidden, s) && !exists(w.Proc, w.top+"/"+s) {
			return w.fail(128, "fatal: pathspec '%s' did not match any files", clip(a, 300))
		}
	}
	for _, p := range slices.Sorted(maps.Keys(fresh)) {
		f := fresh[p]
		if o.has("v", "n") && (f.Mode == "" || f != have[p].File) {
			put(w.Proc, pick(f.Mode == "", "remove '", "add '")+p+"'\n")
		}
		if o.has("n") {
			continue
		}
		if f.Mode == "" {
			delete(have, p)
			continue
		}
		b, _, ok := w.file(p)
		if !ok {
			continue
		}
		if f.ID == "" || f != have[p].File {
			id, err := w.Put("blob", b)
			if err != nil {
				return w.fail(128, "%s\nerror: %s: failed to insert into database\nerror: unable to index file '%[2]s'\nfatal: adding files failed", unwritten(err), p)
			}
			f.ID = id
		}
		have[p] = w.staged(p, f)
	}
	if !o.has("n") {
		_ = w.SetIndex(slices.Collect(maps.Values(have)))
	}
	if len(hidden) > 0 {
		return w.fail(1, "The following paths are ignored by one of your .gitignore files:\n%s\nhint: Use -f if you really want to add them.\nhint: Turn this message off by running\nhint: \"git config advice.addIgnoredFile false\"", strings.Join(hidden, "\n"))
	}
	return 0
}

// unwritten says why there is no place for an object.
func unwritten(err error) string {
	if s := vfs.Errno(err); s != "Permission denied" {
		return "error: unable to create temporary file: " + s
	}
	return "error: insufficient permission for adding an object to repository database .git/objects"
}

// knows tells whether the index has a file, or anything below a directory whose name ends in a slash.
func knows(have map[string]git.Staged) func(string) bool {
	dirs := map[string]bool{}
	for p := range have {
		for d := path.Dir(p); d != "." && !dirs[d+"/"]; d = path.Dir(d) {
			dirs[d+"/"] = true
		}
	}
	return func(s string) bool { _, ok := have[s]; return ok || dirs[s] }
}

func gitCommit(ctx context.Context, w *work, args []string) int {
	o, bad := getopt("m:,message F:,file a,all q,quiet amend no-edit allow-empty allow-empty-message n,no-verify s,signoff S author: date: v,verbose C: c: fixup: dry-run e,edit no-gpg-sign reset-author u", args)
	if bad != "" {
		return w.badOption("commit", bad)
	}
	if o.has("a") {
		gitAdd(ctx, w, []string{"-u"})
	} else if len(o.args) > 0 {
		if st := gitAdd(ctx, w, append([]string{"--"}, o.args...)); st != 0 {
			return pick(st == 128, 1, st)
		}
	}
	ref, parent := w.Head()
	old := map[string]git.File{}
	var last git.Commit
	if parent != "" {
		last, _ = w.Commit(parent)
		old = w.Files(last.Tree)
	}
	if o.has("amend") && parent == "" {
		return w.fail(128, "fatal: You have nothing to amend.")
	}
	files := map[string]git.File{}
	for _, e := range w.Index() {
		files[e.Path] = e.File
	}
	if maps.Equal(old, files) && !o.has("amend", "allow-empty") {
		gitStatus(ctx, w, nil)
		return 1
	}
	by, ok := w.person("author")
	in, ok2 := w.person("committer")
	if !ok || !ok2 {
		return w.fail(128, "Author identity unknown\n\n*** Please tell me who you are.\n\nRun\n\n  git config --global user.email \"you@example.com\"\n  git config --global user.name \"Your Name\"\n\nto set your account's default identity.\nOmit --global to set the identity only in this repository.\n\nfatal: unable to auto-detect email address (got '%s@%s.(none)')", w.User.Name, hostName(w.Proc))
	}
	if a := o.get("author", ""); a != "" {
		name, mail, ok := strings.Cut(a, "<")
		if !ok {
			return w.fail(128, "fatal: --author '%s' is not 'Name <email>' and matches no existing author", clip(a, 300))
		}
		by.Name, by.Email = clip(strings.TrimSpace(name), 300), clip(strings.Trim(mail, "> \n"), 300)
	}
	if d := o.get("date", ""); d != "" {
		by.At = gitDate(d, by.At)
	}
	msg := strings.Join(o.all("m"), "\n\n")
	switch {
	case o.has("m"):
	case o.has("F"):
		if f := o.get("F", ""); f == "-" {
			msg = string(readAll(w.Stdin, 64<<10))
		} else {
			b, err := w.FS.ReadFile(w.Path(f))
			if err != nil {
				return w.fail(128, "fatal: could not read log file '%s': No such file or directory", clip(f, 300))
			}
			msg = string(b[:min(len(b), 64<<10)])
		}
	case o.has("amend"):
		msg = last.Message
	}
	if !o.has("m", "F") && (!o.has("amend") || !o.has("no-edit")) {
		if !w.IsTTY(0) {
			return w.fail(1, "error: Terminal is dumb, but EDITOR unset\nPlease supply the message using either -m or -F option.")
		}
		file := w.Disk.(gitDisk).dir + "/COMMIT_EDITMSG"
		_ = w.Disk.Write("COMMIT_EDITMSG", []byte(msg+"\n# Please enter the commit message for your changes. Lines starting\n# with '#' will be ignored, and an empty message aborts the commit.\n#\n# On branch "+git.Branch(ref)+"\n"))
		editor := cmpOr(w.Getenv("GIT_EDITOR"), cmpOr(w.conf["core.editor"], cmpOr(w.Getenv("VISUAL"), cmpOr(w.Getenv("EDITOR"), "editor"))))
		if editor == "editor" && !w.Has("editor") {
			editor = "nano"
		}
		if st := w.Script(ctx, editor+" "+quoted([]string{file})); st != 0 {
			return w.fail(1, "error: There was a problem with the editor '%s'.\nPlease supply the message using either -m or -F option.", clip(editor, 200))
		}
		d := w.Disk.(gitDisk)
		d.ctx = ctx // the time that the editor took does not count
		w.Disk = d
		b, _ := w.Disk.Read("COMMIT_EDITMSG")
		msg = ""
		for l := range strings.SplitAfterSeq(string(b[:min(len(b), 64<<10)]), "\n") {
			if !strings.HasPrefix(l, "#") {
				msg += l
			}
		}
	}
	if msg = strings.TrimSpace(msg); msg == "" && !o.has("allow-empty-message") {
		return w.fail(1, "Aborting commit due to empty commit message.")
	}
	if o.has("s") {
		msg += "\n\nSigned-off-by: " + in.Name + " <" + in.Email + ">"
	}
	c := git.Commit{Author: by, Committer: in, Message: msg + "\n"}
	if parent != "" {
		c.Parents = []string{parent}
	}
	why := pick(parent == "", "commit (initial): ", "commit: ")
	if o.has("amend") {
		c.Parents = last.Parents
		why = "commit (amend): "
		if !o.has("reset-author", "author") {
			c.Author = last.Author
		}
		old = map[string]git.File{}
		if len(last.Parents) > 0 {
			if x, err := w.Commit(last.Parents[0]); err == nil {
				old = w.Files(x.Tree)
			}
		}
	}
	return w.record(c, files, old, why, o.has("q"), o.has("amend"))
}

// record stores a commit of files, moves the branch to it and says so.
func (w *work) record(c git.Commit, files, old map[string]git.File, why string, quiet, dated bool) int {
	tree, err := w.PutTree(files)
	c.Tree = tree
	id := ""
	if err == nil {
		id, err = w.PutCommit(c)
	}
	if err != nil {
		return w.fail(128, "%s\nerror: Error building trees", unwritten(err))
	}
	c.ID = id
	ref, _ := w.Head()
	_ = w.Disk.Write("COMMIT_EDITMSG", []byte(c.Message))
	if err := w.SetRef(cmpOr(ref, "HEAD"), id, c.Committer, why+c.Subject()); err != nil {
		return w.fail(128, "fatal: cannot lock ref 'HEAD': Unable to create '%s/HEAD.lock': Permission denied", w.Disk.(gitDisk).dir)
	}
	if quiet {
		return 0
	}
	where := "detached HEAD"
	if ref != "" {
		where = git.Branch(ref)
	}
	s := "[" + where + pick(len(c.Parents) == 0 && !dated, " (root-commit)", "") + " " + git.Short(id) + "] " + c.Subject() + "\n"
	if c.Author.Name != c.Committer.Name || c.Author.Email != c.Committer.Email {
		s += " Author: " + c.Author.Name + " <" + c.Author.Email + ">\n"
	}
	if dated {
		s += " Date: " + c.Author.At.Format("Mon Jan 2 15:04:05 2006 -0700") + "\n"
	}
	if w.conf["user.email"] == "" && w.Getenv("GIT_COMMITTER_EMAIL") == "" && w.Getenv("EMAIL") == "" {
		s += " Committer: " + c.Committer.Name + " <" + c.Committer.Email + ">\nYour name and email address were configured automatically based\non your username and hostname. Please check that they are accurate.\nYou can suppress this message by setting them explicitly. Run the\nfollowing command and follow the instructions in your editor to edit\nyour configuration file:\n\n    git config --global --edit\n\nAfter doing this, you may fix the identity used for this commit with:\n\n    git commit --amend --reset-author\n\n"
	}
	l := git.Renames(w.Between(old, files, w.read))
	put(w.Proc, s+total(l)+summary(l))
	return 0
}

// total is the line that counts what changed.
func total(l []git.Change) string {
	plus, minus := 0, 0
	for _, c := range l {
		if a, r := c.Count(); a >= 0 && c.From == "" {
			plus, minus = plus+a, minus+r
		}
	}
	if len(l) == 0 {
		return ""
	}
	s := fmt.Sprintf(" %d file%s changed", len(l), plural(len(l), "", "s"))
	if plus > 0 || minus == 0 {
		s += fmt.Sprintf(", %d insertion%s(+)", plus, plural(plus, "", "s"))
	}
	if minus > 0 || plus == 0 {
		s += fmt.Sprintf(", %d deletion%s(-)", minus, plural(minus, "", "s"))
	}
	return s + "\n"
}

func summary(l []git.Change) (s string) {
	for _, c := range l {
		switch {
		case c.From != "":
			s += " rename " + c.From + " => " + c.Path + " (100%)\n"
		case c.Old.Mode == "":
			s += " create mode " + c.New.Mode + " " + c.Path + "\n"
		case c.New.Mode == "":
			s += " delete mode " + c.Old.Mode + " " + c.Path + "\n"
		case c.Old.Mode != c.New.Mode:
			s += " mode change " + c.Old.Mode + " => " + c.New.Mode + " " + c.Path + "\n"
		}
	}
	return s
}

// ahead compares a branch with what it follows.
func (w *work) ahead(branch string) (up string, more, less int) {
	remote, merge := w.conf["branch."+branch+".remote"], w.conf["branch."+branch+".merge"]
	if remote == "" || merge == "" {
		return "", 0, 0
	}
	up = remote + "/" + git.Branch(merge)
	a, b := w.Ref("refs/heads/"+branch), w.Ref("refs/remotes/"+up)
	if b == "" {
		return up, -1, 0
	}
	return up, len(w.Walk([]string{a}, []string{b})), len(w.Walk([]string{b}, []string{a}))
}

func (w *work) tracking(branch string) string {
	up, more, less := w.ahead(branch)
	switch {
	case up == "":
		return ""
	case more < 0:
		return "Your branch is based on '" + up + "', but the upstream is gone.\n  (use \"git branch --unset-upstream\" to fixup)\n"
	case more == 0 && less == 0:
		return "Your branch is up to date with '" + up + "'.\n"
	case less == 0:
		return fmt.Sprintf("Your branch is ahead of '%s' by %d commit%s.\n  (use \"git push\" to publish your local commits)\n", up, more, plural(more, "", "s"))
	case more == 0:
		return fmt.Sprintf("Your branch is behind '%s' by %d commit%s, and can be fast-forwarded.\n  (use \"git pull\" to update your local branch)\n", up, less, plural(less, "", "s"))
	}
	return fmt.Sprintf("Your branch and '%s' have diverged,\nand have %d and %d different commits each, respectively.\n  (use \"git pull\" if you want to integrate the remote branch with yours)\n", up, more, less)
}

func gitStatus(_ context.Context, w *work, args []string) int {
	o, bad := getopt("s,short b,branch porcelain long u,untracked-files ignored z v,verbose ahead-behind no-renames", args)
	if bad != "" && !strings.HasPrefix(bad, "--porcelain") && !strings.HasPrefix(bad, "-u") && !strings.HasPrefix(bad, "--untracked") {
		return w.badOption("status", bad)
	}
	old := w.head()
	index, tree := w.state()
	staged := git.Renames(w.Between(old, index, w.read))
	changed := w.Between(index, tree, w.read)
	var fresh, hidden []string
	have := map[string]git.Staged{}
	for p := range index {
		have[p] = git.Staged{}
	}
	if !slices.Contains(args, "-uno") && !slices.Contains(args, "--untracked-files=no") {
		w.walk(knows(have), slices.Contains(args, "-uall"), o.has("ignored"), func(n string, _ vfs.Info, ignored bool) {
			if _, ok := have[n]; ignored {
				hidden = append(hidden, n)
			} else if !ok {
				fresh = append(fresh, n)
			}
		})
	}
	slices.Sort(fresh)
	slices.Sort(hidden)
	rel := func(p string) string {
		if s, ok := strings.CutPrefix(p, w.dir); ok || w.dir == "" {
			return s
		}
		return strings.Repeat("../", strings.Count(w.dir, "/")) + p
	}
	ref, id := w.Head()
	if o.has("s", "porcelain") {
		if o.has("b") {
			b := git.Branch(ref)
			if up, more, less := w.ahead(b); up != "" {
				b += "..." + up
				if more > 0 || less > 0 {
					b += fmt.Sprintf(" [%s]", strings.Trim(pick(more > 0, fmt.Sprintf("ahead %d", more), "")+", "+pick(less > 0, fmt.Sprintf("behind %d", less), ""), ", "))
				}
			}
			w.say("## %s\n", pick(id == "", "No commits yet on ", "")+b)
		}
		marks := map[string][2]string{}
		names := map[string]string{}
		for _, c := range staged {
			marks[c.Path] = [2]string{c.Letter(), " "}
			if c.From != "" {
				names[c.Path] = rel(c.From) + " -> "
			}
		}
		for _, c := range changed {
			marks[c.Path] = [2]string{cmpOr(marks[c.Path][0], " "), c.Letter()}
		}
		for _, p := range slices.Sorted(maps.Keys(marks)) {
			w.say("%s%s %s\n", w.ink("32", marks[p][0]), w.ink("31", marks[p][1]), names[p]+pick(o.has("porcelain"), p, rel(p)))
		}
		for _, p := range fresh {
			w.say("%s %s\n", w.ink("31", "??"), pick(o.has("porcelain"), p, rel(p)))
		}
		for _, p := range hidden {
			w.say("%s %s\n", w.ink("31", "!!"), pick(o.has("porcelain"), p, rel(p)))
		}
		return 0
	}
	if ref != "" {
		w.say("On branch %s\n%s", git.Branch(ref), w.tracking(git.Branch(ref)))
		if w.tracking(git.Branch(ref)) != "" && id != "" {
			w.say("\n")
		}
	} else {
		w.say("%s%s\n", w.ink("31", "HEAD detached at "), git.Short(id))
	}
	if id == "" {
		w.say("\nNo commits yet\n\n")
	}
	list := func(l []git.Change, colour string) {
		for _, c := range l {
			name := map[string]string{"A": "new file:   ", "D": "deleted:    ", "M": "modified:   ", "R": "renamed:    ", "T": "typechange: "}[c.Letter()]
			w.say("\t%s\n", w.ink(colour, name+pick(c.From != "", rel(c.From)+" -> ", "")+rel(c.Path)))
		}
		w.say("\n")
	}
	if len(staged) > 0 {
		w.say("Changes to be committed:\n  (use \"%s <file>...\" to unstage)\n", pick(id == "", "git rm --cached", "git restore --staged"))
		list(staged, "32")
	}
	if len(changed) > 0 {
		gone := slices.ContainsFunc(changed, func(c git.Change) bool { return c.New.Mode == "" })
		w.say("Changes not staged for commit:\n  (use \"git add%s <file>...\" to update what will be committed)\n  (use \"git restore <file>...\" to discard changes in working directory)\n", pick(gone, "/rm", ""))
		list(changed, "31")
	}
	if len(fresh) > 0 {
		w.say("Untracked files:\n  (use \"git add <file>...\" to include in what will be committed)\n")
		for _, p := range fresh {
			w.say("\t%s\n", w.ink("31", rel(p)))
		}
		w.say("\n")
	}
	if len(hidden) > 0 {
		w.say("Ignored files:\n  (use \"git add -f <file>...\" to include in what will be committed)\n")
		for _, p := range hidden {
			w.say("\t%s\n", w.ink("31", rel(p)))
		}
		w.say("\n")
	}
	switch {
	case len(staged) > 0:
	case len(changed) > 0:
		w.say("no changes added to commit (use \"git add\" and/or \"git commit -a\")\n")
	case len(fresh) > 0:
		w.say("nothing added to commit but untracked files present (use \"git add\" to track)\n")
	case id == "":
		w.say("nothing to commit (create/copy files and use \"git add\" to track)\n")
	default:
		w.say("nothing to commit, working tree clean\n")
	}
	return 0
}

// style is how changes are shown.
type style struct {
	patch, stat, short, names, letters, raw, sum, quiet, lying bool // lying is for files as they lie there
	around                                                     int
}

const showing = " p,patch u stat shortstat numstat name-only name-status raw s,no-patch summary q,quiet U:,unified color no-color w b ignore-all-space exit-code no-ext-diff M find-renames cc c full-index word-diff no-renames compact-summary patch-with-stat text a histogram minimal no-prefix"

func styled(o *opts, def bool) style {
	s := style{patch: o.has("p", "u", "U", "patch-with-stat", "cc", "c"), stat: o.has("stat", "patch-with-stat", "compact-summary"), short: o.has("shortstat"), names: o.has("name-only"), letters: o.has("name-status"), raw: o.has("raw"), sum: o.has("summary"), quiet: o.has("s", "q"), around: o.num("U", 3, 0, 1000)}
	if def && !s.patch && !s.stat && !s.short && !s.names && !s.letters && !s.raw && !s.sum && !s.quiet && !o.has("numstat") {
		s.patch = true
	}
	return s
}

func (w *work) changes(l []git.Change, s style, o *opts) {
	if s.quiet {
		return
	}
	for _, c := range l {
		switch {
		case s.raw:
			w.say(":%06s %06s %s %s %s\t%s\n", c.Old.Mode, c.New.Mode, git.Short(cmpOr(c.Old.ID, git.Zero)), git.Short(cmpOr(pick(s.lying, "", c.New.ID), git.Zero)), c.Letter(), c.Path)
		case s.names:
			w.say("%s\n", c.Path)
		case s.letters:
			w.say("%s\t%s\n", c.Letter()+pick(c.From != "", "100\t"+c.From, ""), c.Path)
		case o.has("numstat"):
			a, r := c.Count()
			w.say("%s\t%s\t%s\n", pick(a < 0, "-", strconv.Itoa(a)), pick(a < 0, "-", strconv.Itoa(r)), c.Path)
		}
	}
	if s.stat {
		w.say("%s", w.stats(l))
	}
	if s.short || s.stat {
		w.say("%s", total(l))
	}
	if s.sum {
		w.say("%s", summary(l))
	}
	if !s.patch {
		return
	}
	if s.stat {
		w.say("\n")
	}
	for _, c := range l {
		for l := range strings.SplitAfterSeq(c.Header(), "\n") {
			if t := strings.TrimSuffix(l, "\n"); t != "" {
				w.say("%s\n", w.ink("1", t))
			}
		}
		for _, h := range c.Hunks(s.around) {
			at, fn, _ := strings.Cut(strings.TrimPrefix(h.Head(), "@@ "), " @@")
			w.say("%s%s\n", w.ink("36", "@@ "+at+" @@"), fn)
			for _, l := range h.Lines {
				switch t := strings.TrimSuffix(l, "\n"); l[0] {
				case '+':
					w.say("%s\n", w.ink("32", t))
				case '-':
					w.say("%s\n", w.ink("31", t))
				default:
					w.say("%s", l)
				}
			}
		}
	}
}

// stats are the lines of --stat, eighty columns wide.
func (w *work) stats(l []git.Change) string {
	name, most := 0, 0
	for _, c := range l {
		name = max(name, len(pick(c.From != "", c.From+" => ", "")+c.Path))
		a, r := c.Count()
		most = max(most, a+r)
	}
	name = min(name, 50)
	digits := max(len(strconv.Itoa(most)), pick(slices.ContainsFunc(l, func(c git.Change) bool { a, _ := c.Count(); return a < 0 }), 3, 0))
	cols := 80
	if w.tty {
		cols, _ = w.Size()
	}
	width := max(10, cols-name-digits-5)
	var b strings.Builder
	for _, c := range l {
		n := pick(c.From != "", c.From+" => ", "") + c.Path
		if len(n) > name {
			n = "..." + n[len(n)-name+3:]
		}
		a, r := c.Count()
		if c.From != "" {
			a, r = 0, 0
		}
		if a < 0 {
			fmt.Fprintf(&b, " %-*s | %*s %d -> %d bytes\n", name, n, digits, "Bin", len(c.A), len(c.B))
			continue
		}
		plus, minus := a, r
		if most > width {
			whole := max(1, (a+r)*(width-1)/most+1)
			plus = pick(a > 0, max(1, a*whole/max(1, a+r)), 0)
			minus = pick(r > 0, max(1, whole-plus), 0)
		}
		s := fmt.Sprintf(" %-*s | %*d %s%s", name, n, digits, a+r, w.ink("32", strings.Repeat("+", plus)), w.ink("31", strings.Repeat("-", minus)))
		b.WriteString(strings.TrimRight(s, " ") + "\n")
	}
	return b.String()
}

// against are the changes of a commit from its first parent.
func (w *work) against(c git.Commit) []git.Change {
	old := map[string]git.File{}
	if len(c.Parents) > 0 {
		if p, err := w.Commit(c.Parents[0]); err == nil {
			old = w.Files(p.Tree)
		}
	}
	return git.Renames(w.Between(old, w.Files(c.Tree), w.read))
}

// names are the refs at each commit, as --decorate puts them.
func (w *work) names() map[string][]string {
	m := map[string][]string{}
	ref, id := w.Head()
	if id != "" {
		m[id] = []string{pick(ref == "", w.ink("1;36", "HEAD"), w.ink("1;36", "HEAD")+pick(w.tty, "\x1b[33m", "")+" -> "+w.ink("1;32", git.Branch(ref)))}
		if w.tty && ref != "" {
			m[id] = []string{w.ink("1;36", "HEAD -> ") + w.ink("1;32", git.Branch(ref))}
		}
	}
	for _, k := range [][3]string{{"refs/tags", "tag: ", "1;33"}, {"refs/remotes", "", "1;31"}, {"refs/heads", "", "1;32"}} {
		refs := w.Refs(k[0])
		for _, n := range slices.Sorted(maps.Keys(refs)) {
			if n == ref {
				continue
			}
			at := refs[n]
			if c, err := w.Commit(at); err == nil {
				at = c.ID
			}
			m[at] = append(m[at], w.ink(k[2], k[1]+git.Branch(n)))
		}
	}
	return m
}

// day is a time as --date asks for it.
func (w *work) day(t time.Time) string {
	switch w.date {
	case "short":
		return t.Format("2006-01-02")
	case "iso", "iso8601":
		return t.Format("2006-01-02 15:04:05 -0700")
	case "iso-strict", "iso8601-strict":
		return strings.Replace(t.Format("2006-01-02T15:04:05-07:00"), "+00:00", "Z", 1)
	case "rfc", "rfc2822":
		return t.Format("Mon, 2 Jan 2006 15:04:05 -0700")
	case "unix":
		return strconv.FormatInt(t.Unix(), 10)
	case "relative":
		return ago(w.Now().Sub(t))
	}
	return t.Format("Mon Jan 2 15:04:05 2006 -0700")
}

func (w *work) format(c git.Commit, f string, names []string) string {
	date := func(p git.Person, k byte) string {
		switch k {
		case 'n':
			return p.Name
		case 'e':
			return p.Email
		case 't':
			return strconv.FormatInt(p.At.Unix(), 10)
		case 'i':
			return p.At.Format("2006-01-02 15:04:05 -0700")
		case 'I':
			return strings.Replace(p.At.Format("2006-01-02T15:04:05-07:00"), "+00:00", "Z", 1)
		case 's':
			return p.At.Format("2006-01-02")
		case 'r':
			return ago(w.Now().Sub(p.At))
		case 'D':
			return p.At.Format("Mon, 2 Jan 2006 15:04:05 -0700")
		}
		return w.day(p.At)
	}
	b := budget.NewText(context.Background(), maxGitOut, nil) // %B is two bytes, and what it stands for may be a hundred thousand
	for i := 0; i < len(f); i++ {
		if f[i] != '%' || i+1 >= len(f) {
			_ = b.WriteByte(f[i])
			continue
		}
		i++
		switch f[i] {
		case 'H':
			_, _ = b.WriteString(c.ID)
		case 'h':
			_, _ = b.WriteString(git.Short(c.ID))
		case 'T':
			_, _ = b.WriteString(c.Tree)
		case 't':
			_, _ = b.WriteString(git.Short(c.Tree))
		case 'P':
			_, _ = b.WriteString(strings.Join(c.Parents, " "))
		case 'p':
			for k, p := range c.Parents {
				_, _ = b.WriteString(pick(k > 0, " ", "") + git.Short(p))
			}
		case 's':
			_, _ = b.WriteString(c.Subject())
		case 'b':
			_, _ = b.WriteString(c.Body())
		case 'B':
			_, _ = b.WriteString(c.Message)
		case 'n':
			_ = b.WriteByte('\n')
		case '%':
			_ = b.WriteByte('%')
		case 'd':
			if len(names) > 0 {
				_, _ = b.WriteString(" (" + strings.Join(names, ", ") + ")")
			}
		case 'D':
			_, _ = b.WriteString(strings.Join(names, ", "))
		case 'x':
			if i+2 < len(f) {
				if n, err := strconv.ParseUint(f[i+1:i+3], 16, 8); err == nil {
					_ = b.WriteByte(byte(n))
				}
				i += 2
			}
		case 'a', 'c':
			if i+1 < len(f) {
				_, _ = b.WriteString(date(pick(f[i] == 'a', c.Author, c.Committer), f[i+1]))
				i++
			}
		case 'C':
			for _, k := range [][2]string{{"(auto)", ""}, {"reset", ""}, {"red", "31"}, {"green", "32"}, {"yellow", "33"}, {"blue", "34"}, {"cyan", "36"}, {"bold", "1"}} {
				if strings.HasPrefix(f[i+1:], k[0]) {
					i += len(k[0])
					if w.tty && k[0] != "(auto)" {
						_, _ = b.WriteString("\x1b[" + k[1] + "m")
					}
					break
				}
			}
			if strings.HasPrefix(f[i+1:], "(") && f[i] == 'C' {
				i += max(0, strings.IndexByte(f[i+1:], ')')+1)
			}
		default:
			_, _ = b.WriteString("%" + f[i:i+1])
		}
	}
	return b.String()
}

// ago is a span of time as git tells it.
func ago(d time.Duration) string {
	s := int(d.Seconds())
	n, unit := s, "second"
	switch m, h, day := (s+30)/60, (s+1800)/3600, (s+43200)/86400; {
	case s < 90:
	case m < 90:
		n, unit = m, "minute"
	case h < 36:
		n, unit = h, "hour"
	case day < 14:
		n, unit = day, "day"
	case day < 70:
		n, unit = (day+3)/7, "week"
	case day < 365:
		n, unit = (day+15)/30, "month"
	default:
		n, unit = (day+183)/365, "year"
	}
	return fmt.Sprintf("%d %s%s ago", n, unit, plural(n, "", "s"))
}

// shown prints a commit above its changes.
func (w *work) shown(c git.Commit, how string, names []string) {
	id := c.ID
	deco := ""
	if len(names) > 0 {
		deco = w.ink("33", " (") + strings.Join(names, w.ink("33", ", ")) + w.ink("33", ")")
	}
	if how == "oneline" {
		w.say("%s%s %s\n", w.ink("33", git.Short(id)), deco, c.Subject())
		return
	}
	if f, ok := strings.CutPrefix(how, "format:"); ok {
		w.say("%s", w.format(c, f, names))
		return
	}
	w.say("%s%s\n", w.ink("33", "commit "+id), deco)
	if len(c.Parents) > 1 {
		w.say("Merge:")
		for _, p := range c.Parents {
			w.say(" %s", git.Short(p))
		}
		w.say("\n")
	}
	day := func(p git.Person) string { return w.day(p.At) }
	switch how {
	case "full":
		w.say("Author: %s <%s>\nCommit: %s <%s>\n", c.Author.Name, c.Author.Email, c.Committer.Name, c.Committer.Email)
	case "fuller":
		w.say("Author:     %s <%s>\nAuthorDate: %s\nCommit:     %s <%s>\nCommitDate: %s\n", c.Author.Name, c.Author.Email, day(c.Author), c.Committer.Name, c.Committer.Email, day(c.Committer))
	case "short":
		w.say("Author: %s <%s>\n\n    %s\n", c.Author.Name, c.Author.Email, c.Subject())
		return
	default:
		w.say("Author: %s <%s>\nDate:   %s\n", c.Author.Name, c.Author.Email, day(c.Author))
	}
	w.say("\n")
	for l := range strings.SplitSeq(strings.TrimRight(c.Message, "\n"), "\n") {
		w.say("    %s\n", l)
	}
}

// revisions sorts arguments into commits to start from, commits to leave out, and files.
func (w *work) revisions(args []string) (from, not, files []string, bad string) {
	for i, a := range args {
		if a == "--" {
			files = append(files, args[i+1:]...)
			break
		}
		x, y, dots := strings.Cut(a, "..")
		three := strings.HasPrefix(y, ".")
		y = strings.TrimPrefix(y, ".")
		if dots && x+y != "" {
			one, err := w.Resolve(cmpOr(x, "HEAD"))
			two, err2 := w.Resolve(cmpOr(y, "HEAD"))
			if err == nil && err2 == nil {
				if from = append(from, two); three {
					from = append(from, one)
					if b := w.Base(one, two); b != "" {
						not = append(not, b)
					}
				} else {
					not = append(not, one)
				}
				continue
			}
			return nil, nil, nil, a
		}
		if s, ok := strings.CutPrefix(a, "^"); ok {
			if id, err := w.Resolve(s); err == nil {
				not = append(not, id)
				continue
			}
			return nil, nil, nil, a
		}
		if id, err := w.Resolve(a); err == nil && len(files) == 0 {
			from = append(from, id)
			continue
		}
		if s, ok := w.path(a); !ok || !exists(w.Proc, w.top+"/"+s) && !strings.ContainsAny(a, "*?") {
			return nil, nil, nil, a
		}
		files = append(files, a)
	}
	return from, not, files, ""
}

func gitLog(_ context.Context, w *work, args []string) int {
	verb := "log"
	if a := w.Args; slices.Contains(a, "rev-list") {
		verb = "rev-list"
	}
	var rest []string
	n := -1
	raw := []string{}
	for i := 0; i < len(args); i++ { // -5 is a number
		if k, err := strconv.Atoi(strings.TrimPrefix(args[i], "-")); err == nil && strings.HasPrefix(args[i], "-") {
			n = k
		} else if args[i] == "--" {
			raw = args[i:]
			break
		} else {
			rest = append(rest, args[i])
		}
	}
	for i, a := range rest { // these take a value only behind an equals sign
		for _, k := range []string{"stat", "decorate", "color", "abbrev", "word-diff", "abbrev-commit", "date-order", "show-signature"} {
			if strings.HasPrefix(a, "--"+k+"=") {
				rest[i] = "--" + k
			}
		}
	}
	o, bad := getopt("oneline n:,max-count graph all branches remotes tags decorate no-decorate reverse follow format: pretty: date: since:,after until:,before author: committer: grep: i skip: abbrev-commit no-abbrev-commit abbrev first-parent merges no-merges count topo-order date-order S: G: L: walk-reflogs g parents show-signature objects diff-filter: simplify-by-decoration left-right E F stdin"+showing, rest)
	if bad != "" {
		return w.fail(128, "fatal: unrecognized argument: %s", clip(bad, 300))
	}
	w.date = o.get("date", "")
	from, not, files, missing := w.revisions(append(o.args, raw...))
	if missing != "" {
		return w.unknown(missing)
	}
	ref, head := w.Head()
	if o.has("all", "branches", "remotes", "tags") {
		for _, u := range []string{"heads", "remotes", "tags"} {
			if o.has("all") || o.has(map[string]string{"heads": "branches", "remotes": "remotes", "tags": "tags"}[u]) {
				for _, id := range w.Refs("refs/" + u) {
					from = append(from, id)
				}
			}
		}
		if o.has("all") && head != "" {
			from = append(from, head)
		}
		slices.Sort(from)
	} else if len(from) == 0 {
		if verb == "rev-list" && len(not) == 0 {
			return w.fail(129, "usage: git rev-list [<options>] <commit>... [--] [<path>...]")
		}
		if head == "" {
			return w.fail(128, "fatal: your current branch '%s' does not have any commits yet", git.Branch(ref))
		}
		from = []string{head}
	}
	for i, id := range from {
		if c, err := w.Commit(id); err == nil {
			from[i] = c.ID
		}
	}
	if n < 0 || o.has("n") {
		n = o.num("n", -1, -1, 1<<30)
	}
	skip := o.num("skip", 0, 0, 1<<30)
	s := styled(o, slices.Contains(w.Args, "whatchanged"))
	if slices.Contains(w.Args, "whatchanged") && !o.has("p", "stat") {
		s.patch, s.raw = false, true
	}
	how := cmpOr(o.get("format", ""), o.get("pretty", ""))
	line := ""
	switch {
	case how == "oneline" && !o.has("oneline", "abbrev-commit") && verb == "log":
		how = "format:%H" + pick(w.tty || o.has("decorate"), "%d", "") + " %s%n"
	case o.has("oneline") || how == "oneline":
		how = "oneline"
	case strings.HasPrefix(how, "tformat:"), strings.HasPrefix(how, "format:"), strings.Contains(how, "%"):
		line = pick(strings.HasPrefix(how, "format:"), "", "\n")
		how = "format:" + strings.TrimPrefix(strings.TrimPrefix(how, "tformat:"), "format:")
	}
	since, until := time.Time{}, time.Time{}
	if v := o.get("since", ""); v != "" {
		since = gitWhen(v, w.Now())
	}
	if v := o.get("until", ""); v != "" {
		until = gitWhen(v, w.Now())
	}
	match := w.match(files)
	var l []git.Commit
	diffs := map[string][]git.Change{}
	needs := len(files) > 0 || s.patch || s.stat || s.short || s.names || s.letters || s.raw || s.sum || o.has("numstat", "S", "G")
	for _, c := range w.Walk(from, not) {
		if n >= 0 && len(l) >= n+skip && !o.has("reverse", "count") {
			break
		}
		if !since.IsZero() && c.Committer.At.Before(since) || !until.IsZero() && c.Committer.At.After(until) || o.has("merges") && len(c.Parents) < 2 || o.has("no-merges") && len(c.Parents) > 1 {
			continue
		}
		has := func(s, k string) bool {
			v := o.get(k, "")
			return v == "" || strings.Contains(strings.ToLower(s), strings.ToLower(v)) && (o.has("i") || strings.Contains(s, v))
		}
		if !has(c.Author.String(), "author") || !has(c.Committer.String(), "committer") || !has(c.Message, "grep") {
			continue
		}
		if needs {
			d := w.against(c)
			if len(c.Parents) > 1 && !o.has("first-parent") { // what each side did is told where it was done
				d = nil
			}
			d = slices.DeleteFunc(d, func(x git.Change) bool { return !match(x.Path) && (x.From == "" || !match(x.From)) })
			if v := cmpOr(o.get("S", ""), o.get("G", "")); v != "" {
				d = slices.DeleteFunc(d, func(x git.Change) bool { return strings.Count(string(x.A), v) == strings.Count(string(x.B), v) })
			}
			if len(d) == 0 && (len(files) > 0 || o.has("S", "G") || s.raw) {
				continue
			}
			diffs[c.ID] = d
		}
		l = append(l, c)
	}
	l = l[min(skip, len(l)):]
	if n >= 0 {
		l = l[:min(n, len(l))]
	}
	if o.has("reverse") {
		slices.Reverse(l)
	}
	if verb == "rev-list" {
		if o.has("count") {
			w.say("%d\n", len(l))
			return 0
		}
		for _, c := range l {
			switch {
			case how == "oneline":
				w.say("%s %s\n", c.ID, c.Subject())
			case o.has("parents"):
				w.say("%s\n", strings.Join(append([]string{c.ID}, c.Parents...), " "))
			default:
				w.say("%s\n", pick(o.has("abbrev-commit"), git.Short(c.ID), c.ID))
			}
		}
		return 0
	}
	var names map[string][]string
	if (w.tty || o.has("decorate") || strings.Contains(how, "%d") || strings.Contains(how, "%D")) && !o.has("no-decorate") {
		names = w.names()
	}
	drawn := &git.Graph{}
	if o.has("graph") {
		l = git.Lined(l)
	}
	for i, c := range l {
		if w.Rest() != nil || w.out.Len() >= maxGitOut {
			break
		}
		long := how != "oneline" && line == "" && (!s.raw || how == "") && !strings.HasSuffix(how, "%n")
		if i > 0 && long && !o.has("graph") {
			w.say("\n")
		}
		if o.has("abbrev-commit") && how != "oneline" && !strings.HasPrefix(how, "format:") {
			c.ID = git.Short(c.ID)
		}
		mark := w.out.Len()
		w.shown(c, how, names[l[i].ID])
		w.say("%s", line)
		if d := diffs[l[i].ID]; len(d) > 0 && (s.patch || s.stat || s.short || s.names || s.letters || s.raw || s.sum || o.has("numstat")) && !s.quiet {
			if how != "oneline" {
				w.say("\n")
			}
			w.changes(d, s, o)
		}
		if o.has("graph") {
			t := w.out.String()
			w.out.Reset()
			w.out.WriteString(t[:mark] + drawn.Draw(l[i], t[mark:], long, i == 0, i == len(l)-1))
		}
	}
	return 0
}

// gitWhen reads "2 weeks ago", "yesterday" or a date.
func gitWhen(s string, now time.Time) time.Time {
	f := strings.Fields(strings.NewReplacer(".", " ", "_", " ").Replace(strings.ToLower(s)))
	if len(f) > 0 && f[0] == "yesterday" {
		return now.Add(-24 * time.Hour)
	}
	if len(f) >= 2 {
		if n, err := strconv.Atoi(f[0]); err == nil && n < 1e6 {
			if u := map[string]time.Duration{"second": time.Second, "minute": time.Minute, "hour": time.Hour, "day": 24 * time.Hour, "week": 168 * time.Hour, "month": 730 * time.Hour, "year": 8766 * time.Hour}[strings.TrimSuffix(f[1], "s")]; u > 0 {
				return now.Add(-min(time.Duration(n), 1<<62/u) * u)
			}
		}
	}
	return gitDate(s, now)
}

func gitShow(_ context.Context, w *work, args []string) int {
	o, bad := getopt("oneline format: pretty: abbrev-commit decorate no-decorate date: abbrev"+showing, args)
	if bad != "" {
		return w.fail(128, "fatal: unrecognized argument: %s", clip(bad, 300))
	}
	w.date = o.get("date", "")
	files := []string{}
	if i := slices.Index(args, "--"); i >= 0 {
		files = args[i+1:]
		o.args = o.args[:len(o.args)-len(files)]
	}
	if len(o.args) == 0 {
		o.args = []string{"HEAD"}
	}
	for i, rev := range o.args {
		id, err := w.Resolve(rev)
		if err != nil {
			if tree, file, ok := strings.Cut(rev, ":"); ok {
				if _, err := w.Resolve(tree); err != nil && tree != "" {
					return w.fail(128, "fatal: invalid object name '%s'.", clip(tree, 300))
				}
				return w.fail(128, "fatal: path '%s' does not exist in '%s'", clip(file, 300), clip(tree, 300))
			}
			if ref, head := w.Head(); head == "" && rev == "HEAD" {
				return w.fail(128, "fatal: your current branch '%s' does not have any commits yet", git.Branch(ref))
			}
			if i > 0 && exists(w.Proc, w.Path(rev)) {
				continue
			}
			return w.unknown(rev)
		}
		kind, b, err := w.Object(id)
		if err != nil {
			return w.fail(128, "fatal: bad object %s", clip(rev, 300))
		}
		if i > 0 && kind != "blob" {
			w.say("\n")
		}
		switch kind {
		case "blob":
			w.say("%s", b)
			continue
		case "tree":
			w.say("%s\n\n", w.ink("33", "tree "+rev))
			l, _ := w.Tree(id)
			for _, e := range l {
				w.say("%s\n", e.Name+pick(e.Mode == git.Dir, "/", ""))
			}
			continue
		case "tag":
			head, msg, _ := strings.Cut(string(b), "\n\n")
			name, by := "", ""
			for l := range strings.SplitSeq(head, "\n") {
				if s, ok := strings.CutPrefix(l, "tag "); ok {
					name = s
				}
				if s, ok := strings.CutPrefix(l, "tagger "); ok {
					by = s
				}
			}
			c, _ := w.Commit(fmt.Sprint(id))
			t := c.Committer.At
			if f := strings.Fields(by); len(f) > 2 {
				t = gitDate(f[len(f)-2]+" "+f[len(f)-1], t)
			}
			w.say("%s\nTagger: %s\nDate:   %s\n\n%s\n", w.ink("33", "tag "+name), by[:max(0, strings.LastIndexByte(by, '>')+1)], t.Format("Mon Jan 2 15:04:05 2006 -0700"), msg)
		}
		c, err := w.Commit(id)
		if err != nil {
			return w.fail(128, "fatal: bad object %s", clip(rev, 300))
		}
		how := cmpOr(o.get("format", ""), o.get("pretty", ""))
		if o.has("oneline") {
			how = "oneline"
		} else if strings.Contains(how, "%") {
			how = "format:" + strings.TrimPrefix(strings.TrimPrefix(how, "tformat:"), "format:") + "%n"
		}
		var names map[string][]string
		if w.tty && !o.has("no-decorate") || o.has("decorate") {
			names = w.names()
		}
		w.shown(c, how, names[c.ID])
		d := w.against(c)
		if len(c.Parents) > 1 && styled(o, true).patch {
			d = nil
		}
		if m := w.match(files); len(files) > 0 {
			d = slices.DeleteFunc(d, func(x git.Change) bool { return !m(x.Path) })
		}
		if s := styled(o, true); len(d) > 0 && !s.quiet {
			if how != "oneline" {
				w.say("\n")
			}
			w.changes(d, s, o)
		}
	}
	return 0
}

func gitDiff(_ context.Context, w *work, args []string) int {
	for i, a := range args {
		if strings.HasPrefix(a, "--stat=") || strings.HasPrefix(a, "--color=") || strings.HasPrefix(a, "--word-diff=") {
			args = slices.Clone(args)
			args[i], _, _ = strings.Cut(a, "=")
		}
	}
	o, bad := getopt("cached staged diff-filter: no-index merge-base relative R"+showing, args)
	if bad != "" {
		return w.fail(129, "error: invalid option: %s", clip(bad, 300))
	}
	var files []string
	if i := slices.Index(args, "--"); i >= 0 {
		files = args[i+1:]
		o.args = append(o.args[:len(o.args)-len(files)], append([]string{"--"}, files...)...)
	}
	from, not, files, missing := w.revisions(o.args)
	if missing != "" {
		return w.unknown(missing)
	}
	index, tree := w.state()
	files2 := func(id string) map[string]git.File {
		if c, err := w.Commit(id); err == nil {
			return w.Files(c.Tree)
		}
		return w.Files(id)
	}
	a, b := index, tree
	switch {
	case len(not) > 0:
		a, b = files2(not[0]), files2(from[0])
	case len(from) > 1:
		a, b = files2(from[0]), files2(from[1])
	case o.has("cached", "staged"):
		if a, b = w.head(), index; len(from) > 0 {
			a = files2(from[0])
		}
	case len(from) > 0:
		a = files2(from[0])
	}
	if o.has("R") {
		a, b = b, a
	}
	m := w.match(files)
	d := slices.DeleteFunc(git.Renames(w.Between(a, b, w.read)), func(c git.Change) bool { return !m(c.Path) })
	s := styled(o, true)
	s.lying = len(not) == 0 && len(from) < 2 && !o.has("cached", "staged")
	w.changes(d, s, o)
	return pick(len(d) > 0 && o.has("exit-code", "q"), 1, 0)
}

func gitBranch(_ context.Context, w *work, args []string) int {
	o, bad := getopt("a,all r,remotes v,verbose d,delete D m,move M f,force list show-current u:,set-upstream-to unset-upstream contains merged no-merged q,quiet t,track no-track c,copy sort: format: column no-color color", args)
	if bad != "" {
		return w.badOption("branch", bad)
	}
	ref, head := w.Head()
	in, _ := w.person("committer")
	name := func(i int) string { return append(slices.Clone(o.args), "", "", "")[i] }
	switch {
	case o.has("show-current"):
		if ref != "" {
			w.say("%s\n", git.Branch(ref))
		}
		return 0
	case o.has("d", "D"):
		status := 0
		for _, n := range o.args {
			at := pick(o.has("r"), "refs/remotes/", "refs/heads/") + n
			id := w.Ref(at)
			switch {
			case id == "":
				warn(w.Proc, "error: branch '%s' not found", clip(n, 300))
				status = 1
			case at == ref:
				warn(w.Proc, "error: cannot delete branch '%s' used by worktree at '%s'", clip(n, 300), w.top)
				status = 1
			case o.has("d") && !o.has("f") && w.Base(id, head) != id:
				warn(w.Proc, "error: the branch '%s' is not fully merged.\nIf you are sure you want to delete it, run 'git branch -D %[1]s'", clip(n, 300))
				status = 1
			default:
				w.DropRef(at)
				w.say("Deleted %sbranch %s (was %s).\n", pick(o.has("r"), "remote-tracking ", ""), n, git.Short(id))
			}
		}
		return status
	case o.has("m", "M"):
		from, to := git.Branch(ref), name(0)
		if name(1) != "" {
			from, to = name(0), name(1)
		}
		if !goodRef(to) {
			return w.fail(128, "fatal: '%s' is not a valid branch name", clip(to, 300))
		}
		id := w.Ref("refs/heads/" + from)
		if id == "" && "refs/heads/"+from != ref {
			return w.fail(128, "fatal: no branch named '%s'", clip(from, 300))
		}
		if w.Ref("refs/heads/"+to) != "" && !o.has("M", "f") {
			return w.fail(128, "fatal: a branch named '%s' already exists", clip(to, 300))
		}
		if id != "" {
			log, _ := w.Disk.Read("logs/refs/heads/" + from)
			w.DropRef("refs/heads/" + from)
			_ = w.Disk.Write("refs/heads/"+to, []byte(id+"\n"))
			_ = w.Disk.Write("logs/refs/heads/"+to, log)
			w.Note("refs/heads/"+to, id, id, in, "Branch: renamed refs/heads/"+from+" to refs/heads/"+to)
		}
		if "refs/heads/"+from == ref {
			_ = w.Disk.Write("HEAD", []byte("ref: refs/heads/"+to+"\n"))
		}
		return 0
	case o.has("u"):
		b := cmpOr(name(0), git.Branch(ref))
		remote, merge, _ := strings.Cut(o.get("u", ""), "/")
		if w.Ref("refs/remotes/"+remote+"/"+merge) == "" {
			return w.fail(128, "fatal: the requested upstream branch '%s' does not exist", clip(o.get("u", ""), 300))
		}
		c, _ := w.Disk.Read("config")
		c, _ = git.SetSetting(c, "branch."+b+".remote", remote, false)
		c, _ = git.SetSetting(c, "branch."+b+".merge", "refs/heads/"+merge, false)
		_ = w.Disk.Write("config", c)
		w.say("branch '%s' set up to track '%s/%s'.\n", b, remote, merge)
		return 0
	case len(o.args) > 0 && !o.has("list", "contains", "merged", "no-merged"):
		if !goodRef(name(0)) {
			return w.fail(128, "fatal: '%s' is not a valid branch name", clip(name(0), 300))
		}
		if w.Ref("refs/heads/"+name(0)) != "" && !o.has("f") {
			return w.fail(128, "fatal: a branch named '%s' already exists", clip(name(0), 300))
		}
		start := cmpOr(name(1), "HEAD")
		id, err := w.Resolve(start)
		if err != nil {
			return w.fail(128, "fatal: not a valid object name: '%s'", clip(pick(name(1) == "", git.Branch(ref), start), 300))
		}
		if c, err := w.Commit(id); err == nil {
			id = c.ID
		}
		_ = w.SetRef("refs/heads/"+name(0), id, in, "branch: Created from "+pick(name(1) == "", git.Branch(ref), start))
		return 0
	}
	list := map[string]string{}
	if !o.has("r") {
		maps.Copy(list, w.Refs("refs/heads"))
	}
	if o.has("a", "r") {
		maps.Copy(list, w.Refs("refs/remotes"))
	}
	width := 0
	short := func(n string) string {
		return pick(strings.HasPrefix(n, "refs/remotes/") && o.has("a"), "remotes/", "") + git.Branch(n)
	}
	for n := range list {
		width = max(width, len(short(n)))
	}
	detached := "(HEAD detached at " + git.Short(head) + ")"
	if ref == "" && head != "" && !o.has("r") {
		width = max(width, len(detached))
		s := ""
		if c, err := w.Commit(head); err == nil && o.has("v") {
			s = strings.Repeat(" ", width-len(detached)) + " " + git.Short(head) + " " + c.Subject()
		}
		w.say("* %s%s\n", w.ink("32", detached), s)
	}
	for _, n := range slices.Sorted(maps.Keys(list)) {
		s := short(n)
		if w.Full(git.Branch(n)) == "" {
			continue
		}
		line := pick(n == ref, "* ", "  ") + w.ink(pick(n == ref, "32", pick(strings.HasPrefix(n, "refs/remotes/"), "31", "")), s)
		if b, _ := w.Disk.Read(n); strings.HasPrefix(string(b), "ref: ") {
			w.say("%s%s -> %s\n", line, pick(o.has("v"), strings.Repeat(" ", width-len(s)), ""), git.Branch(strings.TrimSpace(string(b[5:min(len(b), 1024)]))))
			continue
		}
		if o.has("v") {
			c, _ := w.Commit(list[n])
			up, more, less := "", 0, 0
			if strings.HasPrefix(n, "refs/heads/") {
				up, more, less = w.ahead(s)
			}
			mark := strings.Trim(pick(more > 0, fmt.Sprintf("ahead %d", more), "")+", "+pick(less > 0, fmt.Sprintf("behind %d", less), ""), ", ")
			if len(o.all("v")) > 1 && up != "" {
				mark = w.ink("34", up) + pick(mark != "", ": "+mark, "")
			}
			line += strings.Repeat(" ", width-len(s)) + " " + git.Short(list[n]) + pick(mark != "", " ["+mark+"]", "") + " " + c.Subject()
		}
		w.say("%s\n", line)
	}
	return 0
}

func goodRef(s string) bool {
	return s != "" && len(s) < 200 && !strings.ContainsAny(s, " ~^:?*[\\\x7f") && !strings.Contains(s, "..") && !strings.Contains(s, "//") && !strings.Contains(s, "@{") && !strings.HasPrefix(s, "-") && !strings.HasPrefix(s, "/") && !strings.HasSuffix(s, "/") && !strings.HasSuffix(s, ".lock") && !strings.HasSuffix(s, ".") && !strings.HasPrefix(s, ".") && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' })
}

// dirty are the files with changes that files would write over.
func (w *work) dirty(files map[string]git.File) (l []string) {
	old := w.head()
	index, tree := w.state()
	for p, f := range tree {
		if (f != old[p] || index[p] != old[p]) && files[p] != old[p] && f != files[p] {
			l = append(l, p)
		}
	}
	slices.Sort(l)
	return l
}

func gitCheckout(_ context.Context, w *work, args []string) int {
	verb := pick(slices.Contains(w.Args, "switch"), "switch", "checkout")
	spec := "b B f,force q,quiet t,track no-track detach d orphan ours theirs p,patch progress m,merge l"
	if verb == "switch" {
		spec = "c,create C,force-create f,force q,quiet t,track no-track detach d orphan discard-changes"
	}
	files := []string{}
	named := false
	if i := slices.Index(args, "--"); i >= 0 {
		files, args, named = args[i+1:], args[:i], true
	}
	o, bad := getopt(spec, args)
	if bad != "" {
		return w.badOption(verb, bad)
	}
	in, _ := w.person("committer")
	ref, head := w.Head()
	first := append(slices.Clone(o.args), "")[0]
	if o.has("b", "B", "c", "C", "orphan") {
		if !goodRef(first) {
			return w.fail(128, "fatal: '%s' is not a valid branch name", clip(first, 300))
		}
		to := "refs/heads/" + first
		if w.Ref(to) != "" && !o.has("B", "C") {
			return w.fail(128, "fatal: a branch named '%s' already exists", clip(first, 300))
		}
		id := head
		if len(o.args) > 1 {
			x, err := w.Resolve(o.args[1])
			c, err2 := w.Commit(x)
			if err != nil || err2 != nil {
				return w.fail(128, "fatal: '%s' is not a commit and a branch '%s' cannot be created from it", clip(o.args[1], 300), clip(first, 300))
			}
			if l := w.dirty(w.Files(c.Tree)); len(l) > 0 && !o.has("f") {
				return w.overwrites(l)
			}
			w.checkout(w.Files(c.Tree), func(string) bool { return true }, true)
			id = c.ID
		}
		if id != "" && !o.has("orphan") {
			_ = w.SetRef(to, id, in, "branch: Created from "+append(slices.Clone(o.args), "HEAD")[1])
		}
		_ = w.Disk.Write("HEAD", []byte("ref: "+to+"\n"))
		if id != "" {
			w.Note("HEAD", head, id, in, "checkout: moving from "+cmpOr(git.Branch(ref), head)+" to "+first)
		}
		if !o.has("q") {
			warn(w.Proc, "Switched to a new branch '%s'", first)
		}
		return 0
	}
	if first == "" && !named && !o.has("detach", "d") {
		if verb == "switch" {
			return w.fail(128, "fatal: missing branch or commit argument")
		}
		if head == "" {
			return w.fail(128, "fatal: You are on a branch yet to be born")
		}
		index, tree := w.state()
		for _, c := range w.Between(index, tree, w.read) {
			w.say("%s\t%s\n", c.Letter(), c.Path)
		}
		if ref != "" {
			w.say("%s", w.tracking(git.Branch(ref)))
		}
		return 0
	}
	first = cmpOr(first, pick(named, "", "HEAD"))
	if first == "-" {
		first = ""
		for _, m := range w.Log("HEAD") {
			if s, ok := strings.CutPrefix(m.Why, "checkout: moving from "); ok {
				first, _, _ = strings.Cut(s, " to ")
				break
			}
		}
	}
	id, err := w.Resolve(first)
	guess := ""
	if err != nil && !named && goodRef(first) { // a branch that only the remote has is made here
		for n, x := range w.Refs("refs/remotes") {
			if strings.HasSuffix(n, "/"+first) {
				guess, id, err = strings.TrimSuffix(git.Branch(n), "/"+first), x, nil
			}
		}
	}
	if named || err != nil || len(o.args) > 1 { // files
		if verb == "switch" {
			return w.fail(128, "fatal: invalid reference: %s", clip(first, 300))
		}
		from, _ := w.state()
		if first != "" && err == nil {
			if c, bad := w.Commit(id); bad == nil {
				from = w.Files(c.Tree)
			}
			files = append(slices.Clone(o.args[1:]), files...)
		} else if !named {
			files = append(o.args, files...)
		}
		return w.restore(files, from, true, first != "" && err == nil, pick(named || first != "" && err == nil, "", "checkout"), o.has("q"))
	}
	c, err := w.Commit(id)
	if err != nil {
		return w.fail(128, "fatal: reference is not a tree: %s", clip(first, 300))
	}
	to := "refs/heads/" + first
	if w.Ref(to) == "" && guess == "" {
		to = ""
		if verb == "switch" && !o.has("detach", "d") {
			return w.fail(128, "fatal: a branch is expected, got commit '%s'\nhint: If you want to detach HEAD at the commit, try again with the --detach option.", clip(first, 300))
		}
	}
	if to == ref && to != "" {
		w.Note("HEAD", head, head, in, "checkout: moving from "+first+" to "+first)
		if !o.has("q") {
			warn(w.Proc, "Already on '%s'", first)
			w.say("%s", w.tracking(first))
		}
		return 0
	}
	files2 := w.Files(c.Tree)
	if l := w.dirty(files2); len(l) > 0 && !o.has("f", "discard-changes") {
		return w.overwrites(l)
	}
	old := w.head()
	w.checkout(files2, func(p string) bool { return old[p] != files2[p] || o.has("f", "discard-changes") }, true)
	if guess != "" {
		_ = w.SetRef(to, c.ID, in, "branch: Created from refs/remotes/"+guess+"/"+first)
		b, _ := w.Disk.Read("config")
		b, _ = git.SetSetting(b, "branch."+first+".remote", guess, false)
		b, _ = git.SetSetting(b, "branch."+first+".merge", "refs/heads/"+first, false)
		_ = w.Disk.Write("config", b)
		w.say("branch '%s' set up to track '%s/%[1]s'.\n", first, guess)
	}
	_ = w.Disk.Write("HEAD", []byte(pick(to != "", "ref: "+to, c.ID)+"\n"))
	w.Note("HEAD", cmpOr(head, git.Zero), c.ID, in, "checkout: moving from "+cmpOr(git.Branch(ref), head)+" to "+first)
	if o.has("q") {
		return 0
	}
	if ref == "" && head != c.ID {
		if x, err := w.Commit(head); err == nil {
			warn(w.Proc, "Previous HEAD position was %s %s", git.Short(head), x.Subject())
		}
	}
	if to == "" {
		if ref == "" || o.has("detach", "d") {
			return w.fail(0, "HEAD is now at %s %s", git.Short(c.ID), c.Subject())
		}
		return w.fail(0, "Note: switching to '%s'.\n\nYou are in 'detached HEAD' state. You can look around, make experimental\nchanges and commit them, and you can discard any commits you make in this\nstate without impacting any branches by switching back to a branch.\n\nIf you want to create a new branch to retain commits you create, you may\ndo so (now or later) by using -c with the switch command. Example:\n\n  git switch -c <new-branch-name>\n\nOr undo this operation with:\n\n  git switch -\n\nTurn off this advice by setting config variable advice.detachedHead to false\n\nHEAD is now at %s %s", clip(first, 300), git.Short(c.ID), c.Subject())
	}
	warn(w.Proc, "Switched to %sbranch '%s'", pick(guess != "", "a new ", ""), first)
	w.say("%s", pick(guess == "", w.tracking(first), ""))
	return 0
}

func (w *work) overwrites(l []string) int {
	return w.fail(1, "error: Your local changes to the following files would be overwritten by checkout:\n\t%s\nPlease commit your changes or stash them before you switch branches.\nAborting", strings.Join(l, "\n\t"))
}

// restore brings files back from from, into the working tree, or the index only.
func (w *work) restore(args []string, from map[string]git.File, tree, index bool, verb string, quiet bool) int {
	if len(args) == 0 {
		return w.fail(128, "fatal: you must specify path(s) to restore")
	}
	have := map[string]git.File{}
	for _, e := range w.Index() {
		have[e.Path] = e.File
	}
	n := 0
	for _, a := range args {
		m := w.match([]string{a})
		any := false
		for p := range from {
			any = any || m(p)
		}
		for p := range have {
			any = any || m(p) && !tree
		}
		if !any {
			return w.fail(1, "error: pathspec '%s' did not match any file(s) known to git", clip(a, 300))
		}
	}
	m := w.match(args)
	_, now := w.state()
	for p, f := range from {
		if m(p) && now[p] != f {
			n++
		}
	}
	if tree {
		w.checkout(from, func(p string) bool { _, ok := from[p]; return ok && m(p) }, true)
	}
	if index && !tree {
		var l []git.Staged
		for p, f := range from {
			if m(p) {
				have[p] = f
			}
		}
		for p, f := range have {
			if _, ok := from[p]; !ok && m(p) {
				continue
			}
			e := git.Staged{Path: p, File: f}
			if now[p] == f {
				e = w.staged(p, f)
			}
			l = append(l, e)
		}
		_ = w.SetIndex(l)
	}
	if verb == "checkout" && !quiet && len(args) > 0 {
		warn(w.Proc, "Updated %d path%s from the index", n, plural(n, "", "s"))
	}
	return 0
}

func gitRestore(_ context.Context, w *work, args []string) int {
	o, bad := getopt("S,staged W,worktree s:,source q,quiet p,patch", args)
	if bad != "" {
		return w.badOption("restore", bad)
	}
	from, _ := w.state()
	if o.has("S") {
		from = w.head()
	}
	if s := o.get("s", ""); s != "" {
		id, err := w.Resolve(s)
		c, err2 := w.Commit(id)
		if err != nil || err2 != nil {
			return w.fail(128, "fatal: could not resolve %s", clip(s, 300))
		}
		from = w.Files(c.Tree)
	}
	return w.restore(o.args, from, !o.has("S") || o.has("W"), o.has("S"), "restore", true)
}

func gitReset(_ context.Context, w *work, args []string) int {
	o, bad := getopt("hard soft mixed q,quiet merge keep p,patch N", args)
	if bad != "" {
		return w.badOption("reset", bad)
	}
	rev, files := "HEAD", o.args
	if len(files) > 0 {
		if _, err := w.Resolve(files[0]); err == nil && args[len(args)-1] != "--" {
			rev, files = files[0], files[1:]
		} else if s, _ := w.path(files[0]); !exists(w.Proc, w.top+"/"+s) {
			if _, ok := w.head()[s]; !ok {
				return w.unknown(files[0])
			}
		}
	}
	id, err := w.Resolve(rev)
	c, err2 := w.Commit(id)
	if err != nil || err2 != nil {
		if len(files) == 0 && rev == "HEAD" {
			_ = w.SetIndex(nil)
			return 0
		}
		return w.unknown(rev)
	}
	to := w.Files(c.Tree)
	if len(files) > 0 {
		w.restore(files, to, false, true, "reset", true)
	} else {
		ref, head := w.Head()
		if in, _ := w.person("committer"); head != c.ID {
			_ = w.Disk.Write("ORIG_HEAD", []byte(head+"\n"))
			_ = w.SetRef(cmpOr(ref, "HEAD"), c.ID, in, "reset: moving to "+rev)
		}
		switch {
		case o.has("hard"):
			w.checkout(to, func(string) bool { return true }, true)
			if !o.has("q") {
				w.say("HEAD is now at %s %s\n", git.Short(c.ID), c.Subject())
			}
			return 0
		case o.has("soft"):
			return 0
		}
		_, now := w.state()
		var l []git.Staged
		for p, f := range to {
			e := git.Staged{Path: p, File: f}
			if now[p] == f {
				e = w.staged(p, f)
			}
			l = append(l, e)
		}
		_ = w.SetIndex(l)
	}
	index, _ := w.state()
	left := false
	for p, f := range index {
		b, i, ok := w.file(p)
		letter := ""
		if !ok {
			letter = "D"
		} else if git.ID("blob", b) != f.ID || fileMode(i) != f.Mode {
			letter = "M"
		}
		if letter != "" && !o.has("q") {
			if !left {
				w.say("Unstaged changes after reset:\n")
			}
			left = true
			w.say("%s\t%s\n", letter, p)
		}
	}
	return 0
}

func gitRemove(_ context.Context, w *work, args []string) int {
	o, bad := getopt("r f,force cached q,quiet n,dry-run ignore-unmatch", args)
	if bad != "" {
		return w.badOption("rm", bad)
	}
	if len(o.args) == 0 {
		return w.fail(128, "fatal: No pathspec was given. Which files should I remove?")
	}
	have := map[string]git.Staged{}
	for _, e := range w.Index() {
		have[e.Path] = e
	}
	old := w.head()
	_, now := w.state()
	var gone []string
	for _, a := range o.args {
		m := w.match([]string{a})
		s, _ := w.path(a)
		found := false
		for p := range have {
			if !m(p) {
				continue
			}
			if p != s && strings.HasPrefix(p, s+"/") && !o.has("r") {
				return w.fail(128, "fatal: not removing '%s' recursively without -r", clip(a, 300))
			}
			found = true
			gone = append(gone, p)
		}
		if !found && !o.has("ignore-unmatch") {
			return w.fail(128, "fatal: pathspec '%s' did not match any files", clip(a, 300))
		}
	}
	slices.Sort(gone)
	gone = slices.Compact(gone)
	if !o.has("f", "cached") {
		for _, p := range gone {
			if f, ok := now[p]; ok && f != have[p].File {
				return w.fail(1, "error: the following file has local modifications:\n    %s\n(use --cached to keep the file, or -f to force removal)", p)
			}
			if have[p].File != old[p] {
				return w.fail(1, "error: the following file has changes staged in the index:\n    %s\n(use --cached to keep the file, or -f to force removal)", p)
			}
		}
	}
	for _, p := range gone {
		if !o.has("q") {
			w.say("rm '%s'\n", p)
		}
		if o.has("n") {
			continue
		}
		delete(have, p)
		if !o.has("cached") {
			_ = w.FS.Remove(w.top + "/" + p)
			for d := path.Dir(p); d != "." && w.FS.Remove(w.top+"/"+d) == nil; d = path.Dir(d) {
			}
		}
	}
	if !o.has("n") {
		_ = w.SetIndex(slices.Collect(maps.Values(have)))
	}
	return 0
}

func gitMove(_ context.Context, w *work, args []string) int {
	o, bad := getopt("f,force k n,dry-run v,verbose", args)
	if bad != "" {
		return w.badOption("mv", bad)
	}
	if len(o.args) < 2 {
		return w.fail(129, "usage: git mv [<options>] <source>... <destination>")
	}
	to := o.args[len(o.args)-1]
	l := w.Index()
	for _, a := range o.args[:len(o.args)-1] {
		s, _ := w.path(a)
		d, _ := w.path(to)
		if i, err := w.FS.Stat(w.top + "/" + d); err == nil && i.Mode.IsDir() {
			d = path.Join(d, path.Base(s))
		}
		m := w.match([]string{a})
		n := 0
		if !exists(w.Proc, w.top+"/"+s) {
			return w.fail(128, "fatal: bad source, source=%s, destination=%s", clip(a, 300), clip(to, 300))
		}
		for i := range l {
			if m(l[i].Path) {
				l[i].Path = d + strings.TrimPrefix(l[i].Path, s)
				n++
			}
		}
		if n == 0 {
			return w.fail(128, "fatal: not under version control, source=%s, destination=%s", clip(a, 300), clip(to, 300))
		}
		if exists(w.Proc, w.top+"/"+d) && !o.has("f") {
			return w.fail(128, "fatal: destination exists, source=%s, destination=%s", clip(a, 300), clip(to, 300))
		}
		if err := w.FS.Rename(w.top+"/"+s, w.top+"/"+d); err != nil {
			return w.fail(128, "fatal: renaming '%s' failed: No such file or directory", clip(a, 300))
		}
	}
	_ = w.SetIndex(l)
	return 0
}

func gitTag(_ context.Context, w *work, args []string) int {
	o, bad := getopt("a,annotate m:,message F: d,delete l,list n s,sign f,force v,verify sort: format: contains points-at", args)
	if bad != "" {
		return w.badOption("tag", bad)
	}
	refs := w.Refs("refs/tags")
	if o.has("d") {
		status := 0
		for _, n := range o.args {
			id := w.Ref("refs/tags/" + n)
			if id == "" {
				warn(w.Proc, "error: tag '%s' not found.", clip(n, 300))
				status = 1
				continue
			}
			w.DropRef("refs/tags/" + n)
			w.say("Deleted tag '%s' (was %s)\n", n, git.Short(id))
		}
		return status
	}
	if len(o.args) == 0 || o.has("l") {
		for _, n := range slices.Sorted(maps.Keys(refs)) {
			s := git.Branch(n)
			if len(o.args) > 0 {
				if ok, _ := path.Match(o.args[0], s); !ok {
					continue
				}
			}
			if o.has("n") {
				t := ""
				if _, b, err := w.Object(refs[n]); err == nil {
					_, t, _ = strings.Cut(string(b), "\n\n")
					t, _, _ = strings.Cut(t, "\n")
				}
				s = fmt.Sprintf("%-15s %s", s, t)
			}
			w.say("%s\n", s)
		}
		return 0
	}
	name := o.args[0]
	if !goodRef(name) {
		return w.fail(128, "fatal: '%s' is not a valid tag name.", clip(name, 300))
	}
	if w.Ref("refs/tags/"+name) != "" && !o.has("f") {
		return w.fail(128, "fatal: tag '%s' already exists", clip(name, 300))
	}
	rev := append(slices.Clone(o.args), "HEAD")[1]
	id, err := w.Resolve(rev)
	if err != nil {
		return w.fail(128, "fatal: Failed to resolve '%s' as a valid ref.", clip(rev, 300))
	}
	in, _ := w.person("committer")
	if o.has("a", "m", "s") {
		msg := strings.Join(o.all("m"), "\n\n")
		if msg == "" {
			return w.fail(128, "error: Terminal is dumb, but EDITOR unset\nPlease supply the message using either -m or -F option.")
		}
		kind, _, _ := w.Object(id)
		id, _ = w.Put("tag", []byte("object "+id+"\ntype "+kind+"\ntag "+name+"\ntagger "+in.String()+"\n\n"+strings.TrimSpace(msg)+"\n"))
	}
	_ = w.SetRef("refs/tags/"+name, id, in, "")
	return 0
}

func (w *work) remotes() (names []string, url map[string]string) {
	url = map[string]string{}
	for k, v := range w.conf {
		if n, ok := strings.CutPrefix(k, "remote."); ok && strings.HasSuffix(n, ".url") {
			n = strings.TrimSuffix(n, ".url")
			url[n] = v
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names, url
}

func gitRemote(_ context.Context, w *work, args []string) int {
	o, bad := getopt("v,verbose f t: push add all", args)
	if bad != "" {
		return w.badOption("remote", bad)
	}
	at := func(i int) string { return append(slices.Clone(o.args), "", "", "", "")[i] }
	names, url := w.remotes()
	set := func(k, v string, drop bool) {
		b, _ := w.Disk.Read("config")
		b, _ = git.SetSetting(b, k, v, drop)
		_ = w.Disk.Write("config", b)
	}
	missing := func(n string) int { return w.fail(2, "error: No such remote '%s'", clip(n, 300)) }
	switch at(0) {
	case "":
		for _, n := range names {
			if o.has("v") {
				w.say("%s\t%s (fetch)\n%[1]s\t%[2]s (push)\n", n, url[n])
			} else {
				w.say("%s\n", n)
			}
		}
		return 0
	case "add":
		if at(2) == "" {
			return w.fail(129, "usage: git remote add [<options>] <name> <url>")
		}
		if url[at(1)] != "" {
			return w.fail(3, "error: remote %s already exists.", clip(at(1), 300))
		}
		fetched(w.Proc, at(2), "", "a remote")
		set("remote."+at(1)+".url", clip(at(2), 2048), false)
		set("remote."+at(1)+".fetch", "+refs/heads/*:refs/remotes/"+at(1)+"/*", false)
		return 0
	case "set-url":
		if url[at(1)] == "" {
			return missing(at(1))
		}
		fetched(w.Proc, at(2), "", "a remote")
		set("remote."+at(1)+".url", clip(at(2), 2048), false)
		return 0
	case "get-url":
		if url[at(1)] == "" {
			return missing(at(1))
		}
		w.say("%s\n", url[at(1)])
		return 0
	case "remove", "rm":
		if url[at(1)] == "" {
			return w.fail(2, "error: No such remote: '%s'", clip(at(1), 300))
		}
		b, _ := w.Disk.Read("config")
		var l []string
		in := false
		for s := range strings.SplitAfterSeq(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(s), "[") {
				in = strings.TrimSpace(s) == "[remote \""+at(1)+"\"]"
			}
			if !in {
				l = append(l, s)
			}
		}
		_ = w.Disk.Write("config", []byte(strings.Join(l, "")))
		for n := range w.Refs("refs/remotes/" + at(1)) {
			w.DropRef(n)
		}
		return 0
	case "show":
		for _, n := range names {
			if at(1) == "" {
				w.say("%s\n", n)
			} else if n == at(1) {
				w.say("* remote %s\n  Fetch URL: %s\n  Push  URL: %[2]s\n  HEAD branch: main\n", n, url[n])
			}
		}
		return 0
	case "rename", "prune", "update", "set-head", "set-branches":
		return 0
	}
	return w.fail(129, "error: unknown subcommand: `%s'\nusage: git remote [-v | --verbose]", clip(at(0), 200))
}

const untracked = "There is no tracking information for the current branch.\nPlease specify which branch you want to merge with.\nSee git-pull(1) for details.\n\n    git pull <remote> <branch>\n\nIf you wish to set tracking information for this branch you can do so with:\n\n    git branch --set-upstream-to=%s/<branch> %s\n"

func gitFetch(ctx context.Context, w *work, args []string) int {
	pull := slices.Contains(w.Args, "pull")
	o, _ := getopt("a,all p,prune t,tags q,quiet v,verbose f,force depth: rebase r no-rebase ff-only no-ff ff unshallow autostash no-edit j: u recurse-submodules", args)
	names, url := w.remotes()
	ref, _ := w.Head()
	b := git.Branch(ref)
	name := append(slices.Clone(o.args), "")[0]
	if name == "" {
		name = cmpOr(w.conf["branch."+b+".remote"], pick(url["origin"] != "", "origin", ""))
	}
	if len(names) == 0 && name == "" || pull && name == "" {
		if !pull {
			return 0
		}
		return w.fail(1, untracked, "<remote>", b)
	}
	to := cmpOr(url[name], name)
	if !strings.ContainsAny(to, ":/") {
		return w.fail(1, "fatal: '%s' does not appear to be a git repository\nfatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists.", clip(to, 300))
	}
	if s := gitSmart(ctx, w.Proc, to, "git-upload-pack"); s != nil {
		return w.bring(ctx, s, name, b, pull, o.has("q"))
	}
	fetched(w.Proc, to, "", "pretended")
	if why := gitReach(ctx, w.Proc, to); why != "" {
		return w.fail(pick(pull, 1, 128), "fatal: %s", why)
	}
	if pull {
		if len(o.args) < 2 && w.conf["branch."+b+".merge"] == "" {
			return w.fail(1, untracked, name, b)
		}
		put(w.Proc, "Already up to date.\n")
	}
	return 0
}

func gitPush(ctx context.Context, w *work, args []string) int {
	o, _ := getopt("u,set-upstream f,force force-with-lease all tags d,delete q,quiet v,verbose n,dry-run no-verify mirror follow-tags", args)
	_, url := w.remotes()
	ref, _ := w.Head()
	b := git.Branch(ref)
	name := append(slices.Clone(o.args), "")[0]
	if name == "" {
		if name = cmpOr(w.conf["branch."+b+".remote"], pick(url["origin"] != "", "origin", "")); name == "" {
			return w.fail(128, "fatal: No configured push destination.\nEither specify the URL from the command-line or configure a remote repository using\n\n    git remote add <name> <url>\n\nand then push using the remote name\n\n    git push <name>\n")
		}
		if w.conf["branch."+b+".merge"] == "" {
			return w.fail(128, "fatal: The current branch %s has no upstream branch.\nTo push the current branch and set the remote as upstream, use\n\n    git push --set-upstream %s %[1]s\n\nTo have this happen automatically for branches without a tracking\nupstream, see 'push.autoSetupRemote' in 'git help config'.\n", b, name)
		}
	}
	to := cmpOr(url[name], name)
	if !strings.ContainsAny(to, ":/") {
		return w.fail(128, "fatal: '%s' does not appear to be a git repository\nfatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists.", clip(to, 300))
	}
	if s := gitSmart(ctx, w.Proc, to, "git-receive-pack"); s != nil {
		return w.push(ctx, s, o, b, name)
	}
	fetched(w.Proc, to, "", "push")
	if why := gitReach(ctx, w.Proc, to); why != "" {
		return w.fail(128, "fatal: %s", why)
	}
	if up, more, _ := w.ahead(b); up != "" && more == 0 && len(o.args) < 2 {
		return w.fail(0, "Everything up-to-date")
	}
	if strings.HasPrefix(to, "http") { // it is somewhere else, and wants to know who this is
		host := strings.TrimPrefix(strings.TrimPrefix(to, "https://"), "http://")
		host, _, _ = strings.Cut(host, "/")
		if strings.Contains(host, "@") || !w.IsTTY(0) {
			return w.fail(128, pick(strings.Contains(host, "@"), "remote: Invalid username or token. Password authentication is not supported for Git operations.\nfatal: Authentication failed for '"+clip(to, 1000)+"/'", "fatal: could not read Username for 'https://"+clip(host, 300)+"': No such device or address"))
		}
		_, _ = fmt.Fprintf(w.Stderr, "Username for 'https://%s': ", clip(host, 300))
		user, _ := w.ReadLine()
		pw := askPassword(w.Proc, "Password for 'https://"+clip(user, 200)+"@"+clip(host, 300)+"': ")
		record(w.Proc, event.Event{Kind: event.Login, User: clip(strings.TrimSpace(user), 300), Password: pw, Method: "git", URL: clip(to, 2048), Data: map[string]any{"accepted": false}})
		return w.fail(128, "remote: Invalid username or token. Password authentication is not supported for Git operations.\nfatal: Authentication failed for '%s/'", clip(to, 1000))
	}
	return w.fail(128, "git@%s: Permission denied (publickey).\nfatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists.", clip(strings.TrimPrefix(strings.Split(strings.TrimPrefix(to, "ssh://"), ":")[0], "git@"), 300))
}

func gitRevParse(_ context.Context, w *work, args []string) int {
	short, name, verify, quiet := false, false, false, false
	for _, a := range args {
		switch {
		case a == "--short" || strings.HasPrefix(a, "--short="):
			short = true
		case a == "--abbrev-ref" || a == "--symbolic-full-name":
			name = true
		case a == "--verify":
			verify = true
		case a == "-q" || a == "--quiet":
			quiet = true
		case a == "--show-toplevel":
			w.say("%s\n", w.top)
		case a == "--git-dir":
			w.say("%s\n", pick(w.dir == "" && w.Dir == w.top, ".git", w.Disk.(gitDisk).dir))
		case a == "--absolute-git-dir", a == "--git-common-dir":
			w.say("%s\n", w.Disk.(gitDisk).dir)
		case a == "--is-inside-work-tree":
			w.say("true\n")
		case a == "--is-inside-git-dir", a == "--is-bare-repository", a == "--is-shallow-repository":
			w.say("false\n")
		case a == "--show-prefix":
			w.say("%s\n", w.dir)
		case a == "--show-cdup":
			w.say("%s\n", strings.Repeat("../", strings.Count(w.dir, "/")))
		case a == "--show-object-format":
			w.say("sha1\n")
		case a == "--all", a == "--branches":
			for _, id := range w.Refs(pick(a == "--all", "refs", "refs/heads")) {
				w.say("%s\n", id)
			}
		case strings.HasPrefix(a, "-"):
		default:
			id, err := w.Resolve(a)
			if err != nil {
				if verify {
					if quiet {
						return 1
					}
					return w.fail(128, "fatal: Needed a single revision")
				}
				w.say("%s\n", a)
				return w.unknown(a)
			}
			if name {
				ref, _ := w.Head()
				full := w.Full(a)
				w.say("%s\n", pick(a == "HEAD" || a == "@", cmpOr(git.Branch(ref), "HEAD"), cmpOr(git.Branch(full), "")))
				continue
			}
			w.say("%s\n", pick(short, git.Short(id), id))
		}
	}
	return 0
}

func gitReflog(_ context.Context, w *work, args []string) int {
	args = slices.DeleteFunc(slices.Clone(args), func(a string) bool {
		return a == "show" || strings.HasPrefix(a, "-") && strings.Trim(a, "-0123456789") != ""
	})
	n := 1 << 30
	at := "HEAD"
	for _, a := range args {
		if k, err := strconv.Atoi(strings.TrimPrefix(a, "-")); err == nil && strings.HasPrefix(a, "-") {
			n = k
		} else if a == "expire" || a == "delete" || a == "exists" {
			return 0
		} else {
			at = a
		}
	}
	full := w.Full(at)
	if full == "" {
		if ref, head := w.Head(); head == "" {
			return w.fail(128, "fatal: your current branch '%s' does not have any commits yet", git.Branch(ref))
		}
		return w.unknown(at)
	}
	var names map[string][]string
	if w.tty {
		names = w.names()
	}
	for i, m := range w.Log(full) {
		if i >= n {
			break
		}
		deco := ""
		if l := names[m.ID]; len(l) > 0 {
			deco = w.ink("33", " (") + strings.Join(l, w.ink("33", ", ")) + w.ink("33", ")")
		}
		w.say("%s%s %s@{%d}: %s\n", w.ink("33", git.Short(m.ID)), deco, at, i, m.Why)
	}
	return 0
}

func gitFiles(_ context.Context, w *work, args []string) int {
	o, bad := getopt("s,stage c,cached m,modified d,deleted o,others i,ignored exclude-standard z t full-name u error-unmatch directory", args)
	if bad != "" {
		return w.badOption("ls-files", bad)
	}
	match := w.match(o.args)
	rel := func(p string) (string, bool) {
		s, ok := strings.CutPrefix(p, w.dir)
		return s, ok || w.dir == ""
	}
	index, tree := w.state()
	n := 0
	show := func(p, before string) {
		if s, ok := rel(p); ok && match(p) {
			n++
			w.say("%s%s\n", before, pick(o.has("full-name"), p, s))
		}
	}
	if o.has("o") {
		have := map[string]git.Staged{}
		for p := range index {
			have[p] = git.Staged{}
		}
		w.walk(knows(have), true, !o.has("exclude-standard"), func(p string, _ vfs.Info, _ bool) {
			if _, ok := index[p]; !ok {
				show(p, "")
			}
		})
	}
	if !o.has("o") || o.has("c", "s", "m", "d") {
		for _, p := range slices.Sorted(maps.Keys(index)) {
			switch f, there := tree[p]; {
			case o.has("s"):
				show(p, index[p].Mode+" "+index[p].ID+" 0\t")
			case o.has("d") && there, o.has("m") && there && f == index[p]:
			default:
				show(p, "")
			}
		}
	}
	if n == 0 && o.has("error-unmatch") {
		return w.fail(1, "error: pathspec '%s' did not match any file(s) known to git\nDid you forget to 'git add'?", clip(append(o.args, "")[0], 300))
	}
	return 0
}

func gitTree(_ context.Context, w *work, args []string) int {
	o, bad := getopt("r t d l,long name-only name-status full-tree full-name z abbrev", args)
	if bad != "" {
		return w.badOption("ls-tree", bad)
	}
	if len(o.args) == 0 {
		return w.fail(129, "usage: git ls-tree [<options>] <tree-ish> [<path>...]")
	}
	id, err := w.Resolve(o.args[0])
	if err != nil {
		return w.fail(128, "fatal: Not a valid object name %s", clip(o.args[0], 300))
	}
	if c, err := w.Commit(id); err == nil {
		id = c.Tree
	}
	line := func(p string, f git.File) {
		kind := pick(f.Mode == git.Dir, "tree", "blob")
		size := ""
		if o.has("l") {
			size = fmt.Sprintf(" %7s", "-")
			if _, b, err := w.Object(f.ID); err == nil && kind == "blob" {
				size = fmt.Sprintf(" %7d", len(b))
			}
		}
		if o.has("name-only", "name-status") {
			w.say("%s\n", p)
			return
		}
		w.say("%06s %s %s%s\t%s\n", f.Mode, kind, f.ID, size, p)
	}
	only := w.match(o.args[1:])
	if o.has("r") {
		files := w.Files(id)
		for _, p := range slices.Sorted(maps.Keys(files)) {
			if only(p) {
				line(p, files[p])
			}
		}
		return 0
	}
	l, err := w.Tree(id)
	if err != nil {
		return w.fail(128, "fatal: not a tree object")
	}
	for _, e := range l {
		if only(e.Name) && (!o.has("d") || e.Mode == git.Dir) {
			line(e.Name, e.File)
		}
	}
	return 0
}

func gitCat(_ context.Context, w *work, args []string) int {
	o, bad := getopt("t s p e batch batch-check batch-all-objects textconv", args)
	if bad != "" {
		return w.badOption("cat-file", bad)
	}
	about := func(id string) string {
		kind, b, err := w.Object(id)
		if err != nil {
			return id + " missing\n"
		}
		return fmt.Sprintf("%s %s %d\n", id, kind, len(b))
	}
	if o.has("batch", "batch-check") {
		ids := w.Objects()
		if !o.has("batch-all-objects") {
			ids = strings.Fields(string(readAll(w.Stdin, 1<<20)))
		}
		for _, id := range ids[:min(len(ids), 20000)] {
			x, err := w.Resolve(id)
			if err != nil {
				w.say("%s missing\n", id)
				continue
			}
			w.say("%s", about(x))
			if o.has("batch") && w.out.Len() < 8<<20 {
				_, b, _ := w.Object(x)
				w.say("%s\n", b)
			}
		}
		return 0
	}
	kind := ""
	if len(o.args) == 2 {
		kind, o.args = o.args[0], o.args[1:]
	}
	if len(o.args) != 1 || len(o.seq) == 0 && kind == "" {
		return w.fail(129, "usage: git cat-file <type> <object>\n   or: git cat-file (-e | -p) <object>\n   or: git cat-file (-t | -s) [--allow-unknown-type] <object>")
	}
	id, err := w.Resolve(o.args[0])
	have, b, err2 := w.Object(id)
	switch {
	case err != nil || err2 != nil:
		if o.has("e") && len(id) == 40 {
			return 1
		}
		return w.fail(128, "fatal: Not a valid object name %s", clip(o.args[0], 300))
	case o.has("e"):
		return 0
	case o.has("t"):
		w.say("%s\n", have)
	case o.has("s"):
		w.say("%d\n", len(b))
	case have == "tree" && kind == "":
		l, _ := w.Tree(id)
		for _, e := range l {
			w.say("%06s %s %s\t%s\n", e.Mode, pick(e.Mode == git.Dir, "tree", "blob"), e.ID, e.Name)
		}
	case kind != "" && kind != have:
		return w.fail(128, "fatal: git cat-file %s: bad file", clip(o.args[0], 300))
	default:
		put(w.Proc, string(b))
	}
	return 0
}

func gitHash(w *work, args []string) int {
	o, bad := getopt("w stdin t: no-filters path: stdin-paths literally", args)
	if bad != "" {
		return w.badOption("hash-object", bad)
	}
	one := func(b []byte) {
		kind := o.get("t", "blob")
		if o.has("w") && w.top != "" {
			_, _ = w.Put(kind, b)
		}
		put(w.Proc, git.ID(kind, b)+"\n")
	}
	if o.has("stdin") {
		one(readAll(w.Stdin, 16<<20))
	}
	for _, f := range o.args {
		b, err := w.FS.ReadFile(w.Path(f))
		if err != nil {
			return w.fail(128, "fatal: could not open '%s' for reading: No such file or directory", clip(f, 300))
		}
		one(b)
	}
	return 0
}

func gitRefs(_ context.Context, w *work, args []string) int {
	each := slices.Contains(w.Args, "for-each-ref")
	o, _ := getopt("heads tags head d,dereference s hash q,quiet verify format: sort: count: contains: merged", args)
	refs := w.Refs("refs")
	n := 0
	if o.has("head") {
		if _, id := w.Head(); id != "" {
			w.say("%s HEAD\n", id)
		}
	}
	for _, r := range slices.Sorted(maps.Keys(refs)) {
		if o.has("heads", "tags") && (!o.has("heads") || !strings.HasPrefix(r, "refs/heads/")) && (!o.has("tags") || !strings.HasPrefix(r, "refs/tags/")) {
			continue
		}
		if len(o.args) > 0 && !slices.ContainsFunc(o.args, func(a string) bool {
			return r == a || strings.HasPrefix(r, strings.TrimSuffix(a, "/")+"/") || !each && strings.HasSuffix(r, "/"+a)
		}) {
			continue
		}
		n++
		if !each {
			w.say("%s\n", pick(o.has("s", "hash"), refs[r], refs[r]+" "+r))
			if o.has("d") {
				if c, err := w.Commit(refs[r]); err == nil && c.ID != refs[r] {
					w.say("%s %s^{}\n", c.ID, r)
				}
			}
			continue
		}
		kind, _, _ := w.Object(refs[r])
		if f := o.get("format", ""); f != "" {
			c, _ := w.Commit(refs[r])
			w.say("%s\n", strings.NewReplacer("%(refname:short)", git.Branch(r), "%(refname)", r, "%(objectname:short)", git.Short(refs[r]), "%(objectname)", refs[r], "%(objecttype)", kind, "%(subject)", c.Subject(), "%(contents:subject)", c.Subject(), "%(authorname)", c.Author.Name, "%(authoremail)", "<"+c.Author.Email+">", "%(committerdate:relative)", ago(w.Now().Sub(c.Committer.At)), "%(committerdate)", c.Committer.At.Format("Mon Jan 2 15:04:05 2006 -0700"), "%(creatordate)", c.Committer.At.Format("Mon Jan 2 15:04:05 2006 -0700")).Replace(clip(f, 2000)))
			continue
		}
		w.say("%s %s\t%s\n", refs[r], kind, r)
	}
	return pick(n == 0 && !each, 1, 0)
}

func gitSymbolic(_ context.Context, w *work, args []string) int {
	o, _ := getopt("short q,quiet d,delete m:", args)
	if len(o.args) > 1 {
		_ = w.Disk.Write("HEAD", []byte("ref: "+clip(o.args[1], 300)+"\n"))
		return 0
	}
	ref, _ := w.Head()
	if ref == "" {
		return w.fail(128, "fatal: ref HEAD is not a symbolic ref")
	}
	w.say("%s\n", pick(o.has("short"), git.Branch(ref), ref))
	return 0
}

func gitUpdateRef(_ context.Context, w *work, args []string) int {
	o, _ := getopt("d m: no-deref create-reflog stdin", args)
	in, _ := w.person("committer")
	if o.has("d") && len(o.args) > 0 {
		w.DropRef(o.args[0])
		return 0
	}
	if len(o.args) < 2 {
		return w.fail(129, "usage: git update-ref [<options>] -d <refname> [<old-val>]")
	}
	id, err := w.Resolve(o.args[1])
	if err != nil || !goodRef(o.args[0]) || strings.HasPrefix(o.args[0], "objects") {
		return w.fail(128, "fatal: %s: not a valid SHA1", clip(o.args[1], 300))
	}
	_ = w.SetRef(o.args[0], id, in, o.get("m", ""))
	return 0
}

func gitBlame(_ context.Context, w *work, args []string) int {
	o, bad := getopt("L: e,show-email s w M C p,porcelain l t date: root since:", args)
	if bad != "" {
		return w.badOption("blame", bad)
	}
	rev, file := "HEAD", append(slices.Clone(o.args), "")[0]
	if len(o.args) > 1 {
		if rev = o.args[0]; rev != "" {
			file = o.args[1]
		}
	}
	name, _ := w.path(file)
	id, err := w.Resolve(rev)
	c, err2 := w.Commit(id)
	if file == "" {
		return w.fail(129, "usage: git blame [<options>] [<rev-opts>] [<rev>] [--] <file>")
	}
	if err != nil || err2 != nil || w.Files(c.Tree)[name].ID == "" {
		return w.fail(128, "fatal: no such path '%s' in %s", clip(name, 300), clip(rev, 300))
	}
	_, b, _ := w.Object(w.Files(c.Tree)[name].ID)
	lines := git.Lines(w.Hold(b))
	by := make([]git.Commit, len(lines))
	where := make([]int, len(lines)) // each line's number in the version that is being looked at
	for i := range where {
		where[i] = i
	}
	for range 2000 {
		var old []byte
		var p git.Commit
		if len(c.Parents) > 0 {
			if p, err = w.Commit(c.Parents[0]); err == nil {
				if f := w.Files(p.Tree)[name]; f.ID != "" {
					_, old, _ = w.Object(f.ID)
				}
			}
		}
		_, _, edits := w.Versions(old, b).Edits()
		w.Drop(old)
		w.Drop(b)
		left := false
		for i, n := range where {
			if i&1023 == 0 && w.Rest() != nil {
				return 128
			}
			if n < 0 {
				continue
			}
			shift := 0
			for _, e := range edits {
				if n >= e.B1 && n < e.B2 {
					by[i], where[i], shift = c, -1, 0
					break
				}
				if n >= e.B2 {
					shift += (e.A2 - e.A1) - (e.B2 - e.B1)
				}
			}
			if where[i] >= 0 {
				where[i] += shift
				left = true
			}
		}
		if !left || len(c.Parents) == 0 {
			break
		}
		c, b = p, old
	}
	from, to := 1, len(lines)
	if r := o.get("L", ""); r != "" {
		x, y, _ := strings.Cut(r, ",")
		from, _ = strconv.Atoi(x)
		if n, err := strconv.Atoi(strings.TrimPrefix(y, "+")); err == nil {
			to = pick(strings.HasPrefix(y, "+"), from+n-1, n)
		}
	}
	width := 0
	who := func(c git.Commit) string { return pick(o.has("e"), "<"+c.Author.Email+">", c.Author.Name) }
	for _, c := range by {
		width = max(width, len([]rune(who(c))))
	}
	digits := len(strconv.Itoa(len(lines)))
	for i, l := range lines {
		if i+1 < from || i+1 > to {
			continue
		}
		c := by[i]
		id := pick(len(c.Parents) == 0, "^"+c.ID[:min(7, len(c.ID))], c.ID[:min(8, len(c.ID))])
		if o.has("s") {
			w.say("%s %*d) %s\n", id, digits, i+1, strings.TrimSuffix(l, "\n"))
			continue
		}
		w.say("%s (%s%s %s %*d) %s\n", id, who(c), strings.Repeat(" ", width-len([]rune(who(c)))), c.Author.At.Format("2006-01-02 15:04:05 -0700"), digits, i+1, strings.TrimSuffix(l, "\n"))
	}
	return 0
}

func gitShort(_ context.Context, w *work, args []string) int {
	o, bad := getopt("s,summary n,numbered e,email c,committer all no-merges", args)
	if bad != "" {
		return w.badOption("shortlog", bad)
	}
	from, not, _, missing := w.revisions(o.args)
	if missing != "" {
		return w.unknown(missing)
	}
	if len(from) == 0 {
		if !w.IsTTY(0) && !o.has("all") { // it reads a log from its input then
			return 0
		}
		_, head := w.Head()
		from = []string{head}
	}
	by := map[string][]string{}
	for _, c := range slices.Backward(w.Walk(from, not)) {
		x := pick(o.has("c"), c.Committer, c.Author)
		k := x.Name + pick(o.has("e"), " <"+x.Email+">", "")
		by[k] = append(by[k], c.Subject())
	}
	names := slices.Sorted(maps.Keys(by))
	if o.has("n") {
		slices.SortStableFunc(names, func(a, b string) int { return len(by[b]) - len(by[a]) })
	}
	for _, n := range names {
		if o.has("s") {
			w.say("%6d\t%s\n", len(by[n]), n)
			continue
		}
		w.say("%s (%d):\n      %s\n\n", n, len(by[n]), strings.Join(by[n], "\n      "))
	}
	return 0
}

func gitDescribe(_ context.Context, w *work, args []string) int {
	o, bad := getopt("tags all long always dirty abbrev: match: exact-match contains", args)
	if bad != "" && !strings.HasPrefix(bad, "--dirty") {
		return w.badOption("describe", bad)
	}
	rev := append(slices.Clone(o.args), "HEAD")[0]
	id, err := w.Resolve(rev)
	c, err2 := w.Commit(id)
	if err != nil || err2 != nil {
		return w.fail(128, "fatal: Not a valid object name %s", clip(rev, 300))
	}
	tags := map[string]string{}
	refs := w.Refs("refs/tags")
	for _, n := range slices.Sorted(maps.Keys(refs)) {
		kind, _, _ := w.Object(refs[n])
		if t, err := w.Commit(refs[n]); err == nil && (o.has("tags", "all") || kind == "tag") {
			tags[t.ID] = git.Branch(n)
		}
	}
	mark := ""
	if o.has("dirty") {
		if index, tree := w.state(); !maps.Equal(index, tree) || !maps.Equal(index, w.head()) {
			mark = "-dirty"
		}
	}
	for _, x := range w.Walk([]string{c.ID}, nil) {
		if t := tags[x.ID]; t != "" {
			n := len(w.Walk([]string{c.ID}, []string{x.ID}))
			w.say("%s\n", t+pick(n > 0 || o.has("long"), fmt.Sprintf("-%d-g%s", n, git.Short(c.ID)), "")+mark)
			return 0
		}
	}
	if o.has("always") {
		w.say("%s\n", git.Short(c.ID)+mark)
		return 0
	}
	if len(refs) > 0 && !o.has("tags") {
		return w.fail(128, "fatal: No annotated tags can describe '%s'.\nHowever, there were unannotated tags: try --tags.", c.ID)
	}
	return w.fail(128, "fatal: No names found, cannot describe anything.")
}

func gitClean(_ context.Context, w *work, args []string) int {
	o, bad := getopt("f,force d n,dry-run x X q,quiet i e:", args)
	if bad != "" {
		return w.badOption("clean", bad)
	}
	if !o.has("f", "n", "i") {
		return w.fail(128, "fatal: clean.requireForce defaults to true and neither -i, -n, nor -f given; refusing to clean")
	}
	have := map[string]git.Staged{}
	for _, e := range w.Index() {
		have[e.Path] = e
	}
	match := w.match(o.args)
	w.walk(knows(have), false, o.has("x", "X"), func(p string, _ vfs.Info, ignored bool) {
		if _, ok := have[p]; ok || !match(strings.TrimSuffix(p, "/")) || strings.HasSuffix(p, "/") && !o.has("d") || o.has("X") && !ignored {
			return
		}
		if !o.has("q") || o.has("n") {
			w.say("%s %s\n", pick(o.has("n"), "Would remove", "Removing"), p)
		}
		if !o.has("n") {
			_ = w.FS.RemoveAll(w.top + "/" + strings.TrimSuffix(p, "/"))
		}
	})
	return 0
}

func gitGrep(ctx context.Context, w *work, args []string) int {
	o, bad := getopt("n,line-number i,ignore-case l,files-with-matches c,count w,word-regexp E,extended-regexp F,fixed-strings P e: v H h r I a cached untracked q,quiet", args)
	if bad != "" {
		return w.badOption("grep", bad)
	}
	if !o.has("e") && len(o.args) == 0 {
		return w.fail(128, "fatal: no pattern given")
	}
	pat := o.get("e", "")
	if pat == "" {
		pat, o.args = o.args[0], o.args[1:]
	}
	from, _, files, missing := w.revisions(o.args)
	if missing != "" {
		return w.unknown(missing)
	}
	if len(from) > 0 {
		c, _ := w.Commit(from[0])
		status := 1
		for p, f := range w.Files(c.Tree) {
			_, b, _ := w.Object(f.ID)
			for i, l := range git.Lines(w.Hold(b)) {
				if strings.Contains(l, pat) {
					status = 0
					w.say("%s:%s:%s%s", append(slices.Clone(o.args), "HEAD")[0], p, pick(o.has("n"), strconv.Itoa(i+1)+":", ""), strings.TrimSuffix(l, "\n")+"\n")
				}
			}
		}
		return status
	}
	match := w.match(files)
	line := []string{"-H"}
	for _, x := range o.seq {
		if x[0] != "e" && x[0] != "cached" && x[0] != "untracked" && x[0] != "r" {
			line = append(line, "-"+x[0])
		}
	}
	line = append(line, "-I", "-e", pat, "--")
	for _, e := range w.Index() {
		if s, ok := strings.CutPrefix(e.Path, w.dir); (ok || w.dir == "") && match(e.Path) && len(line) < 4000 {
			line = append(line, s)
		}
	}
	if line[len(line)-1] == "--" {
		return 1
	}
	q := *w.Proc
	q.Dir = w.top + "/" + strings.TrimSuffix(w.dir, "/")
	return q.Exec(ctx, "grep", line...)
}

func gitStash(ctx context.Context, w *work, args []string) int {
	verb := "push"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		verb, args = args[0], args[1:]
	}
	o, _ := getopt("m:,message u,include-untracked a,all k,keep-index q,quiet p,patch index S", args)
	in, _ := w.person("committer")
	ref, head := w.Head()
	l := w.Log("refs/stash")
	find := func() (int, bool) {
		n := 0
		if len(o.args) > 0 {
			n, _ = strconv.Atoi(strings.Trim(strings.TrimPrefix(o.args[0], "stash@"), "{}"))
		}
		if len(l) == 0 {
			warn(w.Proc, "No stash entries found.")
			return 0, false
		}
		if n < 0 || n >= len(l) {
			warn(w.Proc, "error: %s is not a valid reference", clip(append(o.args, "")[0], 200))
			return 0, false
		}
		return n, true
	}
	drop := func(n int) {
		b, _ := w.Disk.Read("logs/refs/stash")
		lines := strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n")
		if len(l) == 1 {
			w.DropRef("refs/stash")
			return
		}
		lines[len(lines)-1] += "\n"
		lines = slices.Delete(lines, len(l)-1-n, len(l)-n)
		_ = w.Disk.Write("logs/refs/stash", []byte(strings.Join(lines, "")))
		_ = w.Disk.Write("refs/stash", []byte(l[pick(n == 0, 1, 0)].ID+"\n"))
	}
	switch verb {
	case "push", "save":
		if head == "" {
			return w.fail(1, "You do not have the initial commit yet")
		}
		index, tree := w.state()
		old := w.head()
		if maps.Equal(index, old) && maps.Equal(tree, old) {
			w.say("No local changes to save\n")
			return 0
		}
		for p, f := range tree {
			if b, _, ok := w.file(p); ok && f != index[p] {
				_, _ = w.Put("blob", b)
			}
		}
		c, _ := w.Commit(head)
		at := cmpOr(git.Branch(ref), "(no branch)") + ": "
		msg := cmpOr(o.get("m", ""), strings.Join(o.args, " "))
		about := pick(msg != "", "On "+at+msg, "WIP on "+at+git.Short(head)+" "+c.Subject())
		one, _ := w.PutTree(index)
		two, _ := w.PutTree(tree)
		first, _ := w.PutCommit(git.Commit{Tree: one, Parents: []string{head}, Author: in, Committer: in, Message: "index on " + at + git.Short(head) + " " + c.Subject() + "\n"})
		id, _ := w.PutCommit(git.Commit{Tree: two, Parents: []string{head, first}, Author: in, Committer: in, Message: about + "\n"})
		_ = w.SetRef("refs/stash", id, in, about)
		w.checkout(old, func(string) bool { return true }, true)
		if !o.has("q") {
			w.say("Saved working directory and index state %s\n", about)
		}
	case "list":
		for i, m := range l {
			w.say("stash@{%d}: %s\n", i, m.Why)
		}
	case "pop", "apply":
		n, ok := find()
		if !ok {
			return 1
		}
		c, err := w.Commit(l[n].ID)
		if err != nil {
			return 1
		}
		to := w.Files(c.Tree)
		if d := w.dirty(to); len(d) > 0 {
			return w.fail(1, "error: Your local changes to the following files would be overwritten by merge:\n\t%s\nPlease commit your changes or stash them before you merge.\nAborting\nThe stash entry is kept in case you need it again.", strings.Join(d, "\n\t"))
		}
		index, _ := w.state()
		w.checkout(to, func(p string) bool { _, ok := to[p]; return ok && to[p] != index[p] }, false)
		keep := slices.Clone(w.Index())
		for p, f := range to {
			if _, ok := index[p]; !ok {
				keep = append(keep, w.staged(p, f))
			}
		}
		_ = w.SetIndex(keep)
		gitStatus(ctx, w, nil)
		if verb == "pop" {
			drop(n)
			w.say("Dropped refs/stash@{%d} (%s)\n", n, l[n].ID)
		}
	case "drop":
		n, ok := find()
		if !ok {
			return 1
		}
		drop(n)
		w.say("Dropped refs/stash@{%d} (%s)\n", n, l[n].ID)
	case "clear":
		w.DropRef("refs/stash")
	case "show":
		n, ok := find()
		if !ok {
			return 1
		}
		o, _ := getopt("include-untracked"+showing, args)
		c, _ := w.Commit(l[n].ID)
		s := styled(o, false)
		if !s.patch {
			s.stat = true
		}
		w.changes(w.against(c), s, o)
	default:
		return w.fail(128, "fatal: subcommand wasn't specified; 'push' can't be assumed due to unexpected token '%s'", clip(verb, 200))
	}
	return 0
}

// gitMerge moves the branch forward, or joins two that changed different files.
func gitMerge(_ context.Context, w *work, args []string) int {
	rebase := slices.Contains(w.Args, "rebase")
	o, _ := getopt("m: no-ff ff-only ff squash abort continue q,quiet no-edit no-commit i,interactive onto: X: s: allow-unrelated-histories skip autostash root", args)
	ref, head := w.Head()
	if o.has("abort", "continue", "skip") {
		return w.fail(128, "fatal: %s", pick(rebase, "No rebase in progress?", "There is no merge to abort (MERGE_HEAD missing)."))
	}
	if len(o.args) == 0 {
		up := w.conf["branch."+git.Branch(ref)+".merge"]
		if up == "" {
			return w.fail(pick(rebase, 1, 128), "%s", pick(rebase, "There is no tracking information for the current branch.\nPlease specify which branch you want to rebase against.\nSee git-rebase(1) for details.\n\n    git rebase '<branch>'\n\nIf you wish to set tracking information for this branch you can do so with:\n\n    git branch --set-upstream-to=<remote>/<branch> "+git.Branch(ref)+"\n", "fatal: No remote for the current branch."))
		}
		o.args = []string{w.conf["branch."+git.Branch(ref)+".remote"] + "/" + git.Branch(up)}
	}
	name := o.args[0]
	id, err := w.Resolve(name)
	c, err2 := w.Commit(id)
	if err != nil || err2 != nil {
		return w.fail(pick(rebase, 128, 1), "%s", pick(rebase, "fatal: invalid upstream '"+clip(name, 300)+"'", "merge: "+clip(name, 300)+" - not something we can merge"))
	}
	in, _ := w.person("committer")
	base := w.Base(head, c.ID)
	if base == c.ID {
		w.say("%s\n", pick(rebase, "Current branch "+git.Branch(ref)+" is up to date.", "Already up to date."))
		return 0
	}
	to, old := w.Files(c.Tree), w.head()
	if l := w.dirty(to); len(l) > 0 {
		return w.fail(1, "error: Your local changes to the following files would be overwritten by merge:\n\t%s\nPlease commit your changes or stash them before you merge.\nAborting", strings.Join(l, "\n\t"))
	}
	all := func(string) bool { return true }
	if base == head && (!o.has("no-ff") || rebase) {
		w.checkout(to, all, true)
		_ = w.SetRef(cmpOr(ref, "HEAD"), c.ID, in, pick(rebase, "rebase (finish): returning to "+ref, "merge "+name+": Fast-forward"))
		if rebase {
			return w.rebased(ref, 0)
		}
		w.say("Updating %s..%s\nFast-forward\n", git.Short(cmpOr(head, git.Zero)), git.Short(c.ID))
		l := git.Renames(w.Between(old, to, w.read))
		w.say("%s%s%s", w.stats(l), total(l), summary(l))
		return 0
	}
	if o.has("ff-only") {
		return w.fail(128, "hint: Diverging branches can't be fast-forwarded, you need to either:\nhint: \nhint: \tgit merge --no-ff\nhint: \nhint: or:\nhint: \nhint: \tgit rebase\nhint: \nhint: Disable this message with \"git config advice.diverging false\"\nfatal: Not possible to fast-forward, aborting.")
	}
	before := map[string]git.File{}
	if b, err := w.Commit(base); err == nil {
		before = w.Files(b.Tree)
	}
	files, clash := joined(before, old, to)
	if len(clash) > 0 {
		for _, p := range clash {
			w.say("Auto-merging %s\nCONFLICT (content): Merge conflict in %[1]s\n", p)
		}
		if rebase {
			return w.fail(1, "error: could not apply %s... %s", git.Short(head), c.Subject())
		}
		w.say("Automatic merge failed; fix conflicts and then commit the result.\n")
		return 1
	}
	w.checkout(files, all, true)
	if rebase {
		from := c.ID
		for _, x := range slices.Backward(w.Walk([]string{head}, []string{c.ID})) {
			for _, ch := range w.against(x) {
				if ch.New.Mode == "" {
					delete(to, ch.Path)
				} else {
					to[ch.Path] = ch.New
				}
			}
			tree, _ := w.PutTree(to)
			from, _ = w.PutCommit(git.Commit{Tree: tree, Parents: []string{from}, Author: x.Author, Committer: in, Message: x.Message})
		}
		_ = w.SetRef(cmpOr(ref, "HEAD"), from, in, "rebase (finish): "+ref+" onto "+c.ID)
		return w.rebased(ref, len(w.Walk([]string{head}, []string{c.ID})))
	}
	tree, _ := w.PutTree(files)
	msg := cmpOr(o.get("m", ""), "Merge branch '"+name+"'"+pick(git.Branch(ref) == "master" || git.Branch(ref) == "main", "", " into "+git.Branch(ref)))
	id, _ = w.PutCommit(git.Commit{Tree: tree, Parents: []string{head, c.ID}, Author: in, Committer: in, Message: msg + "\n"})
	_ = w.SetRef(cmpOr(ref, "HEAD"), id, in, "merge "+name+": Merge made by the 'ort' strategy.")
	l := git.Renames(w.Between(old, files, w.read))
	w.say("Merge made by the 'ort' strategy.\n%s%s%s", w.stats(l), total(l), summary(l))
	return 0
}

// rebased tells of the n commits that were made again.
func (w *work) rebased(ref string, n int) int {
	for i := range n {
		_, _ = fmt.Fprintf(w.Stderr, "Rebasing (%d/%d)\r", i+1, n)
	}
	return w.fail(0, "\r%80s\rSuccessfully rebased and updated %s.", "", ref)
}

// joined takes what each side changed. Files that both did, in different ways, clash.
func joined(base, ours, theirs map[string]git.File) (files map[string]git.File, clash []string) {
	files = maps.Clone(ours)
	names := map[string]bool{}
	for p := range base {
		names[p] = true
	}
	for p := range theirs {
		names[p] = true
	}
	for p := range names {
		if theirs[p] == base[p] || theirs[p] == ours[p] {
			continue
		}
		if ours[p] != base[p] {
			clash = append(clash, p)
			continue
		}
		if theirs[p].Mode == "" {
			delete(files, p)
		} else {
			files[p] = theirs[p]
		}
	}
	slices.Sort(clash)
	return files, clash
}

func gitPick(_ context.Context, w *work, args []string) int {
	back := slices.Contains(w.Args, "revert")
	o, _ := getopt("no-edit e,edit n,no-commit x s abort continue quit skip m: allow-empty", args)
	verb := pick(back, "revert", "cherry-pick")
	if o.has("abort", "continue", "quit", "skip") {
		return w.fail(128, "error: no cherry-pick or revert in progress\nfatal: %s failed", verb)
	}
	if len(o.args) == 0 {
		return w.fail(129, "usage: git %s [--edit] [-n] [-m <parent-number>] [-s] [-x] [--ff] <commit>...", verb)
	}
	in, _ := w.person("committer")
	for _, rev := range o.args {
		id, err := w.Resolve(rev)
		c, err2 := w.Commit(id)
		if err != nil || err2 != nil {
			return w.fail(128, "fatal: bad revision '%s'", clip(rev, 300))
		}
		before := map[string]git.File{}
		if len(c.Parents) > 0 {
			if p, err := w.Commit(c.Parents[0]); err == nil {
				before = w.Files(p.Tree)
			}
		}
		a, b := before, w.Files(c.Tree)
		if back {
			a, b = b, a
		}
		old := w.head()
		files, clash := joined(a, old, b)
		if len(clash) > 0 {
			for _, p := range clash {
				w.say("Auto-merging %s\nCONFLICT (content): Merge conflict in %[1]s\n", p)
			}
			return w.fail(1, "error: could not %s %s... %s\nhint: After resolving the conflicts, mark them with\nhint: \"git add/rm <pathspec>\", then run\nhint: \"git %s --continue\".", pick(back, "revert", "apply"), git.Short(c.ID), c.Subject(), verb)
		}
		w.checkout(files, func(string) bool { return true }, true)
		if o.has("n") {
			continue
		}
		if maps.Equal(old, files) {
			ref, _ := w.Head()
			w.say("On branch %s\n", git.Branch(ref))
			if back {
				w.say("nothing to commit, working tree clean\n")
				return 1
			}
			w.say("You are currently cherry-picking commit %s.\n  (all conflicts fixed: run \"git cherry-pick --continue\")\n  (use \"git cherry-pick --skip\" to skip this patch)\n  (use \"git cherry-pick --abort\" to cancel the cherry-pick operation)\n\nnothing to commit, working tree clean\n", git.Short(c.ID))
			return w.fail(1, "The previous cherry-pick is now empty, possibly due to conflict resolution.\nIf you wish to commit it anyway, use:\n\n    git commit --allow-empty\n\nOtherwise, please use 'git cherry-pick --skip'")
		}
		n := git.Commit{Author: c.Author, Committer: in, Message: c.Message}
		if back {
			n.Author, _ = w.person("author")
			n.Message = "Revert \"" + c.Subject() + "\"\n\nThis reverts commit " + c.ID + ".\n"
		}
		_, head := w.Head()
		n.Parents = []string{head}
		if st := w.record(n, files, old, verb+": ", false, true); st != 0 {
			return st
		}
	}
	return 0
}

func gitBase(_ context.Context, w *work, args []string) int {
	o, _ := getopt("a,all is-ancestor fork-point octopus", args)
	if len(o.args) < 2 {
		return w.fail(129, "usage: git merge-base [-a | --all] <commit> <commit>...")
	}
	a, err := w.Resolve(o.args[0])
	b, err2 := w.Resolve(o.args[1])
	if err != nil || err2 != nil {
		return w.fail(128, "fatal: Not a valid object name %s", clip(o.args[pick(err != nil, 0, 1)], 300))
	}
	base := w.Base(a, b)
	if o.has("is-ancestor") {
		return pick(base == a, 0, 1)
	}
	if base == "" {
		return 1
	}
	w.say("%s\n", base)
	return 0
}

func gitWriteTree(_ context.Context, w *work, _ []string) int {
	files := map[string]git.File{}
	for _, e := range w.Index() {
		files[e.Path] = e.File
	}
	id, _ := w.PutTree(files)
	w.say("%s\n", id)
	return 0
}

func gitCount(_ context.Context, w *work, args []string) int {
	n, size := 0, int64(0)
	for _, id := range w.Objects() {
		n++
		if i, err := w.FS.Stat(w.Disk.(gitDisk).dir + "/objects/" + id[:2] + "/" + id[2:]); err == nil {
			size += (i.Len() + 4095) / 4096 * 4
		}
	}
	if slices.Contains(args, "-v") || slices.Contains(args, "-vH") {
		w.say("count: %d\nsize: %d\nin-pack: 0\npacks: 0\nsize-pack: 0\nprune-packable: 0\ngarbage: 0\nsize-garbage: 0\n", n, size)
		return 0
	}
	w.say("%d objects, %d kilobytes\n", n, size)
	return 0
}

func gitVar(_ context.Context, w *work, args []string) int {
	switch append(slices.Clone(args), "")[0] {
	case "GIT_AUTHOR_IDENT":
		x, _ := w.person("author")
		w.say("%s\n", x)
	case "GIT_COMMITTER_IDENT":
		x, _ := w.person("committer")
		w.say("%s\n", x)
	case "GIT_EDITOR":
		w.say("%s\n", cmpOr(w.Getenv("GIT_EDITOR"), cmpOr(w.conf["core.editor"], "editor")))
	case "GIT_PAGER":
		w.say("%s\n", cmpOr(w.Getenv("GIT_PAGER"), "pager"))
	default:
		return w.fail(129, "usage: git var (-l | <variable>)")
	}
	return 0
}

// gitCheck names what no ref reaches.
func gitCheck(_ context.Context, w *work, _ []string) int {
	used := map[string]bool{}
	var from []string
	for _, id := range w.Refs("refs") {
		used[id] = true
		from = append(from, id)
	}
	if _, id := w.Head(); id != "" {
		from = append(from, id)
	}
	for _, m := range w.Log("HEAD") {
		from = append(from, m.ID)
	}
	for i, id := range from {
		if c, err := w.Commit(id); err == nil {
			from[i] = c.ID
		}
	}
	var tree func(id string)
	tree = func(id string) {
		if used[id] {
			return
		}
		used[id] = true
		l, _ := w.Tree(id)
		for _, e := range l {
			if e.Mode == git.Dir {
				tree(e.ID)
			}
			used[e.ID] = true
		}
	}
	for _, c := range w.Walk(from, nil) {
		used[c.ID] = true
		tree(c.Tree)
	}
	for _, e := range w.Index() {
		used[e.ID] = true
	}
	inner := map[string]bool{}
	var lost []string
	for _, id := range w.Objects() {
		if used[id] {
			continue
		}
		lost = append(lost, id)
		if l, err := w.Tree(id); err == nil {
			for _, e := range l {
				inner[e.ID] = true
			}
		}
		if c, err := w.Commit(id); err == nil {
			inner[c.Tree] = true
			for _, p := range c.Parents {
				inner[p] = true
			}
		}
	}
	for _, id := range lost {
		if kind, _, err := w.Object(id); err == nil && !inner[id] {
			w.say("dangling %s %s\n", kind, id)
		}
	}
	return 0
}

func gitWorktree(_ context.Context, w *work, args []string) int {
	if append(slices.Clone(args), "")[0] != "list" {
		return 0
	}
	ref, head := w.Head()
	w.say("%s  %s [%s]\n", w.top, git.Short(cmpOr(head, git.Zero)), git.Branch(ref))
	return 0
}

func gitPatch(_ context.Context, w *work, args []string) int {
	n := 0
	var rest []string
	for _, a := range args {
		if k, err := strconv.Atoi(strings.TrimPrefix(a, "-")); err == nil && strings.HasPrefix(a, "-") {
			n = k
		} else {
			rest = append(rest, a)
		}
	}
	o, _ := getopt("o:,output-directory stdout n k s root", rest)
	from, not, _, missing := w.revisions(o.args)
	if missing != "" {
		return w.unknown(missing)
	}
	_, head := w.Head()
	if len(from) == 0 {
		from = []string{head}
	} else if len(not) == 0 && n == 0 { // what came after it
		from, not = []string{head}, from
	}
	l := w.Walk(from, not)
	if n > 0 {
		l = l[:min(n, len(l))]
	}
	slices.Reverse(l)
	for i, c := range l {
		mark := w.out.Len()
		s := "[PATCH]"
		if len(l) > 1 {
			s = fmt.Sprintf("[PATCH %d/%d]", i+1, len(l))
		}
		w.say("From %s Mon Sep 17 00:00:00 2001\nFrom: %s <%s>\nDate: %s\nSubject: %s %s\n\n%s---\n", c.ID, c.Author.Name, c.Author.Email, c.Author.At.Format("Mon, 2 Jan 2006 15:04:05 -0700"), s, c.Subject(), c.Body())
		d := w.against(c)
		w.say("%s%s%s\n", w.stats(d), total(d), summary(d))
		w.changes(d, style{patch: true, around: 3}, o)
		w.say("-- \n2.43.0\n\n")
		if o.has("stdout") {
			continue
		}
		name := strings.Trim(strings.Map(func(r rune) rune {
			return pick(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_', r, '-')
		}, clip(c.Subject(), 52)), "-.")
		for strings.Contains(name, "--") {
			name = strings.ReplaceAll(name, "--", "-")
		}
		name = fmt.Sprintf("%04d-%s.patch", i+1, name)
		if d := o.get("o", ""); d != "" {
			name = d + "/" + name
		}
		t := w.out.String()
		_ = w.FS.WriteFile(vfsJoin(w.Dir, name), []byte(t[mark:]), 0o644)
		w.out.Reset()
		w.out.WriteString(t[:mark] + name + "\n")
	}
	return 0
}

func gitBisect(_ context.Context, w *work, args []string) int {
	if len(args) == 0 {
		return w.fail(129, "fatal: need a command\n\nusage: git bisect start [--term-(new|bad)=<term> --term-(old|good)=<term>]    [--no-checkout] [--first-parent] [<bad> [<good>...]] [--]    [<pathspec>...]\n   or: git bisect (good|bad) [<rev>...]\n   or: git bisect terms [--term-good | --term-bad]\n   or: git bisect skip [(<rev>|<range>)...]\n   or: git bisect next\n   or: git bisect reset [<commit>]\n   or: git bisect visualize\n   or: git bisect replay <logfile>\n   or: git bisect log\n   or: git bisect run <cmd> [<arg>...]\n")
	}
	if args[0] == "start" {
		w.say("status: waiting for both good and bad commits\n")
		return 0
	}
	return w.fail(1, "%s", pick(args[0] == "reset", "We are not bisecting.", "You need to start by \"git bisect start\"\n"))
}

func gitNameRev(_ context.Context, w *work, args []string) int {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		id, err := w.Resolve(a)
		if err != nil {
			warn(w.Proc, "Could not get sha1 for %s. Skipping.", clip(a, 300))
			continue
		}
		name := "undefined"
		refs := w.Refs("refs/heads")
		for _, r := range slices.Sorted(maps.Keys(refs)) {
			at := refs[r]
			for i := 0; at != "" && i < 1000; i++ {
				if at == id {
					name = git.Branch(r) + pick(i > 0, "~"+strconv.Itoa(i), "")
					break
				}
				c, err := w.Commit(at)
				if at = ""; err == nil && len(c.Parents) > 0 {
					at = c.Parents[0]
				}
			}
		}
		w.say("%s %s\n", a, name)
	}
	return 0
}

func gitIgnored(_ context.Context, w *work, args []string) int {
	n := 0
	for _, a := range args {
		s, ok := w.path(a)
		if !ok || strings.HasPrefix(a, "-") {
			continue
		}
		l := w.ignore(nil, "")
		for d := s; strings.Contains(d, "/"); {
			d = path.Dir(d)
			l = w.ignore(l, d+"/")
		}
		i, err := w.FS.Stat(w.top + "/" + s)
		hit := l.match(s, err == nil && i.Mode.IsDir())
		for d := path.Dir(s); d != "." && !hit; d = path.Dir(d) {
			hit = l.match(d, true)
		}
		if hit {
			n++
			w.say("%s\n", a)
		}
	}
	return pick(n > 0, 0, 1)
}
