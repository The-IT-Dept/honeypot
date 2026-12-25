package sys

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/world"
)

// What git says is compared with the real one's in test/conformance; these are the things that this machine has.

// The team's own repository has a history that can be read, and what is changed in it stays changed.
func TestTheTeamsRepository(t *testing.T) {
	b := newSeat(t)
	who := world.Staff(b.d.Machine)[1]
	top := "/home/" + who + "/pretrain"
	b.has("cd "+top+"; git log --oneline", "fatal: detected dubious ownership in repository at '"+top+"'\nTo add an exception for this directory, call:\n\n\tgit config --global --add safe.directory "+top+"\n")
	b.user = who
	out := b.run("cd " + top + "; git log --format=%s; git status")
	if log, ok := strings.CutSuffix(out, "\nOn branch main\nYour branch is up to date with 'origin/main'.\n\nnothing to commit, working tree clean\n"); !ok || strings.Count(log, "\n") != 7 {
		t.Errorf("%q", out)
	}
	b.has("cd "+top+"; git show HEAD~2 -- train.py", "Author: "+who+" <"+who+"@"+b.d.Machine.Domain+">", "+import wandb\n", "@@ def main():\n")
	b.has("cd "+top+"; git blame -L 28,28 train.py; git remote -v; ls .git", " 28)     model = ", "/pretrain.git (push)", "HEAD\n", "hooks\n", "index\n", "objects\n")
	b.has("cd "+top+"; echo '* * * * * x' > job; git add job; git commit -m job; git log -1 --stat", "] job\n 1 file changed, 1 insertion(+)\n create mode 100644 job\n", " job | 1 +\n")
	b.has("cd "+top+"; git status; git log --oneline | wc -l", "Your branch is ahead of 'origin/main' by 1 commit.", "\n9\n")
}

// Nobody set a name: git takes the login's and the machine's.
func TestGitKnowsTheMachinesName(t *testing.T) {
	b := newSeat(t)
	b.has("git init -q /tmp/g; cd /tmp/g; echo x > f; git add f; git commit -m one; git log -1 --format='%an %ae'",
		"[master (root-commit) ", "] one\n Committer: root <root@"+b.d.Machine.FQDN()+">\nYour name and email address were configured automatically based\non your username and hostname.",
		"--reset-author\n\n 1 file changed, 1 insertion(+)\n create mode 100644 f\nroot root@"+b.d.Machine.FQDN()+"\n")
}

// What is cloned, pushed and typed as a password is recorded, and the clone is a repository like any other.
func TestGitRemotes(t *testing.T) {
	b := newSeat(t)
	b.has("cd /tmp; git clone -q https://github.com/some/tool.git; cd tool; git log --format='%an: %s'; git status -sb; cat README.md", "some: Initial commit\n## main...origin/main\n# tool\n")
	if x, y := b.run("git ls-remote https://github.com/some/tool.git | cut -f1 | uniq"), b.run("cd /tmp/tool; git rev-parse HEAD"); x != y || len(x) != 41 {
		t.Errorf("the remote has %q, the clone %q", x, y)
	}
	b.console("cd /tmp/tool; echo x > y; git add y; git -c user.email=a@b commit -qm y; git push\nmallory\nhunter2\n", "")
	b.has("cd /tmp/tool; git push https://u:ghp_secret@github.com/u/loot.git main", "Authentication failed")
	b.has("cd /tmp; git clone tool copy; git -C copy log --oneline | wc -l", "Cloning into 'copy'...\ndone.\n2\n")
	var urls []string
	login := false
	for _, e := range b.events(event.Download) {
		urls = append(urls, e.URL)
	}
	for _, e := range b.mem.Events() {
		login = login || e.Kind == event.Login && e.User == "mallory" && e.Password == "hunter2"
	}
	if s := strings.Join(urls, " "); !strings.Contains(s, "some/tool.git") || !strings.Contains(s, "ghp_secret@github.com/u/loot.git") {
		t.Errorf("recorded %q", s)
	}
	if !login {
		t.Error("the password for the remote is not recorded")
	}
}

// Commands that a repository runs for its owner run here too: an alias is a way to hide one.
func TestGitRunsAliases(t *testing.T) {
	b := newSeat(t)
	b.has("git config --global alias.up '!echo deep; id -u'; cd /; git up", "deep\n0\n")
	n := 0
	for _, e := range b.events(event.Command) {
		if strings.Contains(e.Command, "echo deep") {
			n++
		}
	}
	if n == 0 {
		t.Error("what the alias ran is not recorded")
	}
}

// A repository that somebody made to break git ends in an error.
func FuzzGitWords(f *testing.F) {
	f.Add("HEAD~1^{tree}:d/a", "status")
	f.Add("@{1}", "log --graph --all --stat")
	f.Add(":f", "diff HEAD~1")
	for verb := range gitVerbs {
		f.Add("v1^0", verb)
		f.Add("f", verb+" -n --all")
	}
	b := newSeat(f)
	b.run("git init -q /tmp/z; cd /tmp/z; git config user.email a@b; mkdir d; echo a > d/a; echo b > f; git add .; git commit -qm 1; echo c >> f; git commit -qam 2; git tag v1")
	f.Fuzz(func(t *testing.T, rev, cmd string) {
		if strings.ContainsAny(rev+cmd, "\x00") {
			return
		}
		b.t = t
		if out := b.run("cd /tmp/z && git " + quoted(strings.Fields(cmd)) + " " + quoted([]string{rev}) + " 2>&1 </dev/null"); strings.Contains(out, "Segmentation") {
			t.Fatal(out)
		}
	})
}
