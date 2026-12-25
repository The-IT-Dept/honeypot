package sys_test

import (
	"context"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// A repository of files as large as they may be: many versions of them, lines without anything in them, and names and
// messages of megabytes. Each command reads all of it, 1500 times.
func TestGitKeepsLittle(t *testing.T) {
	run := typed(t)
	run(t.Context(), `git init -q big; cd big; git config user.name a; git config user.email a@b; yes '' | head -c 6000000 > e; head -c 6000000 /dev/zero | tr '\0' a > w; seq 200000 > n; git add .; git commit -qm one
seq 200000 -1 1 > n; (echo x; cat e) > f; mv f e; (echo b; cat w) > f; mv f w; git add .; git commit -qF ../k; for i in 1 2 3 4 5 6 7 8; do (echo $i; cat ../w) > w; git add w; git commit -qm $i; git tag t$i; git branch b$i; done
d=$(head -c 900000 /dev/zero | tr '\0' d); leaf=$(for i in $(seq 5000); do printf '100644 f%d\0aaaaaaaaaaaaaaaaaaaa' $i; done | git hash-object -t tree -w --stdin)
(echo -n "40000 $d"; printf '\0'; printf "$(echo $leaf | sed 's/../\\x&/g')") > ../tree; git hash-object -t tree -w ../tree > ../treeid; echo y >> n`)
	l := bomb.Lang{
		Call: func(f string, _ []string) string { return "git " + f },
		Run:  func(ctx context.Context, src string) { run(ctx, "cd big; "+src) },
		Funcs: []string{`log -p`, `log --stat`, `log --graph -p`, `log --graph --oneline --all`, `log --format=%B%B%B%B%B%B%B%B`, `log --format="$(printf '%%H%.0s' {1..50000})"`, `log --numstat`, `log --name-status`, `show`, `show HEAD~8`, `show HEAD:w`, `show HEAD:w HEAD:w HEAD:w HEAD~1:w`, `diff`, `diff HEAD~9`, `diff HEAD~9 --stat`, `diff --word-diff HEAD~9`, `diff -U9999999 HEAD~9`, `diff --cached HEAD~9`, `diff HEAD~9 --name-only`, `diff-tree -p HEAD`, `status`, `status --porcelain`,
			`blame n`, `blame e`, `blame w`, `annotate n`, `grep a`, `grep -n 1`, `ls-tree -r HEAD`, `ls-tree -r $(cat ../treeid)`, `ls-tree $(cat ../treeid)`, `cat-file -p $(cat ../treeid)`, `diff HEAD $(cat ../treeid)`, `archive HEAD`, `archive $(cat ../treeid)`, `ls-files -s`, `cat-file -p HEAD:w`, `cat-file blob HEAD:w`, `cat-file -t HEAD`, `cat-file --batch-all-objects --batch`, `cat-file --batch-check --batch-all-objects`, `rev-list --all`, `rev-list --objects --all`, `rev-parse HEAD~3`, `format-patch --stdout HEAD~9`, `format-patch HEAD~9 -o /tmp/patches`,
			`stash`, `stash; git stash pop`, `checkout b1; git checkout main`, `checkout b1; git checkout master`, `reset --hard HEAD~2`, `merge b1`, `rebase b1`, `cherry-pick b2`, `revert --no-edit HEAD`, `commit -qam x`, `commit -qF w`, `add .`, `hash-object w e n`, `hash-object -w w`, `gc`, `fsck`, `count-objects -v`, `reflog`, `shortlog`, `describe --all`, `branch -a`, `tag -l`, `for-each-ref`, `show-ref`, `pack-refs --all`, `apply ../w`, `am ../w`, `clone . ../c$i`, `clean -n`, `config "a.b$i" "$(cat ../k)"`, `config -l`, `bundle create ../b HEAD`, `bisect start`, `worktree list`, `notes add -F ../k`, `rm --cached w; git add w`, `mv w v; git mv v w`},
	}
	l.Keep(t, func(e string) string { return "i=0; while ((i++<1500)); do " + e + " >/dev/null 2>&1; done" }, nil)
}
