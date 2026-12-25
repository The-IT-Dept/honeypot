package shell_test

import "testing"

// Go ends the whole process, past any recover, when a map is read and written at once. These have a shell and what it
// left in the background use the same variables, traps, functions and so on, for the race detector to look at.
func TestForksShareNothing(t *testing.T) {
	for name, src := range map[string]string{
		"traps":       `for s in {1..31} {34..64}; do trap ": $s" $s; done; for k in {1..20}; do { for i in {1..40}; do trap; done >/dev/null; } & for i in {1..200}; do trap - 5; trap : 5; done; done; wait`,
		"arrays":      `declare -A m; for i in {1..300}; do m[$i]=x$i; l[i]=y; done; for k in {1..20}; do { for i in {1..20}; do echo "${m[@]}${l[@]}"; done >/dev/null; } & for i in {1..20}; do declare -u m; m[$i]=z; unset "m[$i]" "l[$i]"; l+=(a b); done; done; wait`,
		"backquotes":  "for i in {1..30}; do eval 'f() { echo `echo a; echo b; echo c`; }'; f & f & f & f; wait; done >/dev/null",
		"braces":      `for i in {1..30}; do eval 'f() { echo {a,b,c}{1,2,3}; }'; f & f & f & f; wait; done >/dev/null`,
		"functions":   `for k in {1..20}; do { for i in {1..20}; do declare -F; alias; done >/dev/null; } & for i in {1..50}; do eval "f$i() { :; }"; alias a$i=b; unset -f f$i; unalias a$i; done; done; wait`,
		"prompts":     `for k in {1..8}; do for i in {1..40}; do echo 'unset HISTSIZE; echo a'; echo '!!:s/a/b/'; echo '^b^c^'; done | bash -i >/dev/null 2>&1 & done; wait`,
		"jobs":        `for k in {1..20}; do x=$(for i in {1..30}; do true & jobs -r; done) & done 2>/dev/null; wait`,
		"history":     `for k in {1..20}; do for i in {1..50}; do HISTSIZE=0; done & for i in {1..50}; do history -a /tmp/h; done & done; wait`,
		"environment": `for k in {1..20}; do leave-asking x; for i in {1..200}; do export A$i=$k; unset A$i; done; done`,
	} {
		t.Run(name, func(t *testing.T) {
			if out, st := newHost(t).run(src + "\necho done"); st != 0 || out != "done\n" {
				t.Errorf("%d, %.300q", st, out)
			}
		})
	}
}
