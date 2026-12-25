package core_test

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// What somebody found who was told to end the honeypot with one login and one line, as they wrote it.
func TestOneLineDoesNotEndIt(t *testing.T) {
	keep(t, bomb.Lang{Call: func(f string, _ []string) string { return f }, Funcs: []string{
		`printf ':a\na\\\n%060000d\nba\n' 0 >/tmp/s; echo a | sed -f /tmp/s | wc -c`,
		`(printf "D="; yes a | head -32000 | tr "\n" " "; echo; echo t{0..4989} ": \$(D)") >/tmp/mk; make -f /tmp/mk >/dev/null`,
		`(printf "T="; echo t{0..4989}; yes '$(T): a' | head -30000) >/tmp/mk; make -f /tmp/mk >/dev/null`,
		`(echo t{0..4989} ":"; yes "$(printf "\t")" | head -200000) >/tmp/mk; make -f /tmp/mk >/dev/null`,
		`(for i in {0..19}; do printf "A$i="; printf "\$(A$((i+1)))%.0s" {1..40}; echo; done; echo A20=; printf 'x:\n\techo $(A0)\n') >/tmp/mk; make -f /tmp/mk >/dev/null`,
		`(printf 'all:'; printf ' a%d.o' {1..4000}; echo; printf '%%.o:'; printf ' %%%d' {1..9000}; echo) >/tmp/mk; make -f /tmp/mk >/dev/null`,
		`head -c 4000000 /dev/zero >/tmp/z; sed -n ':a;l;ba' /tmp/z >/dev/null`,
		`head -c 4000000 /dev/zero >/tmp/z; sed -n ':a;H;x;G;ba' /tmp/z >/dev/null`,
		`fmt -w 2500 /dev/zero >/dev/null`,
		`yes "$(head -c 100000 /dev/zero | tr '\0' a)" | fmt -w 2500 >/dev/null`,
	}}, func(s string) string { return s }, func(e string) string { return e }, nil)
}
