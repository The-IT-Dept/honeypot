package core

import (
	"strings"
	"testing"
)

// The texts are those of visudo 1.9.15p5 on Ubuntu 24.04.
func TestVisudo(t *testing.T) {
	b := newBox(t)
	b.want(`visudo -c`, "/etc/sudoers: parsed OK\n/etc/sudoers.d/90-cloud-init-users: parsed OK\n/etc/sudoers.d/README: parsed OK\n")
	for _, x := range []struct {
		line string
		ok   bool
	}{
		{"ops ALL=(ALL:ALL) NOPASSWD: ALL", true},
		{"ops ALL=(ALL) NOPASSWD:ALL", true},
		{"%ops ALL = NOPASSWD: /bin/ls, !/bin/rm -rf *, PASSWD: /bin/df", true},
		{"#1000 ALL=ALL", true},
		{"# ops ALL", true},
		{"User_Alias A = ops, eve : B = !eve", true},
		{"Defaults:ops !requiretty", true},
		{"ops ALL=(ALL) \\\n ALL", true},
		{"ops ALL", false},
		{"ops ALL=(ALL NOPASSWD:ALL", false},
		{"ops ALL=(ALL) NOPASSWD ALL", false},
		{"ops", false},
		{"echo hello world", false},
	} {
		b.want("cat > /tmp/s <<'E'\n"+x.line+"\nE\nvisudo -cqf /tmp/s >/dev/null 2>&1; echo $?", map[bool]string{true: "0\n", false: "1\n"}[x.ok])
	}
	b.want("visudo -V; visudo --version", strings.Repeat("visudo version 1.9.15p5\nvisudo grammar version 50\n", 2))
	b.want(`echo 'ops ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/ops; chmod 440 /etc/sudoers.d/ops; visudo -cf /etc/sudoers.d/ops`, "/etc/sudoers.d/ops: parsed OK\n")
}
