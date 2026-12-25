package world_test

import (
	"fmt"
	"testing"
)

// TestStandardFiles compares names, owners and modes with those of an Ubuntu 24.04 that has cron.
func TestStandardFiles(t *testing.T) {
	f := view(t, machine("standard", "DGX B200"))
	groups := map[int]string{0: "root", 8: "mail", 42: "shadow", 997: "crontab"}
	for name, want := range map[string]string{
		"/etc/init.d/cron": "-rwxr-xr-x root", "/etc/init.d/procps": "-rwxr-xr-x root", "/etc/rc0.d": "drwxr-xr-x root", "/etc/rcS.d/S01procps": "Lrwxrwxrwx root", "/etc/rc2.d/S01cron": "Lrwxrwxrwx root",
		"/etc/cron.hourly/.placeholder": "-rw-r--r-- root", "/etc/cron.yearly/.placeholder": "-rw-r--r-- root", "/etc/pam.d/common-auth": "-rw-r--r-- root", "/etc/pam.d/sshd": "-rw-r--r-- root", "/etc/login.defs": "-rw-r--r-- root",
		"/etc/gshadow": "-rw-r----- shadow", "/etc/shadow-": "-rw-r----- shadow", "/var/mail": "dgrwxrwxr-x mail", "/var/spool/mail": "Lrwxrwxrwx root", "/var/spool/cron/crontabs": "dtrwx-wx--- crontab",
	} {
		i, err := f.Lstat(name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := fmt.Sprint(i.Mode, " ", groups[i.GID]); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	if b, _ := f.ReadFile("/etc/cron.daily/.placeholder"); len(b) != 102 {
		t.Errorf("a placeholder of %d bytes", len(b))
	}
}
