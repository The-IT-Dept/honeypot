package world

import (
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// What every Ubuntu has under /etc for starting services, running jobs and letting people in. People who want to come
// back look for these first, and copy or change them. The directives are Ubuntu's; the explanations are ours.

// scripts are in /etc/init.d, with what their headers say of them.
var scripts = [][2]string{{"apparmor", "AppArmor initialization"}, {"cron", "Regular background program processing daemon"}, {"dbus", "D-Bus systemwide message bus"}, {"docker", "Create lightweight, portable, self-sufficient containers."},
	{"irqbalance", "daemon to balance interrupts for SMP systems"}, {"kmod", "Load the modules listed in /etc/modules."}, {"mosquitto", "mosquitto MQTT message broker"}, //nolint:misspell // the broker
	{"munge", "starts the MUNGE daemon"}, {"procps", "Configure kernel parameters at boottime"}, {"rpcbind", "RPC portmapper replacement"}, {"slurmd", "slurm daemon management"}, {"ssh", "OpenBSD Secure Shell server"},
	{"sysstat", "Start/stop sysstat's sadc"}, {"udev", "Start systemd-udevd, populate /dev and load drivers."}, {"ufw", "start firewall"}}

// early are the scripts that rcS.d links.
var early = map[string]bool{"apparmor": true, "kmod": true, "procps": true, "udev": true, "ufw": true}

const initScript = `#!/bin/sh
### BEGIN INIT INFO
# Provides:          %[1]s
# Required-Start:    $remote_fs $syslog
# Required-Stop:     $remote_fs $syslog
# Default-Start:     %[3]s
# Default-Stop:
# Short-Description: %[2]s
### END INIT INFO

NAME=%[1]s

case "$1" in
  start)                act=Starting ;;
  stop)                 act=Stopping ;;
  restart|force-reload) act=Restarting ;;
  reload)               act=Reloading ;;
  status)               exec systemctl status "$NAME.service" ;;
  *)
    echo "Usage: /etc/init.d/$NAME {start|stop|status|restart|reload|force-reload}" >&2
    exit 2
    ;;
esac
printf '%%s %%s (via systemctl): %%s.service' "$act" "$NAME" "$NAME"
systemctl "$1" "$NAME.service"
st=$?
[ $st -eq 0 ] && echo . || echo ' failed!'
exit $st
`

// pamFiles are the services in /etc/pam.d.
var pamFiles = map[string]string{
	"common-auth":                   "auth\t[success=1 default=ignore]\tpam_unix.so nullok\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\nauth\toptional\t\t\tpam_cap.so \n",
	"common-account":                "account\t[success=1 new_authtok_reqd=done default=ignore]\tpam_unix.so \naccount\trequisite\t\t\tpam_deny.so\naccount\trequired\t\t\tpam_permit.so\n",
	"common-password":               "password\t[success=1 default=ignore]\tpam_unix.so obscure yescrypt\npassword\trequisite\t\t\tpam_deny.so\npassword\trequired\t\t\tpam_permit.so\n",
	"common-session":                "session\t[default=1]\t\t\tpam_permit.so\nsession\trequisite\t\t\tpam_deny.so\nsession\trequired\t\t\tpam_permit.so\nsession optional\t\t\tpam_umask.so\nsession\trequired\tpam_unix.so \nsession\toptional\tpam_systemd.so \n",
	"common-session-noninteractive": "session\t[default=1]\t\t\tpam_permit.so\nsession\trequisite\t\t\tpam_deny.so\nsession\trequired\t\t\tpam_permit.so\nsession optional\t\t\tpam_umask.so\nsession\trequired\tpam_unix.so \n",
	"chfn":                          "auth\t\tsufficient\tpam_rootok.so\n@include common-auth\n@include common-account\n@include common-session\n",
	"chsh":                          "auth       required   pam_shells.so\nauth\t\tsufficient\tpam_rootok.so\n@include common-auth\n@include common-account\n@include common-session\n",
	"chpasswd":                      "@include common-password\n",
	"newusers":                      "@include common-password\n",
	"passwd":                        "@include common-password\n",
	"cron":                          "@include common-auth\nsession    required     pam_loginuid.so\nsession       required   pam_env.so\nsession       required   pam_env.so envfile=/etc/default/locale\n@include common-account\n@include common-session-noninteractive \nsession    required   pam_limits.so\n",
	"login": "auth       optional   pam_faildelay.so  delay=3000000\nauth       requisite  pam_nologin.so\nsession [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so close\nsession    required     pam_loginuid.so\nsession    optional   pam_motd.so motd=/run/motd.dynamic\nsession    optional   pam_motd.so noupdate\n" +
		"session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so open\nsession       required   pam_env.so readenv=1\nsession       required   pam_env.so readenv=1 envfile=/etc/default/locale\n@include common-auth\nauth       optional   pam_group.so\nsession    required   pam_limits.so\nsession    optional   pam_lastlog.so\n" +
		"session    optional   pam_mail.so standard\nsession    optional   pam_keyinit.so force revoke\n@include common-account\n@include common-session\n@include common-password\n",
	"other":     "@include common-auth\n@include common-account\n@include common-password\n@include common-session\n",
	"runuser":   "auth\t\tsufficient\tpam_rootok.so\nsession\t\toptional\tpam_keyinit.so revoke\nsession\t\trequired\tpam_limits.so\nsession\t\trequired\tpam_unix.so\n",
	"runuser-l": "auth\t\tinclude\t\trunuser\nsession\t\toptional\tpam_keyinit.so force revoke\n-session\toptional\tpam_systemd.so\nsession\t\tinclude\t\trunuser\n",
	"sshd": "@include common-auth\naccount    required     pam_nologin.so\n@include common-account\nsession [success=ok ignore=ignore module_unknown=ignore default=bad]        pam_selinux.so close\nsession    required     pam_loginuid.so\nsession    optional     pam_keyinit.so force revoke\n@include common-session\n" +
		"session    optional     pam_motd.so  motd=/run/motd.dynamic\nsession    optional     pam_motd.so noupdate\nsession    optional     pam_mail.so standard noenv\nsession    required     pam_limits.so\nsession    required     pam_env.so\nsession    required     pam_env.so envfile=/etc/default/locale\n" +
		"session [success=ok ignore=ignore module_unknown=ignore default=bad]        pam_selinux.so open\n@include common-password\n",
	"su":     "auth       sufficient pam_rootok.so\nsession       required   pam_env.so readenv=1\nsession       required   pam_env.so readenv=1 envfile=/etc/default/locale\nsession    optional   pam_mail.so nopen\nsession    required   pam_limits.so\n@include common-auth\n@include common-account\n@include common-session\n",
	"su-l":   "auth\t\tinclude\t\tsu\naccount\t\tinclude\t\tsu\npassword\tinclude\t\tsu\nsession\t\toptional\tpam_keyinit.so force revoke\nsession\t\tinclude\t\tsu\n",
	"sudo":   "#%PAM-1.0\n\nsession    required   pam_limits.so\nsession    required   pam_env.so readenv=1 user_readenv=0\nsession    required   pam_env.so readenv=1 envfile=/etc/default/locale user_readenv=0\n@include common-auth\n@include common-account\n@include common-session-noninteractive\n",
	"sudo-i": "#%PAM-1.0\n\nsession    required   pam_limits.so\nsession    required   pam_env.so readenv=1 user_readenv=0\nsession    required   pam_env.so readenv=1 envfile=/etc/default/locale user_readenv=0\n@include common-auth\n@include common-account\n@include common-session\n",
}

const loginDefs = `#
# /etc/login.defs - Configuration control definitions for the login package.
#
# Much of what used to be here is up to PAM. These are what is left.
#

# Where mail is, and what is logged of logins.
MAIL_DIR        /var/mail
FAILLOG_ENAB		yes
LOG_UNKFAIL_ENAB	no
LOG_OK_LOGINS		no
SYSLOG_SU_ENAB		yes
SYSLOG_SG_ENAB		yes
FTMP_FILE	/var/log/btmp
SU_NAME		su
HUSHLOGIN_FILE	.hushlogin

# The first PATH of root and of everybody else.
ENV_SUPATH	PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV_PATH	PATH=/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games

# Terminals.
TTYGROUP	tty
TTYPERM		0600
ERASECHAR	0177
KILLCHAR	025

# The permissions of new files and homes.
UMASK		022
HOME_MODE	0750

# How long a password lasts, in days.
PASS_MAX_DAYS	99999
PASS_MIN_DAYS	0
PASS_WARN_AGE	7

# The numbers that useradd and groupadd give out.
UID_MIN			 1000
UID_MAX			60000
#SYS_UID_MIN		  100
#SYS_UID_MAX		  999
SUB_UID_MIN		   100000
SUB_UID_MAX		600100000
SUB_UID_COUNT		    65536
GID_MIN			 1000
GID_MAX			60000
#SYS_GID_MIN		  100
#SYS_GID_MAX		  999
SUB_GID_MIN		   100000
SUB_GID_MAX		600100000
SUB_GID_COUNT		    65536

# login(1).
LOGIN_RETRIES		5
LOGIN_TIMEOUT		60
CHFN_RESTRICT		rwh
DEFAULT_HOME	yes

USERGROUPS_ENAB yes
ENCRYPT_METHOD SHA512
NONEXISTENT	/nonexistent
`

// debian adds them. group and shadow are the files of that name.
func (b *builder) debian(group, shadow string) {
	t, at := b.t, b.m.Installed
	packed := func(y int, m time.Month, d, h, min, s int) time.Time {
		return time.Date(y, m, d, h, min, s, 0, time.UTC)
	}
	base := packed(2024, 3, 31, 0, 6, 27)

	for _, l := range "0123456S" {
		t.Dir("/etc/rc"+string(l)+".d", 0o755, at)
	}
	for _, x := range scripts {
		levels := "2 3 4 5"
		if early[x[0]] {
			levels = "S"
		}
		when := packed(2024, 2, 27, 2, 22, 50).Add(time.Duration(len(x[1])*97+len(x[0])*13) * time.Hour)
		t.File("/etc/init.d/"+x[0], 0o755, when, fmt.Sprintf(initScript, x[0], x[1], levels))
		for l := range strings.FieldsSeq(levels) {
			t.Link("/etc/rc"+l+".d/S01"+x[0], "../init.d/"+x[0], at)
		}
		if levels != "S" && x[0] != "cron" && x[0] != "dbus" && x[0] != "ssh" {
			for _, l := range "016" {
				t.Link("/etc/rc"+string(l)+".d/K01"+x[0], "../init.d/"+x[0], at)
			}
		}
	}

	for _, d := range []string{"d", "hourly", "daily", "weekly", "monthly", "yearly"} {
		t.File("/etc/cron."+d+"/.placeholder", 0o644, base, "# DO NOT EDIT OR REMOVE\n# This file is a simple placeholder to keep dpkg from removing this directory\n")
	}
	t.File("/etc/cron.weekly/man-db", 0o755, packed(2024, 4, 8, 16, 20, 5), "#!/bin/sh\n\nset -e\n\n[ -d /run/systemd/system ] && exit 0\n[ -x /usr/bin/mandb ] && mandb --quiet || true\nexit 0\n")

	for _, name := range slices.Sorted(maps.Keys(pamFiles)) { // in order: the first gives the directory its date
		s := pamFiles[name]
		when := packed(2024, 2, 22, 12, 30, 23)
		if strings.HasPrefix(name, "common-") {
			when = at
		} else if !strings.HasPrefix(s, "#") {
			s = "#\n# The PAM configuration file for `" + name + "'\n#\n\n" + s
		}
		if strings.HasPrefix(name, "common-") {
			s = "#\n# /etc/pam.d/" + name + " - settings common to all services\n#\n# Managed by pam-auth-update(8).\n\n" + s + "# end of pam-auth-update config\n"
		}
		t.File("/etc/pam.d/"+name, 0o644, when, s)
	}
	t.File("/etc/pam.conf", 0o644, packed(2022, 10, 13, 17, 41, 58), "# ---------------------------------------------------------------------------#\n# /etc/pam.conf\n# Ignored while there is an /etc/pam.d/ directory. See pam.d(5).\n# ---------------------------------------------------------------------------#\n")
	t.File("/etc/login.defs", 0o644, packed(2024, 2, 22, 12, 30, 23), loginDefs)

	var gs strings.Builder
	for l := range strings.Lines(group) {
		if g := strings.Split(strings.TrimSpace(l), ":"); len(g) == 4 {
			pw := "*"
			if n := len(g[2]); g[2] != "100" && (n > 2 && g[2] != "65534") {
				pw = "!"
			}
			fmt.Fprintf(&gs, "%s:%s::%s\n", g[0], pw, g[3])
		}
	}
	for _, f := range []string{"/etc/gshadow", "/etc/gshadow-"} {
		t.Add(f, &vfs.Node{Mode: 0o640, GID: 42, MTime: at, Data: []byte(gs.String())})
	}
	t.Add("/etc/shadow-", &vfs.Node{Mode: 0o640, GID: 42, MTime: at, Data: []byte(shadow)})
	t.Add("/var/mail", &vfs.Node{Mode: fs.ModeDir | fs.ModeSetgid | 0o775, GID: 8, MTime: at})
	t.Link("/var/spool/mail", "../mail", at)
}
