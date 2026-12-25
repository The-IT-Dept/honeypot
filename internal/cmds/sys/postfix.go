package sys

import (
	"context"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Postfix's own programs, which are there where Postfix is.

func init() {
	for name, run := range map[string]shell.Command{"postfix": postfixCmd, "postconf": postconf, "postqueue": postqueue, "postsuper": postsuper, "sendmail": sendmail, "postmap": postmap, "postalias": postmap} {
		sbin(run, name)
	}
	bin(sendmail, "mailq", "newaliases")
	world.Spare(world.Postfix...)
}

// Deliver puts a message in the mailboxes of the machine's users that it is for. The mail services have those and set it.
var Deliver func(p *shell.Proc, from string, to []string, text string)

// postMaster finds Postfix's master process.
func postMaster(p *shell.Proc) (shell.Process, bool) {
	l := p.Procs.List()
	i := slices.IndexFunc(l, func(x shell.Process) bool { return strings.HasPrefix(x.Args, "/usr/lib/postfix/sbin/master") })
	if i < 0 {
		return shell.Process{}, false
	}
	return l[i], true
}

func postfixCmd(ctx context.Context, p *shell.Proc) int {
	const usage = "Usage: postfix start (or stop, reload, abort, flush, check, status, set-permissions, upgrade-configuration, logrotate)"
	verb := append(slices.Clone(p.Args), "")[0]
	master, up := postMaster(p)
	switch verb {
	case "status":
		if !up {
			warn(p, "postfix/postlog: the Postfix mail system is not running")
			return 1
		}
		warn(p, "postfix/postlog: the Postfix mail system is running: PID: %d", master.PID)
	case "start":
		if up {
			warn(p, "postfix/postlog: fatal: the Postfix mail system is already running")
			return 1
		}
		return p.Exec(ctx, "systemctl", "start", "postfix@-")
	case "stop", "abort":
		if !up {
			warn(p, "postfix/postlog: fatal: the Postfix mail system is not running")
			return 1
		}
		warn(p, "postfix/postfix-script: stopping the Postfix mail system")
		return p.Exec(ctx, "systemctl", "stop", "postfix@-")
	case "reload":
		warn(p, "postfix/postfix-script: refreshing the Postfix mail system")
	case "check", "flush", "set-permissions", "upgrade-configuration", "logrotate":
	default:
		warn(p, "postfix/postlog: fatal: unknown command: '%s'. %s", clip(verb, 200), usage)
		return 1
	}
	return 0
}

// postfixDefaults are the parameters that people ask for and that main.cf does not set.
var postfixDefaults = map[string]string{"mail_version": "3.8.6", "queue_directory": "/var/spool/postfix", "config_directory": "/etc/postfix", "daemon_directory": "/usr/lib/postfix/sbin", "command_directory": "/usr/sbin", "data_directory": "/var/lib/postfix",
	"mail_owner": "postfix", "setgid_group": "postdrop", "mail_spool_directory": "/var/mail", "home_mailbox": "", "relayhost": "", "message_size_limit": "10240000", "myorigin": "$myhostname", "mydomain": "localdomain", "mail_name": "Postfix", "inet_interfaces": "all", "inet_protocols": "all",
	"smtpd_sasl_auth_enable": "no", "smtp_sasl_auth_enable": "no", "smtp_sasl_password_maps": "", "relay_domains": "", "virtual_alias_maps": "$virtual_maps", "virtual_mailbox_domains": "$virtual_mailbox_maps", "mailbox_command": "", "smtpd_recipient_restrictions": "", "smtpd_relay_restrictions": "${{$compatibility_level} <level {1} ? {} : {permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination}}",
	"smtp_tls_security_level": "", "alias_maps": "hash:/etc/aliases, nis:mail.aliases", "mailbox_size_limit": "51200000", "recipient_delimiter": "", "smtpd_banner": "$myhostname ESMTP $mail_name", "maillog_file": "", "transport_maps": "", "always_bcc": "", "sender_bcc_maps": "", "recipient_bcc_maps": ""}

var mainLine = regexp.MustCompile(`(?m)^([a-z][a-z0-9_]*)[ \t]*=[ \t]*(.*(?:\n[ \t]+.*)*)$`)

func postconf(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("n d h e # X P M F f o: c: C: m l a A p x v H t T: b", p.Args)
	if bad != "" {
		warn(p, "postconf: fatal: usage: postconf [-bnopTxv] [-c config_dir] [-e name=value...] [name...]")
		return 1
	}
	b, _ := p.FS.ReadFile("/etc/postfix/main.cf")
	text := clip(string(b), 256<<10)
	set := map[string]string{}
	for _, m := range mainLine.FindAllStringSubmatch(text, 2000) {
		set[m[1]] = strings.Join(strings.Fields(m[2]), " ")
	}
	if o.has("e") || len(o.args) > 0 && strings.Contains(o.args[0], "=") { // as an attacker makes it a relay
		if !root(p) {
			warn(p, "postconf: fatal: open /etc/postfix/main.cf.tmp: Permission denied")
			return 1
		}
		for _, a := range o.args {
			k, v, _ := strings.Cut(a, "=")
			line := strings.TrimSpace(k) + " = " + strings.TrimSpace(v)
			at := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(strings.TrimSpace(k)) + `[ \t]*=.*$`)
			if at.MatchString(text) {
				text = at.ReplaceAllLiteralString(text, line)
			} else {
				text = strings.TrimRight(text, "\n") + "\n" + line + "\n"
			}
		}
		_ = p.FS.WriteFile("/etc/postfix/main.cf", []byte(text), 0o644)
		return 0
	}
	names := o.args
	all := map[string]string{}
	if !o.has("n") {
		for k, v := range postfixDefaults {
			all[k] = v
		}
	}
	if !o.has("d") {
		for k, v := range set {
			all[k] = v
		}
	}
	if len(names) == 0 {
		for k := range all {
			names = append(names, k)
		}
		slices.Sort(names)
	}
	for _, n := range names {
		v, ok := all[n]
		if !ok {
			if !o.has("n") {
				warn(p, "postconf: warning: %s: unknown parameter", clip(n, 200))
			}
			continue
		}
		say(p, "%s%s\n", pick(o.has("h"), "", n+" ="+pick(v == "", "", " ")), v)
	}
	return 0
}

// mailQueue is what mailq says: nothing waits, since everything is for somebody here or was never taken.
func mailQueue(p *shell.Proc) int {
	if _, up := postMaster(p); !up {
		warn(p, "postqueue: warning: Mail system is down -- accessing queue directly (Connect to the Postfix showq service: Connection refused)")
	}
	put(p, "Mail queue is empty\n")
	return 0
}

func postqueue(_ context.Context, p *shell.Proc) int {
	switch append(slices.Clone(p.Args), "")[0] {
	case "-p":
		return mailQueue(p)
	case "-f", "-j", "-s", "-i":
		if _, up := postMaster(p); !up {
			warn(p, "postqueue: fatal: Cannot flush mail queue - mail system is down")
			return 69
		}
		return 0
	}
	warn(p, "postqueue: fatal: usage: postqueue -f | postqueue -i queueid | postqueue -j | postqueue -p | postqueue -s site")
	return 64
}

func postsuper(_ context.Context, p *shell.Proc) int {
	if !root(p) {
		warn(p, "postsuper: fatal: use of this command is reserved for the superuser")
		return 1
	}
	return 0
}

func postmap(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("b f F h i m n N o p r s u U v w c: d: q:", p.Args)
	if bad != "" || len(o.args) == 0 {
		warn(p, "%s: fatal: usage: %[1]s "+pick(self(p) == "postmap", "[-bfFhimnNoprsuUvw]", "[-Nfinoprsuvw]")+" [-c config_dir] [-d key] [-q key] [map_type:]file...", self(p))
		return 1
	}
	for _, a := range o.args {
		f := a[strings.IndexByte(a, ':')+1:]
		b, err := p.FS.ReadFile(p.Path(f))
		if err != nil {
			warn(p, "%s: fatal: open %s: No such file or directory", self(p), clip(f, 300))
			return 1
		}
		_ = p.FS.WriteSized(p.Path(f)+".db", b[:min(len(b), 4096)], 12288, 0, 0o644)
	}
	return 0
}

func sendmail(_ context.Context, p *shell.Proc) int {
	switch self(p) {
	case "mailq":
		return mailQueue(p)
	case "newaliases":
		return 0
	}
	o, bad := getopt("+A: B: b: C: F: f: G h: I i L: m N: n O: o: p: q r: R: t U v V: X: E", p.Args)
	mode := o.get("b", "")
	switch {
	case bad != "":
		warn(p, "sendmail: fatal: usage: sendmail [options]")
		return 64
	case mode == "p":
		return mailQueue(p)
	case mode == "i" || o.has("q", "I"):
		return 0
	case len(o.args) == 0 && !o.has("t"):
		warn(p, "sendmail: fatal: %s(%d): Recipient addresses must be specified on the command line or via the -t option", p.User.Name, p.User.UID)
		return 64
	}
	var text strings.Builder
	for text.Len() < 4<<20 {
		l, err := p.ReadLine()
		if l == "." && !o.has("i") && o.get("o", "") != "i" {
			break
		}
		if err == nil || l != "" {
			text.WriteString(l + "\r\n")
		}
		if err != nil {
			if err != io.EOF { //nolint:errorlint // what ReadLine returns
				return 130
			}
			break
		}
	}
	to := slices.Clone(o.args)
	msg := text.String()
	head, _, _ := strings.Cut(msg, "\r\n\r\n")
	if o.has("t") {
		for l := range strings.SplitSeq(head, "\r\n") {
			if k, v, ok := strings.Cut(l, ":"); ok && slices.Contains([]string{"to", "cc", "bcc"}, strings.ToLower(k)) {
				for a := range strings.SplitSeq(v, ",") {
					to = append(to, strings.Trim(a[strings.IndexByte(a, '<')+1:], " <>"))
				}
			}
		}
	}
	if !strings.Contains(head, ":") {
		msg = "\r\n" + msg
	}
	from := o.get("f", o.get("r", p.User.Name+"@"+p.Deps.Machine.FQDN()))
	sum := ""
	if p.Deps.Quarantine != nil {
		sum, _ = p.Deps.Quarantine.Put([]byte(msg))
	}
	record(p, event.Event{Kind: Connect, Host: clip(strings.Join(to, " "), 256), SHA256: sum, Size: int64(len(msg)), Command: clip(typed(p), 4096), Data: map[string]any{"tool": "sendmail", "from": clip(from, 320), "to": clip(strings.Join(to, " "), 2000), "message": clip(msg, 4096)}})
	if Deliver != nil {
		Deliver(p, clip(from, 320), to[:min(len(to), 100)], msg)
	}
	return 0
}
