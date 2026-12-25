package sys

import (
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// comes runs line until it prints want.
func (b *seat) comes(line, want string) {
	b.t.Helper()
	s := ""
	for end := time.Now().Add(raced.Limit(6 * time.Second)); time.Now().Before(end); time.Sleep(30 * time.Millisecond) {
		if s = b.run(line); strings.Contains(s, want) {
			return
		}
	}
	b.t.Errorf("%s: %q never came in\n%s", line, want, clip(s, 2000))
}

func (b *seat) unit(name, body string) {
	b.t.Helper()
	b.run("cat > /etc/systemd/system/" + name + " <<'E'\n" + body + "\nE\nsystemctl daemon-reload")
}

var stamps = regexp.MustCompile(`(since|Trigger:) [^;]+; \S+( \d+\w+)? (ago|left)|\d+ms|\b\d{2,}\b|^\S+ \d+ [\d:]+ \S+`)

// The texts are those of systemd 255 in the reference.
func TestAUnitWithNothingToRun(t *testing.T) {
	b := newSeat(t)
	b.unit("bot.service", "[Unit]\nDescription=bot\n[Service]\nExecStart=/etc/data/kinsing\nRestart=always\nRestartSec=30\n[Install]\nWantedBy=multi-user.target")
	if s, st := b.in(nil, 10*time.Second, "systemctl enable --now bot"); st != 0 || s != "Created symlink /etc/systemd/system/multi-user.target.wants/bot.service → /etc/systemd/system/bot.service.\n" {
		t.Errorf("%d %q", st, s)
	}
	s, st := b.in(nil, 10*time.Second, "systemctl status bot")
	head, log, _ := strings.Cut(stamps.ReplaceAllString(s, "N"), "\n\n")
	if want := "● bot.service - bot\n     Loaded: loaded (/etc/systemd/system/bot.service; enabled; preset: enabled)\n     Active: activating (auto-restart) (Result: exit-code) N\n" +
		"    Process: N ExecStart=/etc/data/kinsing (code=exited, status=N/EXEC)\n   Main PID: N (code=exited, status=N/EXEC)\n        CPU: N"; st != 3 || head != want {
		t.Errorf("%d\n%s\nnot\n%s", st, head, want)
	}
	for _, w := range []string{"Started bot.service - bot.\n", "bot.service: Main process exited, code=exited, status=N/EXEC\n", "bot.service: Failed with result 'exit-code'.\n"} {
		if !strings.Contains(log, w) {
			t.Errorf("no %q in\n%s", w, log)
		}
	}
	b.has("systemctl is-active bot; systemctl is-failed bot", "activating\nactivating\n")

	b.unit("x.service", "[Service]\nExecStart=/opt/none")
	b.has("systemctl start x; systemctl status x", "× x.service\n", "; static)\n", "Active: failed (Result: exit-code)", "   Duration: ")
	b.has("systemctl --failed", "● x.service loaded failed failed x.service")
	b.has("systemctl is-enabled x; systemctl enable x 2>&1 | head -1", "static\n", "The unit files have no installation config")
	b.unit("fork.service", "[Service]\nType=forking\nExecStart=/opt/none")
	if s, st := b.in(nil, 10*time.Second, "systemctl start fork"); st != 1 || s != "Job for fork.service failed because the control process exited with error code.\nSee \"systemctl status fork.service\" and \"journalctl -xeu fork.service\" for details.\n" {
		t.Errorf("%d %q", st, s)
	}
	b.unit("rel.service", "[Service]\nExecStart=./x y")
	b.has("systemctl start rel; journalctl -u rel | cat", "Failed to start rel.service: Unit rel.service has a bad unit file setting.\nSee system logs and 'systemctl status rel.service' for details.",
		"rel.service:2: Neither a valid executable name nor an absolute path: ./x")
	b.unit("loop.service", "[Service]\nExecStart=/opt/none\nRestart=always")
	b.run("systemctl start loop")
	b.comes("journalctl -u loop | cat; systemctl is-active loop", "restart counter is at 5.")
	b.comes("journalctl -u loop | cat; systemctl is-active loop", "Start request repeated too quickly.")
	b.has("systemctl is-active loop", "failed\n")
}

func TestAUnitRuns(t *testing.T) {
	b := newSeat(t)
	b.run("mkdir -p /opt/m; printf '#!/bin/bash\\necho up as $1 $K\\nsleep 0.5\\necho \"$2\" > /opt/m/came\\nsleep 500\\n' > /opt/m/run.sh; chmod +x /opt/m/run.sh")
	b.unit("m.service", "[Unit]\nDescription=M\n[Service]\nEnvironment=\"K=a b\" J=c\nExecStart=/opt/m/run.sh $J \"${K} 'x' \\\n  %n\"\nRestart=always\n[Install]\nWantedBy=multi-user.target")
	b.has("systemctl enable --now m; systemctl status m", "Active: active (running) since", "/bin/bash /opt/m/run.sh c a b", ": up as c a b\n")
	b.comes("cat /opt/m/came", "a b 'x'")
	b.comes("cat /opt/m/came", "m.service\n")
	old := first(t, `(\d+)`, b.run("systemctl show -p MainPID --value m"))
	b.has("ps -o ppid= -p "+old, "1\n")
	b.run("kill -9 " + old)
	b.comes("journalctl -u m | cat; systemctl is-active m", "Scheduled restart job, restart counter is at 1.")
	b.has("journalctl -u m | cat; systemctl is-active m", "code=killed, status=9/KILL", "\nactive\n")
	if now := first(t, `(\d+)`, b.run("systemctl show -p MainPID --value m")); now == old || now == "0" {
		t.Errorf("the main process was %s and is %s", old, now)
	}
	b.has("systemctl stop m; systemctl is-active m; journalctl -u m | tail -1", "inactive\n", "Stopped m.service - M.")
	if s := b.run("ps ax"); strings.Contains(s, "run.sh") {
		t.Errorf("it still runs:\n%s", s)
	}
	if l := b.events(Service); !slices.ContainsFunc(l, func(e event.Event) bool {
		return e.Data["action"] == "run" && strings.HasPrefix(e.Command, "/opt/m/run.sh")
	}) {
		t.Errorf("%v", l)
	}
}

func TestKindsOfUnit(t *testing.T) {
	b := newSeat(t)
	b.run("printf '#!/bin/sh\\n### BEGIN INIT INFO\\n# Short-Description: xor\\n### END INIT INFO\\n[ \"$1\" = start ] && { nohup sleep 600 >/dev/null 2>&1 & date > /opt/xor; }\\n' > /etc/init.d/xor; chmod +x /etc/init.d/xor")
	b.has("service xor start; ls /opt/xor; systemctl status xor", "/opt/xor\n", "● xor.service - LSB: xor\n     Loaded: loaded (/etc/init.d/xor; generated)\n     Active: active (running)", "       Docs: man:systemd-sysv-generator(8)\n", "ExecStart=/etc/init.d/xor start (code=exited, status=0/SUCCESS)\n")
	b.comes("systemctl status xor", "sleep 600\n") // it is a shell for a moment
	b.has("update-rc.d xor defaults; ls -l /etc/rc3.d /etc/rc0.d", "S01xor -> ../init.d/xor", "K01xor -> ../init.d/xor")
	b.has("update-rc.d nosuch defaults", "update-rc.d: error: unable to read /etc/init.d/nosuch\n")
	b.has("service nosuch start; service nosuch", "Failed to start nosuch.service: Unit nosuch.service not found.\n", "nosuch: unrecognized service\n")

	b.unit("one.service", "[Unit]\nDescription=One\n[Service]\nType=oneshot\nExecStart=/bin/sh -c 'echo $$PPID; echo hi'\nExecStart=/usr/bin/touch /opt/one")
	b.has("systemctl start one; ls /opt/one; systemctl status one", "/opt/one\n", "○ one.service - One\n", "Active: inactive (dead)", "]: 1\n", "]: hi\n", "one.service: Deactivated successfully.\n", "Finished one.service - One.\n")
	b.unit("tick.service", "[Service]\nExecStart=/usr/bin/touch /opt/tick")
	b.unit("tick.timer", "[Timer]\nOnActiveSec=1\nOnUnitActiveSec=5min\n[Install]\nWantedBy=timers.target")
	b.has("systemctl enable --now tick.timer; systemctl status tick.timer", "timers.target.wants/tick.timer → /etc/systemd/system/tick.timer", "● tick.timer\n", "active (waiting)", "Triggers: ● tick.service")
	b.comes("ls /opt/tick", "/opt/tick\n")
	b.has("systemctl start nope.service", "Unit nope.service not found")
	b.unit("who.service", "[Service]\nUser=nosuch\nExecStart=/bin/true")
	b.has("systemctl start who; systemctl status who", "status=217/USER")
}

// The kind of bot that most intruders leave: a unit that feeds perl a program, which goes into the background.
func TestADaemonAsAUnit(t *testing.T) {
	b := newSeat(t)
	b.run(`cat > /opt/bot.pl <<'E'
use IO::Socket;
$SIG{$_} = 'IGNORE' for qw(INT HUP TERM CHLD);
$0 = "kmond9" . "\0";
my $pid = fork; exit if $pid;
my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => 22) or die;
while (1) { select undef, undef, undef, 0.5 }
E`)
	b.unit("ed.service", "[Unit]\nDescription=Ed\n[Service]\nType=forking\nGuessMainPID=yes\nExecStart=/bin/sh -c 'cat /opt/bot.pl | /usr/bin/perl -'\nRestart=always\nRestartSec=2\nKillMode=control-group\nKillSignal=SIGKILL")
	b.has("systemctl start ed; systemctl status ed", "Active: active (running) since", "ExecStart=/bin/sh -c 'cat /opt/bot.pl | /usr/bin/perl -' (code=exited, status=0/SUCCESS)", "(kmond9)")
	pid := first(t, `(\d+)`, b.run("systemctl show -p MainPID --value ed"))
	b.has("ps -o ppid= -o args= -p "+pid+"; pgrep -x kmond9; ps aux | grep '[k]mond9'", "1 kmond9\n", "\n"+pid+"\n", "?")
	b.comes("ss -tnp", "(\"kmond9\",pid="+pid+",")
	b.has("kill "+pid+"; sleep 0.3; kill -0 "+pid+" && echo there", "there\n")
	time.Sleep(2500 * time.Millisecond)
	b.has("journalctl -u ed | cat; pgrep -c kmond9", "Started ed.service - Ed.\n", "\n1\n") // it runs, so nothing starts it again
	b.has("kill -9 "+pid+"; sleep 0.3; systemctl is-active ed; pgrep kmond9 || echo none; journalctl -u ed | cat", "activating\nnone\n", "ed.service: Main process exited, code=killed, status=9/KILL\n", "ed.service: Failed with result 'signal'.\n")
	b.comes("journalctl -u ed | cat; systemctl is-active ed", "Scheduled restart job, restart counter is at 1.")
	b.comes("systemctl is-active ed", "active\n")
	if now := first(t, `(\d+)`, b.run("pgrep kmond9")); now == pid {
		t.Errorf("%s is still there", now)
	}
	b.has("systemctl stop ed; pgrep kmond9 || echo none; systemctl is-active ed", "none\ninactive\n")
}

// What went into the background after it had opened its sockets still has them, and signals reach its handlers however
// they are sent.
func TestADaemonKeepsItsSockets(t *testing.T) {
	b := newSeat(t)
	b.run(`cat > /opt/door.pl <<'E'
use IO::Socket; my $l = IO::Socket::INET->new(LocalPort => 31337, Listen => 5) or die; my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => 31337) or die; my $a = $l->accept;
$0 = "kdoor9"; exit if fork; exit if fork; $SIG{TERM} = sub { open F, ">/tmp/told"; print F "bye\n"; exit }; $SIG{HUP} = 'IGNORE'; sleep 5 while 1;
E`)
	b.run("perl /opt/door.pl; sleep 0.2")
	pid := first(t, `(\d+)`, b.run("pgrep kdoor9"))
	who := `users:(("kdoor9",pid=` + pid + `,fd=`
	b.has("ss -tlnp | grep 31337", who)
	b.has("ss -tnp | grep 31337", who)
	b.has("netstat -tlnp | grep 31337", pid+"/kdoor9")
	b.has("lsof -i :31337 -nP", "(LISTEN)", "(ESTABLISHED)", "kdoor9")
	b.has("pkill -HUP kdoor9; killall -HUP kdoor9; sleep 0.1; pgrep kdoor9", pid)
	b.has("pkill kdoor9; sleep 0.3; cat /tmp/told; ss -tanp | grep 31337 || echo none; perl /opt/door.pl; sleep 0.2; rm /tmp/told; killall kdoor9; sleep 0.3; cat /tmp/told", "bye\nnone\nbye\n")
	b.has("perl /opt/door.pl; sleep 0.2; fuser -k 31337/tcp; sleep 0.2; ls /tmp/told2 /opt/door.pl; pgrep kdoor9 || echo gone", "gone")
}

//go:embed testdata/miner-watch.pl
var minerWatch string

//go:embed testdata/miner-watch.want
var minerWatched string // what perl 5.38 gave

func TestAPerlThatReadsPs(t *testing.T) {
	b := newSeat(t)
	b.run("mkdir -p /tmp/w; cat > /tmp/w/x.pl <<'EOT'\n" + minerWatch + "EOT")
	if out := b.run("cd /tmp/w; perl x.pl a b </dev/null 2>err; echo \"=> $?\"; echo --; cat err"); out != minerWatched {
		t.Errorf("got\n%s\nwant\n%s", out, minerWatched)
	}
}

// A program that the visitor brought is what the service runs, for all that they see.
func TestAProgramAsAUnit(t *testing.T) {
	b := newSeat(t)
	b.run(`printf '\177ELF\2\1\1\0\0\0\0\0\0\0\0\0\2\0\076\0xxxxxxxxxxxxx' > /opt/xm; chmod +x /opt/xm`)
	b.unit("xm.service", "[Service]\nExecStart=/opt/xm -o pool.example.test:3333\nRestart=always")
	b.has("systemctl start xm; systemctl status xm", "active (running)", "/opt/xm -o pool.example.test:3333\n")
	if s := b.run("pgrep -c xm; pgrep xm; systemctl show -p MainPID --value xm"); len(strings.Fields(s)) != 3 || strings.Fields(s)[1] != strings.Fields(s)[2] {
		t.Errorf("%q", s)
	}
	b.has("systemctl stop xm; pgrep -c xm", "0\n")
}

func TestUnitWords(t *testing.T) {
	env := func(k string) string { return map[string]string{"A": "x y", "B": ""}[k] }
	for in, want := range map[string]string{
		`/bin/sh -c "a \"b\" 'c'" d`:     `["/bin/sh" "-c" "a \"b\" 'c'" "d"]`,
		`e $A ${A} "$A" 'q ${A}' $$A $B`: `["e" "x" "y" "x y" "$A" "q x y" "$A"]`,
		`a\x b\sc d"e f"`:                `["a\\x" "b c" "d\"e" "f\""]`,
		`"open`:                          `[]`,
	} {
		if got, _ := words(in, env); fmt.Sprintf("%q", got) != want {
			t.Errorf("%s: %q, want %s", in, got, want)
		}
	}
	for in, want := range map[string]time.Duration{"5": 5 * time.Second, "1min 30s": 90 * time.Second, "2h": 2 * time.Hour, "100ms": 100 * time.Millisecond, "x": 0} {
		if d, _ := span(in); d != want {
			t.Errorf("%s: %v", in, d)
		}
	}
}

func FuzzUnit(f *testing.F) {
	f.Add("[Service]\nExecStart=/bin/sh -c \"a ${B} $C \\x\" 'd'\nRestartSec=1min 2.5s\n[Timer]\nOnBootSec=5min")
	f.Fuzz(func(t *testing.T, s string) {
		u := parseUnit([]byte(s))
		for _, l := range append(u.start, s) {
			w, _ := words(l, func(string) string { return "v w" })
			if n := len(strings.Join(w, "")); n > 4*len(l)+8 {
				t.Errorf("%d bytes became %d", len(l), n)
			}
		}
		if u.wait < 0 || u.after < 0 {
			t.Errorf("%v %v", u.wait, u.after)
		}
	})
}
