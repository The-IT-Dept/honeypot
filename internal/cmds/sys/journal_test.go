package sys

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTheJournalAddsUp(t *testing.T) {
	b := newSeat(t)
	count := func(line string) int {
		t.Helper()
		n, err := strconv.Atoi(strings.TrimSpace(b.run(line + " | wc -l")))
		if err != nil {
			t.Fatal(line, err)
		}
		return n
	}
	now := time.Now().UTC()
	at := func(ago time.Duration) string { return " '" + now.Add(-ago).Format("2006-01-02 15:04:05") + "'" }
	day, hour := 24*time.Hour, time.Hour
	to := " --until" + at(hour)
	whole := count("journalctl" + to)
	if whole < 10_000 {
		t.Errorf("%d lines in two weeks", whole)
	}
	sum := 0
	for _, x := range []string{" --until" + at(9*day), " --since" + at(9*day-time.Second) + " --until" + at(5*day), " --since" + at(5*day-time.Second) + " --until" + at(30*hour), " --since" + at(30*hour-time.Second) + to} {
		sum += count("journalctl" + x)
	}
	if sum != whole { // of the seconds that no part has there may be a line
		if sum < whole-8 || sum > whole {
			t.Errorf("the parts have %d lines and the whole %d", sum, whole)
		}
	}
	if n := count("journalctl -r" + to); n != whole {
		t.Errorf("%d lines in reverse, and %d forward", n, whole)
	}
	if n := count("journalctl -u ssh"+to) + count("journalctl -u cron"+to); n < whole/2 || n >= whole {
		t.Errorf("two units have %d of %d lines", n, whole)
	}
	for _, n := range []int{1, 7, 5000} { // the last are the last
		if got, want := b.run("journalctl -n "+strconv.Itoa(n)+to), b.run("journalctl"+to+" | tail -n "+strconv.Itoa(n)); got != want || strings.Count(got, "\n") != n {
			t.Errorf("-n %d: %d lines, which are the last: %v", n, strings.Count(got, "\n"), got == want)
		}
	}
	if got, want := b.run("journalctl -n +3"+to), b.run("journalctl"+to+" | head -n 3"); got != want {
		t.Errorf("the first: %q, not %q", got, want)
	}
	first := strings.Fields(b.run("journalctl -o short-unix -n +1"))[0]
	begun, _ := strconv.ParseFloat(first, 64)
	if s := b.run("journalctl --list-boots | tail -n 1"); !strings.Contains(s, time.Unix(int64(begun), 0).UTC().Format("Mon 2006-01-02")) {
		t.Errorf("the first entry is of %s, and --list-boots has %s", first, s)
	}
}

func TestTheJournalAsJSON(t *testing.T) {
	b := newSeat(t)
	for l := range strings.Lines(b.run("journalctl -o json -n 400")) {
		var x map[string]string
		if err := json.Unmarshal([]byte(l), &x); err != nil {
			t.Fatalf("%v: %s", err, l)
		}
		for _, k := range []string{"__CURSOR", "__REALTIME_TIMESTAMP", "__MONOTONIC_TIMESTAMP", "PRIORITY", "_BOOT_ID", "_HOSTNAME", "_MACHINE_ID", "_TRANSPORT", "SYSLOG_IDENTIFIER", "_PID", "_SYSTEMD_UNIT", "MESSAGE"} {
			if x[k] == "" {
				t.Fatalf("no %s in %s", k, l)
			}
		}
		if x["_PID"] == "1" && x["_SYSTEMD_UNIT"] != "init.scope" {
			t.Fatalf("the unit of systemd itself: %s", l)
		}
	}
	b.has("journalctl -n 1 -o json-pretty", "{\n\t\"", "\" : \"", "\"\n}\n")
	b.has("journalctl -n 1 -o verbose _COMM=sshd", " UTC [s=", "\n    SYSLOG_IDENTIFIER=sshd\n", "\n    _SYSTEMD_UNIT=ssh.service\n")
	b.has("journalctl -F _SYSTEMD_UNIT", "cron.service\n", "ssh.service\n")
	b.wants("journalctl -u nosuch -o json; journalctl -u nosuch; journalctl -qu nosuch", "-- No entries --\n")
}

func TestJournalctlSelects(t *testing.T) {
	b := newSeat(t)
	if s := b.run("journalctl -p notice -n 50"); strings.Count(s, "authentication failure;") < 40 {
		t.Errorf("what is of note: %s", s)
	}
	b.has("journalctl -u sysstat-collect -n 1", "Finished sysstat-collect.service - ")
	b.has("journalctl -u 'ss*' -n 1", " sshd[")
	if s := b.run("journalctl -p info..info -n 200"); s == "" || strings.Contains(s, "authentication failure;") {
		t.Errorf("a range of levels: %s", s)
	}
	for line, want := range map[string]string{
		"journalctl --since x 2>&1":                          "Failed to parse timestamp: x\n",
		"journalctl --since '2 days' 2>&1":                   "Failed to parse timestamp: 2 days\n",
		"journalctl --since now --until yesterday 2>&1":      "--since= must be before --until=.\n",
		"journalctl --since tomorrow":                        "-- No entries --\n",
		"journalctl -p foo 2>&1":                             "Unknown log level foo\n",
		"journalctl -o foo 2>&1":                             "Unknown output format 'foo'.\n",
		"journalctl foo 2>&1":                                "Failed to add match 'foo': Invalid argument\n",
		"journalctl -b -5 2>&1":                              "No journal boot entry found from the specified boot offset (-5).\n",
		"journalctl -n 0":                                    "-- No entries --\n",
		"journalctl -g 'no such thing anywhere'; echo $?":    "-- No entries --\n1\n",
		"journalctl --vacuum-size=NaN 2>&1":                  "Failed to parse vacuum size: NaN\n",
		"journalctl --since @NaN 2>&1":                       "Failed to parse timestamp: @NaN\n",
		"journalctl --vacuum-time=x 2>&1":                    "Failed to parse vacuum time: x\n",
		"journalctl --since '-1h30m' --until '-1h29m59s' -q": "",
	} {
		if s := b.run(line); s != want && (want != "" || strings.Count(s, "\n") > 5) {
			t.Errorf("%s: %q", line, s)
		}
	}
}

func TestTheJournalIsVacuumed(t *testing.T) {
	b := newSeat(t)
	b.has("journalctl --disk-usage", " 3.8G ")
	b.has("journalctl --vacuum-size=1G 2>&1", "\nDeleted archived journal /var/log/journal/", "freed 2.", " of archived journals from /var/log/journal/"+b.d.Machine.MachineID+".\n")
	b.has("journalctl --disk-usage", " 1.0G ")
	if at, err := time.Parse("Mon 2006-01-02 15:04:05", strings.Join(strings.Fields(b.run("journalctl --list-boots | tail -n 1"))[2:5], " ")); err != nil || time.Since(at) > 5*24*time.Hour {
		t.Errorf("the first entry is of %v, %v", at, err)
	}
	b.run("journalctl --rotate; journalctl --vacuum-time=1s")
	b.wants("journalctl", "-- No entries --\n")
	if s := b.as("ssh", "203.0.113.9", "journalctl --disk-usage; journalctl | wc -l"); !strings.Contains(s, " 3.8G ") || strings.HasSuffix(s, "\n0\n") {
		t.Errorf("somebody else has: %s", s)
	}
}
