package sqldb

import (
	"bytes"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/pgdump"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The backup of the application's database holds what its server shows, and is an archive for pg_restore.
func TestBackup(t *testing.T) {
	m := identity.New(identity.Seed("backup"), "b300", netip.MustParseAddr("203.0.113.9"), time.Date(2026, 5, 6, 0, 0, 0, 0, time.UTC))
	at := time.Date(2026, 5, 4, 2, 10, 0, 0, time.UTC)
	b := world.AppDump(m, at)
	if again := world.AppDump(m, at); !bytes.Equal(b, again) {
		t.Error("it is another one each time")
	}
	r := bytes.NewReader(b)
	a, err := pgdump.Read(r)
	if err != nil {
		t.Fatal(err)
	}
	list, text := a.List(), &strings.Builder{}
	if err := a.Script(text, r, true, true, 1<<20); err != nil {
		t.Fatal(err)
	}
	server := (&maker{m, Postgres, at}).service()
	for _, u := range server {
		if !strings.Contains(list, " TABLE DATA public "+u.Name+" ") {
			t.Errorf("no rows of %s in the list:\n%s", u.Name, list)
		}
		rows := copying{sep: '\t', null: `\N`, quote: '"'}.write(u.Cols, u.Rows)
		if len(u.Rows) == 0 || !strings.Contains(text.String(), ") FROM stdin;\n"+rows+"\\.\n") {
			t.Errorf("the rows of %s are not those of the server", u.Name)
		}
	}
	real, err := exec.LookPath("pg_restore")
	if err != nil {
		t.Skip("no pg_restore here")
	}
	f := filepath.Join(t.TempDir(), "a.dump")
	if err := os.WriteFile(f, b, 0o600); err != nil {
		t.Fatal(err)
	}
	c := exec.Command(real, "-l", f)
	c.Env = append(os.Environ(), "TZ=UTC", "LC_ALL=C")
	if out, err := c.CombinedOutput(); err != nil || string(out) != list {
		t.Errorf("%v: pg_restore says\n%s\nand not\n%s", err, out, list)
	}
	out, err := exec.Command(real, "-f", "-", f).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	got := []string{}
	for l := range strings.Lines(string(out)) { // newer ones say a little more
		if !strings.HasPrefix(l, "\\restrict") && !strings.HasPrefix(l, "\\unrestrict") && !strings.HasPrefix(l, "SET transaction_timeout") && !strings.HasPrefix(l, "-- Started") && !strings.HasPrefix(l, "-- Completed") {
			got = append(got, l)
		}
	}
	if s := strings.Join(got, ""); squeeze(s) != squeeze(text.String()) {
		t.Error("the script is another one than that of pg_restore")
	}
}

// squeeze takes out empty lines.
func squeeze(s string) string {
	for strings.Contains(s, "\n\n") {
		s = strings.ReplaceAll(s, "\n\n", "\n")
	}
	return s
}

func BenchmarkBackup(b *testing.B) {
	m := identity.New(identity.Seed("backup"), "b300", netip.MustParseAddr("203.0.113.9"), time.Date(2026, 5, 6, 0, 0, 0, 0, time.UTC))
	for b.Loop() {
		b.ReportMetric(float64(len(world.AppDump(m, m.Installed.AddDate(0, 0, 30)))), "size")
	}
}
