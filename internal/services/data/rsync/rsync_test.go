package rsync

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func TestModules(t *testing.T) {
	s := wiretest.Make(t, New)
	c := wiretest.Dial(t, s, "rsync")
	c.Ask("@RSYNCD: 31.0 md5\n\n", greeting+"models         \tmodel weights (read only)\n")
	if got := c.All(); !strings.HasSuffix(got, "@RSYNCD: EXIT\n") {
		t.Errorf("%q", got)
	}
	c.End()
	c = wiretest.Dial(t, s, "rsync")
	c.Ask("@RSYNCD: 31.0\nnope\n", greeting+"@ERROR: Unknown module 'nope'\n")
	c.End()
}

func TestLogin(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "rsync")
	c.Send("@RSYNCD: 31.0 sha256 md5\ncheckpoints\n")
	c.Until("AUTHREQD ")
	challenge := strings.TrimSpace(c.Until("\n"))
	c.Ask("backup "+answer("sha256", "changeme", challenge)+"\n", "@RSYNCD: OK\n")
	c.Send("--server\x00--sender\x00-logDtpre.iLsfxC\x00.\x00checkpoints/run7\x00\x00")
	if got := c.Until("(13)\n"); !strings.Contains(got, `change_dir "/run7" (in checkpoints) failed`) {
		t.Errorf("%q", got)
	}
	ev := c.End()
	if e := wiretest.Login(t, ev, "backup", "changeme"); e.Data["method"] != "rsync sha256" || e.Data["accepted"] != true {
		t.Errorf("%+v", e.Data)
	}
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return strings.HasSuffix(e.Command, "checkpoints/run7") })
}

func TestJunk(t *testing.T) {
	const in = "@RSYNCD: 31.0\nmodels\na b\n"
	wiretest.Junk(t, wiretest.Make(t, New), "@RSYNCD: 31.0\n", in, in+strings.Repeat("a\x00", 5000), in+strings.Repeat("a", 20000), "@RSYNCD: 31.0\nmodels\n\n\x00", "@RSYNCD: 9\n#x\n")
}

func FuzzServe(f *testing.F) {
	f.Add([]byte("@RSYNCD: 31.0 md5\nmodels\na b\n--server\x00--sender\x00.\x00models/x\x00\x00"))
	f.Add([]byte("@RSYNCD: 31.0\n#list\n"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}
