package rsync

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// The program in the shell asks a daemon of the site for what it has, and for the password that lies about.
func TestTheClientAsksTheDaemon(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(func() { stop(); box.Forget(d) })
	m := d.Machine
	files := world.Neighbour(m, world.Peers(m)[world.Storage].IP)
	open, closed := world.Shares(files)[0], world.Shares(files)[1]
	at, pass := "rsync://"+files.Hostname+"/", "RSYNC_PASSWORD="+world.RsyncPassword(m)+" "
	for _, x := range []struct {
		line string
		want []string
	}{
		{"rsync " + at, []string{open.Name, open.Comment, closed.Name}},
		{"rsync " + files.Hostname + "::" + open.Name, []string{world.Served(m) + "\n"}},
		{"rsync -a " + at + open.Name + "/" + world.Served(m) + "/config.json /tmp/ && head -c1 /tmp/config.json", []string{"{"}},
		{"rsync " + at + "nope", []string{"@ERROR: Unknown module 'nope'", "(code 5)"}},
		{"RSYNC_PASSWORD=wrong rsync backup@" + files.Hostname + "::" + closed.Name, []string{"@ERROR: auth failed on module " + closed.Name}},
		{"echo mine > /tmp/up; " + pass + "rsync /tmp/up backup@" + files.Hostname + "::" + closed.Name + "/ && echo st=$?", []string{"st=0"}},
		{pass + "rsync backup@" + files.Hostname + "::" + closed.Name + "/up /tmp/back; cat /tmp/back", []string{"mine"}},
		{"rsync " + world.Peers(m)[0].Name + "::", []string{"Connection refused (111)", "(code 10)"}},
	} {
		var out bytes.Buffer
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		shell.New(shell.Options{Deps: d, Sess: svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22), User: "root", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out}).Run(ctx, x.line)
		cancel()
		for _, w := range x.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%s: no %q in\n%s", x.line, w, out.String())
			}
		}
	}
}
