package sys

import (
	"context"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/world"
)

// A program that asks for a second turn while it has one waits for itself, and when several do, nobody runs until they
// are taken for absent. Here the other turn of the source is taken, so the first such command would stand still.
func TestNobodyWaitsForThemselves(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{80: "http", 3306: "mysql", 5432: "postgres", 6379: "redis"}})()
	b := newSeat(t)
	b.serve(map[int]string{80: "http", 3306: "mysql", 5432: "postgres", 6379: "redis", 22: "ssh"})
	d := b.d
	world.Prepare(t.Context(), d.Machine) // the keys, as the honeypot does when it starts
	peer := world.Peers(d.Machine)[0].Name
	key := "-o StrictHostKeyChecking=no -i /home/" + world.Staff(d.Machine)[0] + "/.ssh/id_ed25519 " + world.Staff(d.Machine)[0] + "@" + peer
	for i, src := range []string{
		"id", "sudo -u postgres psql -c 'select 1'", "sudo id", "su - postgres -c id", "psql -U postgres -h 127.0.0.1 -c 'select 1'", "mysql -e 'select 1'", "find /etc/ssh -exec echo {} +", "find /etc/ssh -exec echo {} \\;", "echo a | cat | cat", "echo $(id) `id` <(id)",
		"(id)", "id & wait", "xargs echo </etc/hosts", "timeout 5 id", "nice nohup env id", "bash -c 'sh -c id'", "bash -ic id", "type id; which id; command -v id", "python3 -c 'import os; os.system(\"id\")'", "perl -e 'system(\"id\")'", "awk 'BEGIN{system(\"id\")}'", "vi -es -c '!id' -c q /etc/hosts",
		"docker run --rm alpine id", "docker run --rm alpine sh -c 'id; id'", "chroot / id", "nsenter -t 1 -m id", "unshare -m id", "tmux new -d id", "screen -dm id", "script -c id /dev/null", "git --version", "tar cz /etc/ssh | tar tz", "trap id EXIT; exit", "curl -s http://127.0.0.1/", "echo id | at now", "make -v", "ssh -V", "redis-cli eval 'return 1' 0", "curl -s http://localhost/x.php?a=1", "exec 3<>/dev/tcp/127.0.0.1/22; head -c 3 <&3", "crontab -l", "kubectl version --client",
		"ssh " + key + " id", "ssh -f -N -i /nothing x@" + peer, "ssh -f " + key + " id", "ssh " + key + " 'sudo -n id; echo a | cat'", "ssh-keyscan " + peer, "nmap -p 22 " + peer, "echo id | ssh " + key + " bash", "srun -N 2 hostname", "showmount -e " + world.Peers(d.Machine)[world.Storage].Name,
	} {
		from := netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)})
		other := d.Budget.Turns().Runner(from)
		other.Enter(t.Context())
		s := svc.NewSession(d.Bus, "ssh", netip.AddrPortFrom(from, 4000), 22)
		start := time.Now()
		shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}).Run(t.Context(), src)
		if took := time.Since(start); took > raced.Limit(700*time.Millisecond) {
			t.Errorf("%s took %v", src, took)
		}
		other.Leave()
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		other.Enter(ctx)
		other.Enter(ctx)
		if ctx.Err() != nil {
			t.Errorf("%s left a turn taken", src)
		}
		other.Leave()
		other.Leave()
		cancel()
	}
}
