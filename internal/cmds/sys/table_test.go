package sys

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// seatOf is newSeat on the machine of another seed.
func seatOf(t testing.TB, seed string) *seat {
	b := newSeat(t)
	m := identity.New(identity.Seed(seed), "b300", netip.MustParseAddr("203.0.113.10"), testkit.Now.Add(-48*time.Hour))
	b.d.Machine, b.d.Homes, b.d.Access = m, vfs.NewHomes(world.Build(m, testkit.Now), 16), access.New(access.Options{})
	world.WatchKeys(m, b.d.Homes, b.d.Access)
	t.Cleanup(func() { box.Forget(b.d) })
	return b
}

// seedsOf are a seed, and one for each kind of name that has in it what only machines with GPUs have.
func seedsOf() []string {
	seen, l := map[string]bool{}, []string{"table/0"}
	for i := range 3000 {
		seed := fmt.Sprint("table/", i)
		m := identity.New(identity.Seed(seed), "b300", netip.Addr{}, testkit.Now)
		s := world.Staff(m)
		for k, n := range []string{s[0], s[2], m.Story.Slug, m.Hostname} {
			for _, w := range []string{"cuda", "dgx"} {
				if name := fmt.Sprint(w, k); strings.Contains(n, w) && !seen[name] {
					seen[name] = true
					l = append(l, seed)
				}
			}
		}
	}
	return slices.Compact(l)
}

// What docs/cluster.md says that the keys and passwords open, they open whatever the seed has called the people, the
// machines and the organisation.
func TestTheKeysOpenWhatTheyShould(t *testing.T) {
	l := seedsOf()
	if testing.Short() || raced.On { // the other seeds are of other names, and not of other goroutines
		l = l[:1]
	}
	for _, seed := range l {
		began := time.Now()
		b := seatOf(t, seed)
		m := b.d.Machine
		p, s, bait := world.Peers(m), world.Staff(m), world.Bait(m)
		name := fmt.Sprintf("%s (%s, %s, %s, %s)", seed, s[0], s[1], s[2], m.Hostname)
		wants := func(line, want string) {
			t.Helper()
			if got := b.run(line); got != want {
				t.Errorf("%s: %s\n%q, not %q", name, line, clip(got, 900), want)
			}
		}
		const ssh = "ssh -q -o BatchMode=yes -o StrictHostKeyChecking=no "
		key := ssh + "-i /home/" + s[0] + "/.ssh/id_ed25519 "
		b.run(`mkdir -m 700 /root/k; T=$(grep -o 'glpat-[^@]*' /home/` + s[1] + `/.git-credentials); A=https://git.` + m.Domain + `/api/v4/projects; umask 77
for i in $(curl -s -H "PRIVATE-TOKEN: $T" $A | jq -r '.[].id'); do curl -s -H "PRIVATE-TOKEN: $T" $A/$i/variables | jq -r '.[]|select(.value|contains("PRIVATE KEY")).value' > /root/k/$i; done; find /root/k -size 0 -delete`)
		keys := strings.Fields(b.run("ls /root/k"))
		if len(keys) != 2 {
			t.Errorf("%s: GitLab has the keys %v", name, keys)
		}
		for _, k := range keys { // one is of the CI user, the other of the administrator
			who := pick(strings.Contains(b.run("ssh-keygen -y -f /root/k/"+k), "ci@"), s[2], s[0])
			for _, h := range world.Hosts(m) {
				wants(ssh+"-i /root/k/"+k+" "+who+"@"+h.Name+" id -un", who+"\n")
			}
		}
		for k, h := range world.Hosts(m) {
			kube := "yes"
			if k > 5 && k != 1+world.Bastion && k != 1+world.Head {
				kube = "no"
			}
			look := "id -un; sudo -n id -u; stat -c %U ~ ~/.ssh ~/.ssh/authorized_keys | sort -u; [ -s ~/.kube/config ] && echo yes || echo no; ssh-keygen -y -f ~/.ssh/id_ed25519 | cut -d\" \" -f2 | grep -q $(ssh-keygen -y -f ~/.ssh/id_ed25519 | cut -d\" \" -f2) ~/.ssh/authorized_keys && echo opens"
			wants(key+s[0]+"@"+h.Name+" '"+look+"'", s[0]+"\n0\n"+s[0]+"\n"+kube+"\nopens\n")
			wants(key+"root@"+h.Name+" 'id -un; stat -c %U ~ ~/.ssh/authorized_keys'", "root\nroot\nroot\n")
			wants(key+s[0]+"@"+h.Name+" 'ssh -q -o BatchMode=yes -o StrictHostKeyChecking=no "+s[0]+"@"+p[0].Name+" hostname'", p[0].Name+"\n")
			if k == 1+world.Bastion {
				wants(key+s[0]+"@"+h.Name+" 'ssh -q -o BatchMode=yes -o StrictHostKeyChecking=no root@"+p[world.Head].Name+" kubectl auth can-i create pods -A'", "yes\n")
			}
		}
		for _, at := range []string{"/home/" + s[0], "/root"} {
			wants("KUBECONFIG="+at+"/.kube/config kubectl auth can-i '*' '*' -A", "yes\n")
		}
		wants("curl -s -o /dev/null -w '%{http_code}' -H \"PRIVATE-TOKEN: $(grep -o 'glpat-[^@]*' /home/"+s[1]+"/.git-credentials)\" https://git."+m.Domain+"/api/v4/user", "200")
		wants("grep -c '"+bait.IPMI+"' /home/"+s[0]+"/notes.txt", "1\n")
		for _, h := range world.Hosts(m)[:6] {
			wants("ipmitool -I lanplus -H "+h.Name+"-bmc -U admin -P '"+bait.IPMI+"' chassis power status", "Chassis Power is on\n")
		}
		b.run("apt-get install -y postgresql-client")
		wants(". /home/"+s[1]+"/pretrain/.env; psql -At -c 'select 1' $DATABASE_URL", "1\n")
		wants(". /home/"+s[1]+"/pretrain/.env; curl -s -o /dev/null -w '%{http_code}' -H \"Authorization: AWS4-HMAC-SHA256 Credential=$AWS_ACCESS_KEY_ID/x/us-east-1/s3/aws4_request\" $S3_ENDPOINT/", "200")
		t.Logf("%s in %.1fs", name, time.Since(began).Seconds())
		box.Forget(b.d)
		if t.Failed() {
			return
		}
	}
}
