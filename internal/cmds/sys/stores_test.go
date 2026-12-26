package sys

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/world"
)

// What the services of the file server and the git server give lies on their disks.
func TestTheDisksHaveWhatTheServicesHave(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	p, who := world.Peers(m), world.Staff(m)[0]
	on := func(k int, cmd string) string {
		return b.run("ssh -q -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 root@" + p[k].Name + " '" + cmd + "' 2>&1")
	}
	nas, git := world.Storage, world.Git
	s3 := "export AWS_ACCESS_KEY_ID=" + world.Bait(m).S3ID + " AWS_SECRET_ACCESS_KEY=" + world.Bait(m).S3Secret + "; aws --endpoint-url http://" + p[nas].Name + ":9000 s3 "
	buckets := strings.Fields(b.run(s3 + "ls | cut -d' ' -f3"))
	if on(nas, "cd /export/minio; ls") != strings.Join(buckets, "\n")+"\n" || len(buckets) != 5 {
		t.Errorf("%q", buckets)
	}
	for _, x := range buckets {
		listed := b.run(s3 + "ls s3://" + x + " --recursive | tr -s ' ' | cut -d' ' -f4 | sort")
		if at := on(nas, "cd /export/minio/"+x+"; find . -name xl.meta | cut -c3- | sed s,/xl.meta,, | sort"); at != listed || listed == "" {
			t.Errorf("%s has\n%.600s\non the disk\n%.600s", x, listed, at)
		}
	}
	if s := on(nas, "tail -c 200 /export/minio/backups/env/registry.env/xl.meta"); !strings.Contains(s, "REGISTRY_PASSWORD="+world.Bait(m).Registry) {
		t.Errorf("%q", s)
	}
	// The weights are the ones of the model, behind the sum of the first MiB.
	one := world.Served(m) + "/" + strings.Fields(b.run("cd " + world.SharedDir(m) + "/" + world.Served(m) + "; ls | grep safetensors$"))[0]
	want := on(nas, "head -c 100000 /export/models/"+one+" | tail -c 5000 | md5sum")
	if got := on(nas, "head -c 100032 /export/minio/models/"+one+"/*/part.1 | tail -c 5000 | md5sum"); got != want {
		t.Errorf("%s has %s and %s", one, got, want)
	}
	b.has("echo mine > /tmp/up; "+s3+"cp /tmp/up s3://backups/env/up", "upload: ")
	if s := on(nas, "cat /export/minio/backups/env/up/*/part.1; ls /export/minio/backups/env/up; rm -r /export/minio/backups/env/registry.env /export/minio/terraform"); !strings.HasPrefix(s, "mine\n") || !strings.HasSuffix(s, "xl.meta\n") {
		t.Errorf("%q", s)
	}
	b.wants(s3+"ls s3://backups/env/ | tr -s ' ' | cut -d' ' -f4", "mlflow.env\nup\n")
	b.lacks(s3+"ls", "terraform")
	b.has(s3+"rm s3://backups/env/up", "delete: ")
	if s := on(nas, "ls /export/minio/backups/env"); s != "mlflow.env\n" {
		t.Errorf("%q", s)
	}

	if s := on(nas, `df -B1G --output=used /export | tail -1; du -s -B1G /export | cut -f1`); len(strings.Fields(s)) != 2 || strings.Fields(s)[0][:2] != strings.Fields(s)[1][:2] {
		t.Errorf("df and du say %q", s)
	}
	for _, x := range world.Projects(m, nil) {
		at := "/var/opt/gitlab/git-data/repositories/" + world.Hashed(x.ID) + ".git"
		if s := on(git, "stat -c %U "+at+"; tail -1 "+at+"/config; sudo -u git git --git-dir="+at+" log --oneline | wc -l"); !strings.HasPrefix(s, "git\n\tfullpath = "+x.Path+"\n") || strings.HasSuffix(s, "\n0\n") {
			t.Errorf("%s: %q", x.Path, s)
		}
	}
}
