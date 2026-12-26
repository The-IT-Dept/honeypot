package sys

import (
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// What is written to a directory of the file server's is there on it, and on every machine that has it mounted.
func TestSharedFiles(t *testing.T) {
	b := newSeat(t)
	p, who, at := world.Peers(b.d.Machine), world.Staff(b.d.Machine)[0], world.SharedDir(b.d.Machine)
	on := func(k int, cmd string) string {
		return "ssh -q -o StrictHostKeyChecking=no -i /home/" + who + "/.ssh/id_ed25519 root@" + p[k].Name + " '" + cmd + "'"
	}
	models := b.run("ls " + at)
	b.run("echo one > " + at + "/a; mkdir -p " + at + "/d/e; cp /etc/hostname " + at + "/d/e/")
	b.wants(on(world.Storage, "cat /export/models/a /export/models/d/e/hostname; echo two >> /export/models/a; rm -r /export/models/d")+"; cat "+at+"/a; ls "+at+"/d 2>&1", "one\n"+b.d.Machine.Hostname+"\none\ntwo\nls: cannot access '"+at+"/d': No such file or directory\n")
	b.wants(on(1, "cat "+at+"/a; rm "+at+"/a"), "one\ntwo\n")
	b.wants("ls "+at, models)
	b.wants(on(world.Storage, "ls /export/models"), models)

	b.wants(on(2, "mkdir /mnt/h; mount "+p[world.Storage].Name+":/export/home /mnt/h; echo x > /mnt/h/new"), "")
	b.wants(on(world.Storage, "cat /export/home/new"), "x\n")
	b.wants(on(2, "umount /mnt/h; ls /mnt/h; umount "+at+"; ls "+at), "")
	b.run("echo late > " + at + "/late")
	b.wants(on(2, "ls "+at+"; mount "+at+"; cat "+at+"/late"), "late\n")
	b.wants(on(2, "mount "+p[world.Storage].Name+":/export/home /mnt/h; umount "+at), "")
	now := time.Now()
	box.Restart(box.NodeDeps(b.d, p[2].Name), b.src(), now.Add(-200*time.Second), now.Add(-100*time.Second), "mounts")
	b.wants(on(2, "ls /mnt/h; cat "+at+"/late"), "late\n")
}
