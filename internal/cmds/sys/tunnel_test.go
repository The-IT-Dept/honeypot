package sys

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/world"
)

// What goes through a proxy of the visitor's goes through it, or fails where it fails.
func TestSOCKS(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	who, node := world.Staff(m)[0], world.Peers(m)[0].Name
	git := "https://git." + m.Domain + "/-/health"
	for _, x := range []string{"-x socks5h://127.0.0.1:1080", "--socks5 127.0.0.1:1080", "--socks4a localhost:1080"} {
		b.wants("curl -sk "+x+" "+git+"; echo $?", "7\n")
	}
	b.has("ALL_PROXY=socks5://127.0.0.1:1080 curl -sSk "+git+" 2>&1; echo $?", "curl: (7) Failed to connect to 127.0.0.1 port 1080 after", "Couldn't connect to server\n7\n")
	b.has("ssh -q -f -N -D 1080 -o StrictHostKeyChecking=no -i /home/"+who+"/.ssh/id_ed25519 "+who+"@"+node+"; echo $?; ss -ltn", "0\n", "127.0.0.1:1080")
	for _, x := range []string{"-x socks5h://127.0.0.1:1080", "--socks5 127.0.0.1:1080", "--socks4 127.0.0.1:1080", "--socks4a localhost:1080"} {
		b.wants("curl -sk "+x+" "+git, "GitLab OK")
	}
	b.wants("curl -s --socks5 127.0.0.1:1080 http://"+node+":4; echo $?", "52\n") // ssh says yes before it has asked
	b.wants("curl -s -x socks5h://127.0.0.1:1080 http://nosuch.example/; echo $?", "52\n")
	b.wants("curl -s --socks5 127.0.0.1:1080 http://nosuch.example/; echo $?", "97\n")
	b.wants("curl -s --socks5 127.0.0.1:22 http://"+node+"/ -m 3; echo $?", "97\n")
	b.wants("pkill -x ssh; sleep 1; curl -sk --socks5 127.0.0.1:1080 "+git+"; echo $?", "7\n")
}

// The far end of -R is on the other machine, for as long as the login is there.
func TestSSHListensOnTheOtherMachine(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	node := world.Peers(m)[0].Name
	ssh := "ssh -q -o StrictHostKeyChecking=no -i /home/" + world.Staff(m)[0] + "/.ssh/id_ed25519 root@" + node + " "
	b.wants(strings.Replace(ssh, "-q ", "-q -f -N -R 9999:127.0.0.1:22 ", 1)+"; echo $?", "0\n")
	b.has(ssh+"'ss -ltnp'", "127.0.0.1:9999", `users:(("sshd",pid=`)
	b.lacks("ss -ltn", ":9999")
	b.has(ssh+"'nc -w1 127.0.0.1 9999 </dev/null'", "SSH-2.0-OpenSSH")
	b.has(strings.Replace(ssh, "-q ", "-R 9999:127.0.0.1:22 ", 1)+"hostname 2>&1", "Warning: remote port forwarding failed for listen port 9999\n", node+"\n")
	b.has("pkill -x ssh; sleep 1; "+ssh+"'nc -z 127.0.0.1 9999 || echo gone; hostname'", "gone\n"+node+"\n")
}

// The halves and the fingerprint of a key are told by its content, wherever it has been copied to.
func TestSSHKeygenReadsKeys(t *testing.T) {
	b := newSeat(t)
	who := world.Staff(b.d.Machine)[0]
	b.run("cd /tmp; cp /home/" + who + "/.ssh/id_ed25519 stolen; chmod 600 stolen; cp /home/" + who + "/.ssh/id_ed25519.pub real")
	public := b.run("cat /tmp/real")
	b.wants("ssh-keygen -y -f /tmp/stolen", public)
	print := b.run("ssh-keygen -lf /tmp/real")
	if !strings.HasPrefix(print, "256 SHA256:") || !strings.HasSuffix(print, "(ED25519)\n") {
		t.Errorf("fingerprint %q", print)
	}
	for _, line := range []string{"ssh-keygen -lf stolen", "ssh-keygen -lf - < real", "ssh-keygen -y -f stolen | ssh-keygen -lf -"} {
		b.wants("cd /tmp; "+line, print)
	}
	b.has("echo x | ssh-keygen -lf -", "(stdin) is not a public key file.")
	b.has("cd /tmp; chmod 644 stolen; ssh-keygen -y -f stolen 2>&1", "WARNING: UNPROTECTED PRIVATE KEY FILE!", "Load key \"stolen\": bad permissions")
	b.has("ssh-keygen -q -t ecdsa -N '' -f /tmp/ec; ssh-keygen -lf /tmp/ec", "256 SHA256:", "(ECDSA)")
}

// ssh-copy-id leaves its key with the help of another one, and then that one is not needed.
func TestSSHCopyIDWithAnotherKey(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	who := world.Staff(m)[0]
	at := who + "@" + world.Peers(m)[0].Name
	b.run("ssh-keygen -q -t ed25519 -N '' -f /tmp/mine")
	login := "ssh -o BatchMode=yes -o StrictHostKeyChecking=no -i /tmp/mine " + at + " hostname 2>&1"
	b.has(login, "Permission denied")
	b.has("ssh-copy-id -f -i /tmp/mine.pub -o StrictHostKeyChecking=no -o IdentityFile=/home/"+who+"/.ssh/id_ed25519 "+at+" 2>&1", "Number of key(s) added: 1")
	b.has(login, world.Peers(m)[0].Name+"\n")
}
