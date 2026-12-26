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
	b.has("ssh -q -f -N -D 1081 -D 1082 -o StrictHostKeyChecking=no -i /home/"+who+"/.ssh/id_ed25519 "+who+"@"+node+"; ss -ltnp | grep '\"ssh\"'", "fd=4", "fd=5")
	b.wants("echo | nc -w1 -x 127.0.0.1:1080 "+node+" 22 | head -n1 | cut -c1-15; nc -zv -x localhost:1080 "+node+" 22 2>&1", "SSH-2.0-OpenSSH\nConnection to "+node+" 22 port [tcp/*] succeeded!\n")
	b.wants("nc -x 127.0.0.1:1099 "+node+" 22 </dev/null 2>&1; echo $?; nc -w1 -x 127.0.0.1:22 "+node+" 22 </dev/null 2>/dev/null; echo $?", "1\n1\n")
	b.has("nc -l 127.0.0.1 5555 >/dev/null & sleep 0.3; curl -sS -m 0.5 --socks5 127.0.0.1:5555 http://"+node+"/ 2>&1; echo $?", "curl: (28) Connection timed out after 5", "28\n")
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

// The sshd at the other end listens on the loopback address alone, and nowhere that something listens already: a port that
// was taken over would have the visitor's own ssh end up on another machine.
func TestSSHListensWhereItMay(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	node := world.Peers(m)[0].Name
	ssh := func(args string) string {
		return "ssh -o LogLevel=ERROR -o StrictHostKeyChecking=no -i /home/" + world.Staff(m)[0] + "/.ssh/id_ed25519 " + args + " root@" + node + " "
	}
	b.has(ssh("-f -N -R 22:127.0.0.1:22 -R 0.0.0.0:8022:127.0.0.1:22")+"2>&1; "+ssh("")+"'hostname; ss -ltn'", "Warning: remote port forwarding failed for listen port 22\n", node+"\n", " 127.0.0.1:8022 ")
	b.has(ssh("-N -o ExitOnForwardFailure=yes -R 22:127.0.0.1:22")+"2>&1; echo $?", "Error: remote port forwarding failed for listen port 22\n255\n")
	b.has(ssh("-N -o ExitOnForwardFailure=yes -L 22:127.0.0.1:22")+"2>&1; echo $?", "bind [127.0.0.1]:22: Address already in use\n", "255\n")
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
