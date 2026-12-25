package ssh

import (
	"bytes"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// testdata/sshd.txt is what OpenSSH 9.6p1 of Ubuntu 24.04 (1:9.6p1-3ubuntu13.20) answered to each of these clients, with
// root's password "rootpw", oddKey(0) in root's authorized_keys, PermitRootLogin yes and MaxStartups 500, and
// a user ubuntu with the same password. To write it
// again, compile this test for Linux and run it with -sshd HOST:22 -run TestOddClients beside such a server.
var sshd = flag.String("sshd", "", "address of a real sshd to record")

type oddCase struct {
	name string
	do   func(o *odd)
}

func plainText(name, s string) oddCase {
	return oddCase{"line " + name, func(o *odd) { o.raw([]byte(s)); o.see(name) }}
}

// early is a message in the place of the client's KEXINIT.
func early(name string, p []byte) oddCase {
	return oddCase{"before kexinit: " + name, func(o *odd) {
		o.greet().want(20)
		o.send(p)
		o.see(name)
		o.send(kexInit([]string{"none", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""}, 0))
		o.see("kexinit without a common method")
	}}
}

// during is a message in the place of the client's ECDH_INIT.
func during(name, extra string, p []byte) oddCase {
	return oddCase{"in the key exchange: " + name + " " + extra, func(o *odd) {
		o.greet()
		o.theirs = o.want(20)
		o.offer(extra)
		o.send(p)
		o.see(name)
		if o.gone {
			return
		}
		o.send(o.ecdhInit())
		h := o.finish()
		if o.gone {
			return
		}
		o.newKeys(h)
		o.see("the rest")
		o.send(msg(5, str("ssh-userauth")))
		o.see("service")
	}}
}

func unagreed(name string, at int) oddCase {
	return oddCase{"no common " + name, func(o *odd) {
		o.greet().want(20)
		l := slices.Clone(oddInit)
		l[at] = "nothing"
		o.send(kexInit(l, 0))
		o.see(name)
	}}
}

// first is a message in the place of the service request.
func first(name string, p ...[]byte) oddCase {
	return oddCase{"before the service: " + name, func(o *odd) {
		o.exchange("")
		o.send(p...)
		o.see(name)
		o.send(msg(5, str("ssh-userauth")))
		o.see("service")
	}}
}

// login is messages in the place of a login. Those whose name begins with "slow" cost a second or more.
func logins(name string, l ...[]byte) oddCase {
	return oddCase{"login: " + name, func(o *odd) {
		o.exchange("").service()
		for i, p := range l {
			o.send(p)
			o.slow(fmt.Sprintf("%d: message %d", i+1, p[0]))
			if o.gone {
				return
			}
		}
	}}
}

// inside is messages after the login.
func inside(name string, l ...[]byte) oddCase {
	return oddCase{"connection: " + name, func(o *odd) {
		o.login()
		for i, p := range l {
			o.send(p)
			o.see(fmt.Sprintf("%d: message %d", i+1, p[0]))
		}
	}}
}

// session is messages after a session has been opened as channel 7. The server's number for it is 0.
func onChannel(name string, l ...[]byte) oddCase {
	return oddCase{"channel: " + name, func(o *odd) {
		o.login().open("session", 7)
		for i, p := range l {
			o.send(p)
			o.see(fmt.Sprintf("%d: message %d", i+1, p[0]))
		}
	}}
}

func opening(kind string, window, packet uint32, rest ...[]byte) []byte {
	return msg(90, str(kind), num(9, window, packet), bytes.Join(rest, nil))
}

func many(n int, p []byte) [][]byte { return slices.Repeat([][]byte{p}, n) }

func global(name string, reply byte, rest ...[]byte) []byte {
	return msg(80, str(name), []byte{reply}, bytes.Join(rest, nil))
}

const strictC = ",kex-strict-c-v00@openssh.com"

func oddCases() []oddCase {
	none := func(user string) []byte { return request(user, "ssh-connection", "none") }
	wrong := func(n int) []byte { return passwordOf("root", fmt.Sprint("wrong", n)) }
	kbd := request("root", "ssh-connection", "keyboard-interactive", str("", ""))
	exec := channelAsk(0, "exec", 1, str("echo hi"))
	cat := channelAsk(0, "exec", 1, str("cat"))
	extInfo := msg(7, num(1), str("ext-info-in-auth@openssh.com", "0"))
	tcp := func(host string, port uint32) []byte {
		return bytes.Join([][]byte{str(host), num(port), str("127.0.0.1"), num(1)}, nil)
	}
	group := func(lo, want, hi uint32) oddCase {
		return oddCase{fmt.Sprintf("a group of %d to %d bits, best %d", lo, hi, want), func(o *odd) {
			o.greet().want(20)
			o.send(kexInit(append([]string{"diffie-hellman-group-exchange-sha256"}, oddInit[1:]...), 0), msg(34, num(lo, want, hi)))
			o.see("a request")
		}}
	}
	cases := []oddCase{
		group(2048, 2048, 2048), group(3072, 3072, 3072), group(4096, 4096, 4096), group(1024, 1024, 1024), group(1024, 1024, 8192), group(2048, 3000, 8192), group(2048, 5000, 5000), group(2048, 7000, 8192), group(2048, 8192, 8192), group(2100, 2200, 2300),
		group(3072, 2048, 8192), group(8192, 8192, 16384), group(2048, 16384, 16384), group(4096, 4096, 2048), group(1024, 1024, 2048), group(3073, 3500, 4095), group(6145, 6200, 7000),
		plainText("nul", "\x00"), plainText("tls", "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03"), plainText("empty", "\r\n"),
		plainText("nul in the middle", "SSH-2.0-x\x00y"), plainText("nul after", "SSH-2.0-x\r\n\x00"), plainText("http", "GET / HTTP/1.0\r\n\r\n"),
		plainText("version 1", "SSH-1.5-x\r\n"), plainText("version 1.99", "SSH-1.99-x\r\n"), plainText("version 3", "SSH-3.0-x\r\n"),
		plainText("no software", "SSH-2.0-\r\n"), plainText("no dash", "SSH-2.0\r\n"), plainText("lower case", "ssh-2.0-x\r\n"), plainText("no carriage return", "SSH-2.0-x\n"),
		plainText("carriage return inside", "SSH-2.0-x\ry\r\n"), plainText("carriage return alone", "SSH-2.0-x\r"), plainText("long", "SSH-2.0-"+strings.Repeat("x", 300)+"\r\n"),
		plainText("very long", "SSH-2.0-"+strings.Repeat("x", 9000)), plainText("very long junk", strings.Repeat("x", 9000)), plainText("8192", "SSH-2.0-"+strings.Repeat("x", 8184)), plainText("8190", "SSH-2.0-"+strings.Repeat("x", 8181)+"\n"),
		plainText("greeting first", "hello\r\nSSH-2.0-x\r\n"), plainText("bytes above 127", "SSH-2.0-\xff\xfe\r\n"), plainText("space", "SSH-2.0- \r\n"), plainText("minor", "SSH-2.5-x\r\n"), plainText("signs", "SSH-+2.0-x\r\n"),
		plainText("spaces", "SSH- 2. 0-x\r\n"), plainText("junk after", "SSH-2.0-x\r\nGET / HTTP/1.0\r\n\r\n"), plainText("a short packet", "SSH-2.0-x\r\n\x00\x00\x00\x05\x00\x00\x00\x00"),
		plainText("a packet of no block", "SSH-2.0-x\r\n\x00\x00\x00\x0d\x04\x14aaaaaaaaaaaaaaaaa"), plainText("a packet too big", "SSH-2.0-x\r\n\x00\x04\x00\x04\x04\x14aa"),
		plainText("a packet of padding", "SSH-2.0-x\r\n\x00\x00\x00\x0c\x0c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"), plainText("little padding", "SSH-2.0-x\r\n\x00\x00\x00\x0c\x02\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
		{"line half closed", func(o *odd) { o.raw([]byte("SSH-2.0-x")); _ = o.nc.(*net.TCPConn).CloseWrite(); o.see("half a line") }},

		early("service", msg(5, str("ssh-userauth"))), early("ignore", msg(2, str("x"))), early("debug", msg(4, []byte{0}, str("x", ""))), early("unimplemented", msg(3, num(0))),
		early("ext-info", msg(7, num(0))), early("newkeys", msg(21)), early("ecdh", msg(30, str("x"))), early("login", passwordOf("root", "early")), early("global", global("x", 1)),
		early("open", opening("session", 1<<20, 1<<15)), early("ping", msg(192, str("x"))), early("nothing known", msg(77)), early("zero", msg(0)), early("255", msg(255)), early("a short ping", msg(192)), early("a short debug", msg(4)), early("disconnect", msg(1, num(11), str("bye", ""))),
		early("short disconnect", msg(1)), early("short kexinit", msg(20, make([]byte, 16))), early("kexinit with more", append(kexInit(oddInit, 0), 1)), early("banner", msg(53, str("x", ""))), early("accept", msg(6, str("x"))),
		unagreed("kex", 0), unagreed("host key", 1), unagreed("cipher", 2), unagreed("cipher back", 3), unagreed("mac", 4), unagreed("mac back", 5), unagreed("compression", 6), unagreed("compression back", 7),
		{"strict but not first", func(o *odd) { o.greet().want(20); o.send(msg(2, str("x"))); o.offer(strictC); o.see("strict") }},
		{"a wrong guess", func(o *odd) {
			o.greet()
			o.theirs = o.want(20)
			o.ours = kexInit(append([]string{"ecdh-sha2-nistp256,curve25519-sha256"}, oddInit[1:]...), 1)
			o.send(o.ours, msg(30, str("junk")))
			o.see("a wrong guess")
		}},
		{"kexinit twice", func(o *odd) { o.greet().want(20); o.offer(""); o.offer(""); o.see("kexinit twice") }},
		{"short key", func(o *odd) { o.greet().want(20); o.offer(""); o.send(msg(30, str("junk"))); o.see("short key") }},
		{"zero key", func(o *odd) {
			o.greet().want(20)
			o.offer("")
			o.send(msg(30, str(string(make([]byte, 32)))))
			o.see("zero key")
		}},
		{"no newkeys", func(o *odd) {
			o.exchangeUntilKeys("")
			o.send(msg(5, str("ssh-userauth")))
			o.see("service in the clear")
		}},
		{"ext-info offered", func(o *odd) { o.exchange(",ext-info-c"); o.see("ext-info-c") }},
		{"strict and ext-info", func(o *odd) {
			o.exchange(strictC + ",ext-info-c")
			o.see("both")
			o.send(extInfo, msg(5, str("ssh-userauth")))
			o.see("service")
			o.send(none("root"))
			o.see("none")
			o.send(none("root"))
			o.see("none")
		}},
		{"ext-info more than once", func(o *odd) {
			o.exchange(",ext-info-c")
			o.send(extInfo, extInfo, msg(5, str("ssh-userauth")))
			o.see("service")
			o.send(extInfo, none("root"))
			o.see("none")
			o.send(extInfo, none("root"))
			o.see("none")
		}},
		{"ext-info that is garbled", func(o *odd) {
			o.exchange(",ext-info-c")
			o.see("keys")
			o.send(msg(7, num(3), str("a", "b")))
			o.see("ext-info")
		}},
		during("ignore", "", msg(2, str("x"))), during("ignore", strictC, msg(2, str("x"))), during("debug", "", msg(4, []byte{0}, str("x", ""))), during("unimplemented", "", msg(3, num(0))), during("unimplemented", strictC, msg(3, num(0))),
		during("service", "", msg(5, str("ssh-userauth"))), during("service", strictC, msg(5, str("ssh-userauth"))), during("newkeys", "", msg(21)), during("login", "", passwordOf("root", "during")), during("ping", "", msg(192, str("x"))), during("dh group", "", msg(34, num(2048, 2048, 8192))),

		first("login", passwordOf("root", "unasked")), first("other service", msg(5, str("ssh-connection"))), first("no service", msg(5, str("nonsense"))), first("short service", msg(5)), first("service with more", msg(5, str("ssh-userauth"), []byte{1})),
		first("twice", msg(5, str("ssh-userauth"))), first("ext-info", msg(7, num(0))), first("ext-info twice", msg(7, num(0)), msg(7, num(0))), first("ext-info of more than there is", msg(7, num(3), str("a", "b"))), first("ping", msg(192, str("pong?"))), first("global", global("keepalive@openssh.com", 1)),
		first("open", opening("session", 1<<20, 1<<15)), first("newkeys", msg(21)), first("answer", msg(61, num(1), str("x"))), first("unknown", msg(77)), first("ecdh", msg(30, str("x"))), first("ignore", msg(2, str("x")), msg(4, []byte{0}, str("x", "")), msg(3, num(0))), first("accept", msg(6, str("ssh-userauth"))),
		first("disconnect", msg(1, num(11), str("bye", ""))), first("kexinit without a method", kexInit([]string{"none", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""}, 0)),
		{"before the service: other keys", func(o *odd) {
			o.exchange("")
			o.offer("")
			o.see("kexinit")
			o.send(msg(5, str("ssh-userauth")))
			o.see("service")
		}},
		{"before the service: a broken mac", func(o *odd) {
			o.exchange("")
			b := o.packet(msg(5, str("ssh-userauth")))
			b[len(b)-1] ^= 1
			o.raw(b)
			o.see("a broken mac")
		}},
		{"before the service: a wrong length", func(o *odd) { o.exchange(""); o.raw(bytes.Repeat([]byte{0xaa}, 64)); o.see("a wrong length") }},

		logins("none many times", many(12, none("root"))...), logins("wrong passwords", wrong(1), wrong(2), wrong(3), wrong(4), wrong(5), wrong(6)), logins("none, then passwords", none("root"), wrong(1), msg(5, str("ssh-userauth")), wrong(2), passwordOf("root", oddPassword)),
		logins("a service each time", wrong(1), msg(5, str("ssh-userauth")), wrong(2), msg(5, str("ssh-userauth")), msg(5, str("ssh-userauth")), wrong(3)), logins("another service", none("root"), msg(5, str("ssh-connection")), none("root")), logins("no such service", none("root"), msg(5, str("x"))),
		logins("keyboard", kbd, kbd, msg(61, num(1), str("x")), kbd, kbd, kbd, kbd, kbd), logins("a login for another service", request("root", "nonsense", "none")), logins("a login for userauth", request("root", "ssh-userauth", "none")),
		logins("another user", none("root"), none("nosuch")), logins("another user's password", wrong(1), passwordOf("nosuch", "x")), logins("no such user", none("nosuch"), passwordOf("nosuch", "x"), ask("nosuch", oddKey(1))), logins("another service later", none("root"), request("root", "ssh-userauth", "none")), logins("no name", none(""), passwordOf("", "x")),
		logins("an empty password", passwordOf("root", ""), passwordOf("root", "")), logins("a change of password", request("root", "ssh-connection", "password", []byte{1}, str("old", "new"))), logins("a change without the new one", request("root", "ssh-connection", "password", []byte{1}, str("old"))),
		logins("a password with more", request("root", "ssh-connection", "password", []byte{0}, str("x"), []byte("more"))), logins("no password", request("root", "ssh-connection", "password")), logins("a password with a nul", passwordOf("root", "a\x00b")), logins("a password of 2000", passwordOf("root", strings.Repeat("p", 2000))),
		logins("none with more", request("root", "ssh-connection", "none", []byte("more"))), logins("methods there are not", request("root", "ssh-connection", "hostbased", str("ssh-rsa", "x", "h", "u", "s")), request("root", "ssh-connection", "gssapi-with-mic", num(0)), request("root", "ssh-connection", "nonsense"), request("root", "ssh-connection", ""), request("root", "ssh-connection", "gssapi-keyex"), request("root", "ssh-connection", "nonsense")),
		logins("keys", ask("root", oddKey(1)), ask("root", oddKey(0)), ask("root", oddKey(2)), ask("root", oddKey(0)), ask("root", oddKey(3)), ask("root", oddKey(4)), ask("root", oddKey(5)), ask("root", oddKey(6))),
		logins("the same key", many(7, ask("root", oddKey(1)))...), logins("a key that would do", many(8, ask("root", oddKey(0)))...),
		logins("a key and passwords", ask("root", oddKey(1)), wrong(1), ask("root", oddKey(2)), wrong(2), ask("root", oddKey(3)), wrong(3)),
		logins("a key that is none", request("root", "ssh-connection", "publickey", []byte{0}, str("ssh-ed25519", "junk")), request("root", "ssh-connection", "publickey", []byte{0}, str("nonsense", "junk"))),
		logins("a key of another kind", request("root", "ssh-connection", "publickey", []byte{0}, str("rsa-sha2-256", string(oddKey(0).PublicKey().Marshal())))), logins("a key with more", append(ask("root", oddKey(0)), 1)), logins("no key", request("root", "ssh-connection", "publickey")), logins("dss", request("root", "ssh-connection", "publickey", []byte{0}, str("ssh-dss", string(str("ssh-dss", "a", "b", "c", "d"))))),
		logins("sha1", request("root", "ssh-connection", "publickey", []byte{0}, str("ssh-rsa", string(str("ssh-rsa", "\x01\x00\x01", "\x00"+strings.Repeat("\xf1", 256)))))), logins("a small rsa key", request("root", "ssh-connection", "publickey", []byte{0}, str("rsa-sha2-256", string(str("ssh-rsa", "\x01\x00\x01", "\x00"+strings.Repeat("\xf1", 64)))))),
		{"login: with the key", func(o *odd) { o.exchange("").service(); o.send(o.signed("root", oddKey(0), false)); o.slow("signed") }},
		{"login: a bad signature", func(o *odd) {
			o.exchange("").service()
			o.send(o.signed("root", oddKey(0), true))
			o.slow("bad")
			o.send(o.signed("root", oddKey(0), true))
			o.slow("bad")
			o.send(o.signed("root", oddKey(0), false))
			o.slow("good")
		}},
		{"login: signed with another's key", func(o *odd) { o.exchange("").service(); o.send(o.signed("root", oddKey(1), false)); o.slow("signed") }},
		logins("the end of gssapi", msg(63), none("root"), msg(63)), logins("an answer to a request that is over", none("root"), msg(61, num(1), str("x"))), logins("an answer to nothing", msg(61, num(1), str("x"))), logins("global", global("keepalive@openssh.com", 1), none("root")), logins("open", opening("session", 1<<20, 1<<15), none("root")), logins("ping", msg(192, str("x")), none("root")), logins("ext-info", msg(7, num(0)), none("root")), logins("unknown", msg(77), msg(191), none("root")), logins("255", msg(255)), logins("zero", msg(0)), logins("a short ping", msg(192)),
		logins("success", msg(52), none("root")), logins("ignore", msg(2, str("x")), none("root")), logins("short", msg(50)), logins("newkeys", msg(21)), logins("debug", msg(4), none("root")), logins("disconnect", msg(1, num(14), str("No supported authentication methods available", ""))),
		{"login: new keys in it", func(o *odd) {
			o.exchange("").service()
			o.send(none("root"))
			o.see("none")
			o.offer("")
			o.see("kexinit")
			o.send(none("root"))
			o.see("none")
			o.send(passwordOf("root", oddPassword))
			o.slow("password")
		}},
		{"login: two at once", func(o *odd) {
			o.exchange("").service()
			o.send(wrong(1), wrong(2), passwordOf("root", oddPassword))
			o.slow("1")
			o.slow("2")
			o.slow("3")
		}},

		inside("login again", passwordOf("root", oddPassword), global("x", 1)), inside("service again", msg(5, str("ssh-userauth")), global("x", 1)), inside("service connection", msg(5, str("ssh-connection")), global("x", 1)), inside("ext-info", msg(7, num(0)), global("x", 1)), inside("unknown", msg(77), msg(191), msg(61, num(1), str("x"))), inside("255", msg(255)), inside("zero", msg(0)), inside("193", msg(193, str("x"))),
		inside("other data for no channel", msg(95, num(5, 1), str("x"))), inside("failed for no channel", msg(100, num(5)), global("x", 1)),
		inside("ping", msg(192, str("x")), msg(192)), inside("global requests", global("nonsense", 1), global("nonsense", 0), global("keepalive@openssh.com", 1), global("", 1), global("no-more-sessions@openssh.com", 1), opening("session", 1<<20, 1<<15)),
		inside("prove", global("hostkeys-prove-00@openssh.com", 1), global("hostkeys-prove-00@openssh.com", 1, str("junk")), global("hostkeys-prove-00@openssh.com", 1, []byte{0, 0}), global("hostkeys-prove-00@openssh.com", 1, str(string(oddKey(1).PublicKey().Marshal())))),
		inside("cancel", global("cancel-tcpip-forward", 1, str("127.0.0.1"), num(9999)), global("cancel-streamlocal-forward@openssh.com", 1, str("/tmp/x")), global("cancel-tcpip-forward", 1)), inside("listen", global("tcpip-forward", 1, str("localhost"), num(9998)), global("tcpip-forward", 1, str("localhost"), num(9998)), global("cancel-tcpip-forward", 1, str("localhost"), num(9998)), global("cancel-tcpip-forward", 1, str("localhost"), num(9998))),
		inside("listen badly", global("tcpip-forward", 1, str("localhost"), num(70000)), global("tcpip-forward", 1)), inside("listen on a socket", global("streamlocal-forward@openssh.com", 1, str("/tmp/odd.sock")), global("cancel-streamlocal-forward@openssh.com", 1, str("/tmp/odd.sock")), global("cancel-streamlocal-forward@openssh.com", 1, str("/tmp/odd.sock"))),
		inside("a short global request", msg(80)), inside("a global request with more", global("nonsense", 1, []byte("more"))), inside("replies", msg(81), msg(82), msg(81), global("x", 1)),
		inside("odd kinds", opening("nonsense", 1<<20, 1<<15), opening("", 1<<20, 1<<15), opening("x11", 1<<20, 1<<15, str("127.0.0.1"), num(1)), opening("forwarded-tcpip", 1<<20, 1<<15, tcp("x", 1)), opening("auth-agent@openssh.com", 1<<20, 1<<15), opening("tun@openssh.com", 1<<20, 1<<15, num(1, 0)), opening("tun@openssh.com", 1<<20, 1<<15, num(7, 0))),
		inside("small packets", opening("session", 1<<20, 1), opening("session", 0, 0)), inside("a session with more", opening("session", 1<<20, 1<<15, []byte("more"))), inside("a short open", msg(90)), inside("a short tunnel", opening("direct-tcpip", 1<<20, 1<<15)), inside("a tunnel with more", opening("direct-tcpip", 1<<20, 1<<15, tcp("127.0.0.1", 1), []byte{1})),
		inside("a closed port", opening("direct-tcpip", 1<<20, 1<<15, tcp("127.0.0.1", 9)), opening("direct-tcpip", 1<<20, 1<<15, tcp("localhost", 9)), opening("direct-tcpip", 1<<20, 1<<15, tcp("127.0.0.1", 0)), opening("direct-tcpip", 1<<20, 1<<15, tcp("127.0.0.1", 70000)), opening("direct-tcpip", 1<<20, 1<<15, tcp("::1", 9))),
		inside("no such socket", opening("direct-streamlocal@openssh.com", 1<<20, 1<<15, str("/tmp/none", ""), num(0)), opening("direct-streamlocal@openssh.com", 1<<20, 1<<15, str("/etc/passwd", ""), num(0)), opening("direct-streamlocal@openssh.com", 1<<20, 1<<15, str("none", ""), num(0))),
		inside("sessions", slices.Concat(many(11, opening("session", 1<<20, 1<<15)), [][]byte{msg(97, num(3)), opening("session", 1<<20, 1<<15)})...),
		inside("data for no channel", msg(94, num(5), str("x"))), inside("request for no channel", channelAsk(5, "exec", 1, str("id"))), inside("window for no channel", msg(93, num(5, 5)), global("x", 1)), inside("eof for no channel", msg(96, num(5))), inside("close for no channel", msg(97, num(5))), inside("confirm for no channel", msg(91, num(5, 5, 5, 5))), inside("failure for no channel", msg(92, num(5, 1), str("", ""))),
		inside("success for no channel", msg(99, num(5)), global("x", 1)), inside("other keys", kexInit(oddInit, 0)), inside("disconnect", msg(1, num(11), str("disconnected by user", ""))), inside("newkeys", msg(21)), inside("ignore", msg(2, str("x")), msg(2), msg(4), msg(3, num(1)), msg(3), global("x", 1)),
		{"connection: other keys, whole", func(o *odd) {
			o.login().exchange("")
			o.send(global("x", 1))
			o.see("global")
			o.exchange(strictC + ",ext-info-c")
			o.strict = false
			o.see("new keys")
		}},
		{"connection: work during a key exchange", func(o *odd) {
			o.login().open("session", 7)
			o.offer("")
			o.send(exec)
			o.see("exec between kexinit and ecdh")
		}},
		{"connection: ecdh from nowhere", func(o *odd) {
			o.login()
			o.send(msg(30, str("x")))
			o.see("ecdh")
			o.send(global("x", 1))
			o.see("global")
		}},

		onChannel("exec", exec, exec, msg(97, num(0))), onChannel("two programs", cat, exec, channelAsk(0, "shell", 1), channelAsk(0, "subsystem", 1, str("sftp")), channelAsk(0, "env", 1, str("LANG", "C")), channelAsk(0, "pty-req", 1, str("xterm"), num(80, 24, 0, 0), str("")), msg(94, num(0), str("data")), msg(96, num(0))),
		onChannel("unknown requests", channelAsk(0, "nonsense", 1), channelAsk(0, "nonsense", 0), channelAsk(0, "", 1), channelAsk(0, "subsystem", 1, str("nonsense")), channelAsk(0, "exit-status", 1, num(1)), channelAsk(0, "eow@openssh.com", 1), channelAsk(0, "xon-xoff", 1, []byte{1}), channelAsk(0, "keepalive@openssh.com", 1)),
		onChannel("signals", channelAsk(0, "signal", 1, str("TERM")), channelAsk(0, "break", 1, num(500)), cat, channelAsk(0, "signal", 1, str("NONSENSE")), channelAsk(0, "break", 1, num(500)), channelAsk(0, "window-change", 1, num(80, 24, 0, 0)), channelAsk(0, "signal", 1, str("TERM"))),
		onChannel("environment", channelAsk(0, "env", 1, str("LANG", "C")), channelAsk(0, "env", 1, str("LC_ODD", "x")), channelAsk(0, "env", 1, str("PATH", "/")), channelAsk(0, "env", 1, str("LD_PRELOAD", "/x")), channelAsk(0, "exec", 1, str("echo $LC_ODD"))), onChannel("a short env", channelAsk(0, "env", 1, str("LANG"))), onChannel("an env with more", channelAsk(0, "env", 1, str("LANG", "C", "x"))),
		onChannel("a short exec", channelAsk(0, "exec", 1)), onChannel("an exec with more", channelAsk(0, "exec", 1, str("echo hi"), []byte{1})), onChannel("a shell with more", channelAsk(0, "shell", 1, []byte{1})), onChannel("a short terminal", channelAsk(0, "pty-req", 1)), onChannel("window-change without a terminal", channelAsk(0, "window-change", 1, num(1, 1, 1, 1)), channelAsk(0, "window-change", 1)),
		onChannel("agent and x11", channelAsk(0, "auth-agent-req@openssh.com", 1), channelAsk(0, "auth-agent-req@openssh.com", 1), channelAsk(0, "x11-req", 1, []byte{0}, str("MIT-MAGIC-COOKIE-1", "00112233445566778899aabbccddeeff"), num(0)), channelAsk(0, "x11-req", 1)),
		onChannel("data too early", msg(94, num(0), str("early")), cat, msg(96, num(0))), onChannel("eof too early", msg(96, num(0)), cat), onChannel("eof twice", cat, msg(96, num(0)), msg(96, num(0))), onChannel("data after eof", cat, msg(96, num(0)), msg(94, num(0), str("late"))), onChannel("close at once", msg(97, num(0)), msg(97, num(0))), onChannel("close twice", cat, msg(97, num(0)), msg(97, num(0))),
		onChannel("other data", cat, msg(95, num(0, 1), str("x")), msg(95, num(0, 7), str("x")), msg(94, num(0), str("y")), msg(96, num(0))), onChannel("a short window", msg(93, num(0))), onChannel("a window too large", msg(93, num(0, 0xffffffff)), exec), onChannel("short data", cat, msg(94, num(0))), onChannel("data with more", cat, msg(94, num(0), str("x"), []byte{1})),
		onChannel("nobody waits for an answer", channelAsk(0, "exec", 0, str("echo hi"))), onChannel("an answer to nothing", msg(99, num(0)), msg(100, num(0)), exec), onChannel("confirmed again", msg(91, num(0, 1, 1, 1))), onChannel("failed again", msg(92, num(0, 1), str("", ""))), onChannel("a short request", msg(98, num(0))), onChannel("a request without a number", msg(98)),
		onChannel("a status", channelAsk(0, "exec", 1, str("exit 300"))), onChannel("a signal", channelAsk(0, "exec", 1, str("kill -9 $$"))), onChannel("a login shell of nothing", channelAsk(0, "exec", 1, str("")), msg(94, num(0), str("exit 4\n"))),
		{"channel: signals to a user's program", func(o *odd) {
			o.exchange("").service()
			o.send(passwordOf("ubuntu", oddPassword))
			o.want(52)
			o.open("session", 7)
			o.send(cat)
			o.see("cat")
			for _, s := range []string{"NONSENSE", "TERM"} {
				o.send(channelAsk(0, "signal", 1, str(s)))
				o.see(s)
			}
		}},
		{"channel: a byte at a time", func(o *odd) {
			o.login()
			o.send(opening("session", 100, 1))
			o.see("open")
			o.send(exec)
			o.see("exec")
		}},
		{"channel: more than the window", func(o *odd) {
			o.login().open("session", 7)
			o.send(channelAsk(0, "exec", 1, str("sleep 5")))
			o.see("exec")
			for range 66 {
				o.send(msg(94, num(0), str(strings.Repeat("x", 32768))))
			}
			o.send(global("x", 1))
			o.want(82)
			o.see("66 times 32 KiB, and it is still there")
		}},
		{"channel: a large piece", func(o *odd) {
			o.login().open("session", 7)
			o.send(channelAsk(0, "exec", 1, str("wc -c")))
			o.see("exec")
			o.send(msg(94, num(0), str(strings.Repeat("x", 40000))))
			o.see("40000 bytes")
			o.send(msg(96, num(0)))
			o.see("eof")
		}},
	}
	return cases
}

func (o *odd) exchangeUntilKeys(extra string) {
	o.greet()
	o.theirs = o.want(20)
	o.offer(extra)
	o.send(o.ecdhInit())
	o.finish()
}

// TestOddClients has the service answer clients that keep to no order just as OpenSSH's server does.
func TestOddClients(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	const file = "testdata/sshd.txt"
	b, _ := os.ReadFile(file)
	want := map[string]string{}
	for part := range strings.SplitSeq(string(b), "\n= ") {
		name, text, _ := strings.Cut(strings.TrimPrefix(part, "= "), "\n")
		want[name] = strings.TrimRight(text, "\n")
	}
	got := sync.Map{}
	d := oddMachine(t)
	turn := make(chan struct{}, 24)
	t.Run("all", func(t *testing.T) {
		for _, c := range oddCases() {
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				turn <- struct{}{}
				defer func() { <-turn }()
				text := ""
				for range 3 { // a busy machine may answer after we have stopped waiting
					text = oddTry(t, d, c)
					if *sshd != "" || text == want[c.name] || t.Failed() {
						break
					}
				}
				got.Store(c.name, text)
				if *sshd == "" && text != want[c.name] {
					t.Errorf("OpenSSH's:\n%s\nours:\n%s", want[c.name], text)
				}
			})
		}
	})
	if *sshd != "" {
		var out strings.Builder
		for _, c := range oddCases() {
			text, _ := got.Load(c.name)
			fmt.Fprintf(&out, "= %s\n%s\n", c.name, text)
		}
		if err := os.WriteFile("sshd.txt", []byte(out.String()), 0o644); err != nil { //nolint:gosec // test data
			t.Fatal(err)
		}
	}
}

func oddTry(t *testing.T, d svc.Deps, c oddCase) string {
	var nc net.Conn
	var err error
	if *sshd != "" {
		if nc, err = net.Dial("tcp", *sshd); err != nil {
			t.Fatal(err)
		}
	} else {
		nc = oddServer(t, d)
	}
	defer nc.Close()
	o := newOdd(t, nc)
	c.do(o)
	return settled(strings.TrimRight(o.out.String(), "\n"))
}

// settled puts the end of a program's output before its status: sshd sends them in either order.
func settled(s string) string {
	l := strings.Split(s, "\n")
	for i := 1; i < len(l); i++ {
		if strings.HasPrefix(l[i], "< 96 ") && strings.HasPrefix(l[i-1], "< 98 ") {
			l[i-1], l[i] = l[i], l[i-1]
		}
	}
	return strings.Join(l, "\n")
}

// oddMachine knows one password and one key.
func oddMachine(t *testing.T) svc.Deps {
	d := deps(t)
	d.Access = access.New(access.Options{})
	from := netip.MustParseAddr("127.0.0.1")
	for _, user := range []string{"root", "nosuch", "ubuntu", ""} {
		d.Access.Set(from, user, oddPassword)
		d.Access.AddKey(from, user, gossh.FingerprintSHA256(oddKey(0).PublicKey()))
	}
	return d
}

func oddServer(t *testing.T, d svc.Deps) net.Conn {
	c, log, done := serve(t, d, nil)
	t.Cleanup(func() {
		done()
		if l := log.Events(event.Internal); len(l) > 0 {
			t.Errorf("%+v", l)
		}
	})
	return c
}
