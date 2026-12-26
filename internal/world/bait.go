package world

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/xcrypto/hostkey"
)

// Secrets are the pretend credentials left about the machine. They are made from the seed, look right, and open nothing.
type Secrets struct {
	HF, AWSID, AWSSecret, WandB, DBPassword, Registry, JWT, GitLab, S3ID, S3Secret, KubeToken, IPMI string
}

const (
	alnum  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)

// Token returns n characters of alphabet that depend only on the seed and label.
func Token(s identity.Seed, label, alphabet string, n int) string {
	return token(s.Rand("token/"+label), alphabet, n)
}

func token(r *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(b)
}

// Bait returns the machine's pretend credentials.
func Bait(m *identity.Machine) Secrets {
	s := m.Seed
	word := s.Pick("bait/word", "Granite", "Lantern", "Cobalt", "Harrier", "Juniper", "Monsoon")
	return Secrets{HF: "hf_" + Token(s, "hf", alnum[:52], 34), AWSID: "AKIA" + Token(s, "aws/id", base32, 16), AWSSecret: Token(s, "aws/secret", alnum+"+/", 40),
		WandB: s.Hex("bait/wandb", 40), DBPassword: word + "-" + Token(s, "db", alnum, 10), Registry: Token(s, "registry", alnum, 24), JWT: s.Hex("bait/jwt", 64),
		GitLab: "glpat-" + Token(s, "gitlab", alnum+"_-", 20), S3ID: Token(s, "s3/id", base32[:26]+"0123456789", 20), S3Secret: Token(s, "s3/secret", alnum, 40),
		KubeToken: Token(s, "kube/a", "abcdefghijklmnopqrstuvwxyz0123456789", 6) + "." + Token(s, "kube/b", "abcdefghijklmnopqrstuvwxyz0123456789", 16), IPMI: word + s.Digits("ipmi", 4) + "!"}
}

// KestraPassword opens Kestra here, for admin@ and the machine's domain.
func KestraPassword(m *identity.Machine) string {
	return m.Seed.Pick("kestra/word", "Lattice", "Harbour", "Quartz", "Tundra", "Saffron", "Meridian") + Token(m.Seed, "kestra/password", alnum, 8) + m.Seed.Digits("kestra/digits", 2)
}

// sshString is a length-prefixed string of the SSH wire format.
func sshString(b []byte, v string) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(v))), v...)
}

// SSHKey makes an Ed25519 key pair for label: an OpenSSH private key file and its public line. No server knows it. It
// is written by hand because the library's version has random padding, and the file must not change between restarts.
func SSHKey(m *identity.Machine, label, comment string) (private, public string) {
	raw, _ := hex.DecodeString(m.Seed.Hex("sshkey/"+label, 64))
	k := ed25519.NewKeyFromSeed(raw)
	pub := string(k[32:])
	blob := string(sshString(sshString(nil, "ssh-ed25519"), pub))
	return keyFile(blob, comment, m.Seed.Rand("sshkey/check/"+label).Uint32(), "ssh-ed25519", pub, string(k)), fmt.Sprintf("ssh-ed25519 %s %s\n", base64.StdEncoding.EncodeToString([]byte(blob)), comment)
}

// keyFile is an OpenSSH private key file: the public blob, then the fields of the private half.
func keyFile(blob, comment string, check uint32, fields ...string) string {
	inner := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, check), check)
	for _, f := range append(fields, comment) {
		inner = sshString(inner, f)
	}
	for i := byte(1); len(inner)%8 != 0; i++ {
		inner = append(inner, i)
	}
	file := []byte("openssh-key-v1\x00")
	file = sshString(sshString(sshString(file, "none"), "none"), "")
	file = binary.BigEndian.AppendUint32(file, 1)
	file = sshString(sshString(file, blob), string(inner))
	var b strings.Builder
	b.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for e := base64.StdEncoding.EncodeToString(file); e != ""; {
		n := min(70, len(e))
		b.WriteString(e[:n] + "\n")
		e = e[n:]
	}
	b.WriteString("-----END OPENSSH PRIVATE KEY-----\n")
	return b.String()
}

// hostPrivate is the private file beside a line of hostkey.PublicFile. The public half in it is the server's, which is
// what ssh-keygen -y and -l print; the secret numbers are noise of the right length.
func hostPrivate(m *identity.Machine, public string) string {
	f := strings.Fields(public)
	blob, _ := base64.StdEncoding.DecodeString(f[1])
	var parts []string
	for b := blob; len(b) >= 4; {
		n := min(int(binary.BigEndian.Uint32(b)), len(b)-4)
		parts = append(parts, string(b[4:4+n]))
		b = b[4+n:]
	}
	r := m.Seed.Rand("sshkey/host/" + f[0])
	number := func(n int) string { // positive, with its top bit set and so a zero before it
		b := make([]byte, n+1)
		noise(r, b[1:])
		b[1] |= 0x80
		b[n] |= 1
		return string(b)
	}
	fields := parts
	switch f[0] {
	case "ssh-rsa": // parts are the type, e and n
		n := (len(parts[2]) - 1) / 2
		fields = []string{parts[0], parts[2], parts[1], number(2*n - 1), number(n), number(n), number(n)}
	case "ssh-ed25519":
		fields = append(fields, number(32)[1:]+parts[1])
	default:
		fields = append(fields, number(32))
	}
	return keyFile(string(blob), "root@"+m.Hostname, r.Uint32(), fields...)
}

// hostKeys lays out the keys of the SSH server. That of RSA takes a while to make, and is when somebody reads it; how long
// its files are is known before.
func (b *builder) hostKeys(at time.Time) {
	t, m := b.t, b.m
	must := func(s string, err error) string {
		if err != nil {
			panic(err) // from a seed that is the same at every start, so a test would have seen it
		}
		return s
	}
	for _, k := range hostkey.Kinds {
		p := "/etc/ssh/ssh_host_" + k + "_key"
		if k != "rsa" {
			line := must(hostkey.PublicFile(m, k))
			t.File(p, 0o600, at, hostPrivate(m, line))
			t.File(p+".pub", 0o644, at, line)
			continue
		}
		slow := func() bool { return !hostkey.Has(m) }
		read := func() string { return must(hostkey.PublicFile(m, k)) }
		like := must(hostkey.LikeRSA(m))
		t.Add(p, &vfs.Node{Mode: 0o600, MTime: at, Size: int64(len(hostPrivate(m, like))), More: &vfs.More{Slow: slow}, Gen: func(time.Time) []byte { return []byte(hostPrivate(m, read())) }})
		t.Add(p+".pub", &vfs.Node{Mode: 0o644, MTime: at, Size: int64(len(like)), More: &vfs.More{Slow: slow}, Gen: func(time.Time) []byte { return []byte(read()) }})
	}
}

// The keys of model providers that the machine's programs share, whichever file or service one is found in.

// OpenAIKey is the key of the organisation's account with OpenAI.
func OpenAIKey(m *identity.Machine) string {
	return "sk-proj-" + Token(m.Seed, "web/openai", alnum, 74) + "T3BlbkFJ" + Token(m.Seed, "web/openai/2", alnum, 74)
}

// AnthropicKey is that of its account with Anthropic.
func AnthropicKey(m *identity.Machine) string {
	return "sk-ant-api03-" + Token(m.Seed, "web/anthropic", alnum, 93) + "AA"
}

// GatewayKey opens the machine's own models.
func GatewayKey(m *identity.Machine) string { return "sk-" + Token(m.Seed, "web/gateway", alnum, 32) }
