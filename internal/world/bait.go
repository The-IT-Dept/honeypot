package world

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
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
	blob := sshString(sshString(nil, "ssh-ed25519"), pub)
	check := m.Seed.Rand("sshkey/check/" + label).Uint32()
	inner := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, check), check)
	inner = sshString(sshString(sshString(sshString(inner, "ssh-ed25519"), pub), string(k)), comment)
	for i := byte(1); len(inner)%8 != 0; i++ {
		inner = append(inner, i)
	}
	file := []byte("openssh-key-v1\x00")
	file = sshString(sshString(sshString(file, "none"), "none"), "")
	file = binary.BigEndian.AppendUint32(file, 1)
	file = sshString(sshString(file, string(blob)), string(inner))
	var b strings.Builder
	b.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for e := base64.StdEncoding.EncodeToString(file); e != ""; {
		n := min(70, len(e))
		b.WriteString(e[:n] + "\n")
		e = e[n:]
	}
	b.WriteString("-----END OPENSSH PRIVATE KEY-----\n")
	return b.String(), fmt.Sprintf("ssh-ed25519 %s %s\n", base64.StdEncoding.EncodeToString(blob), comment)
}
