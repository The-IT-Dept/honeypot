package world

import (
	"encoding/base64"
	"strings"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/identity"
)

func init() { bait.Register(lures) }

// lures are the credentials in the files of the machine, by the names that its owner is told of them by.
func lures(m *identity.Machine) []bait.Item {
	b := Bait(m)
	l := []bait.Item{{Name: "database password", Value: b.DBPassword}, {Name: "Hugging Face token", Value: b.HF}, {Name: "AWS access key", Value: b.AWSID}, {Name: "AWS secret key", Value: b.AWSSecret},
		{Name: "Weights & Biases key", Value: b.WandB}, {Name: "registry password", Value: b.Registry}, {Name: "registry password", Value: base64.StdEncoding.EncodeToString([]byte("ci:" + b.Registry))}, {Name: "JWT secret", Value: b.JWT},
		{Name: "GitLab token", Value: b.GitLab}, {Name: "object store access key", Value: b.S3ID}, {Name: "object store secret key", Value: b.S3Secret}, {Name: "cluster token", Value: b.KubeToken}, {Name: "IPMI password", Value: b.IPMI},
		{Name: "rsync password", Value: RsyncPassword(m)}, {Name: "MySQL maintenance password", Value: MaintPassword(m)}, {Name: "cluster admin's service account token", Value: whole(adminText(m))}}
	staff := Staff(m)[0]
	for _, x := range [][2]string{{"user/" + staff + "/node", staff}, {"jenkins", "jenkins"}} {
		private, public := SSHKey(m, x[0], "")
		k, _, _, _, err := gossh.ParseAuthorizedKey([]byte(public))
		if lines := strings.Split(private, "\n"); err == nil && len(lines) > 4 { // the line with the secret number in it
			l = append(l, bait.Item{Name: "SSH private key of " + x[1], Value: lines[4], Key: gossh.FingerprintSHA256(k)})
		}
	}
	return l
}

// whole cuts a text to where its form in base 64 does not depend on what follows.
func whole(s string) string { return s[:len(s)/3*3] }
