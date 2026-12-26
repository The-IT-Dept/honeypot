package world

import (
	"fmt"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

// Share is a directory that the rsync daemon offers.
type Share struct {
	Name, Comment, Dir string
	Public             bool // no password is asked for
	Writable           bool // anybody may leave things there
}

// Shares are the modules of /etc/rsyncd.conf. The weights are the ones that anybody may copy. On most
// installs somebody has also opened a place for scratch files to all, which is what those who drop things look for.
// The file server has what it exports.
func Shares(m *identity.Machine) []Share {
	pl := placesOf(m)
	s, say := m.Story, func(what string, choices ...string) string { return m.Pick("rsync/"+what, choices...) }
	name := func(meaning string) string { return s.Name(story.Module, meaning) }
	l := []Share{
		{name("models"), say("models", "model weights (read only)", s.Codename(0)+" weights", "released models, read only", s.Team+" models", "weights for the other nodes", "ro copy of "+telemetry.ModelsDir(m)), telemetry.ModelsDir(m), true, false},
		{name("checkpoints"), say("checkpoints", "training checkpoints", s.Codename(0)+" checkpoints", "ckpt sync between nodes", "checkpoints, ask "+s.People[2].First, "current runs"), pl.Ckpt, false, true},
		{name("datasets"), say("datasets", "tokenised datasets", "training data", "corpora for "+s.Codename(0), "shards, do not edit", s.Team+" data"), pl.Data, false, true},
		{name("homes"), say("homes", "nightly home backups", "home directories", "/home for "+s.Host("backup"), "user data", "homes, "+s.Hostname), "/home", false, true},
	}
	if m.Role == "storage" {
		l = []Share{l[0], l[1], l[3]}
		l[0].Dir, l[1].Dir, l[2].Dir = "/export/models", "/export/models/ckpt", "/export/home"
		return l
	}
	if m.Seed.Int("rsync/open", 4) > 0 {
		l = append(l, Share{name("scratch"), say("scratch", "scratch space", "shared scratch, cleaned on Sundays", "drop files here", "temporary, no backup", "tmp for "+s.Team), pl.Scratch, true, true})
	}
	return l
}

// RsyncGreeting is what both sides of rsync 3.2 on Ubuntu begin with.
const RsyncGreeting = "@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n"

// RsyncPassword is that of backup in /etc/rsyncd.secrets.
func RsyncPassword(m *identity.Machine) string { return Token(m.Seed, "rsync/secret", alnum, 20) }

// MaintPassword is what Ubuntu's MySQL package made up for debian-sys-maint. It is in /etc/mysql/debian.cnf, for root.
func MaintPassword(m *identity.Machine) string { return Token(m.Seed, "mysql/maint", alnum, 16) }

func rsyncConf(m *identity.Machine) string {
	var b strings.Builder
	for _, x := range Shares(m) {
		fmt.Fprintf(&b, "\n[%s]\n\tcomment = %s\n\tpath = %s\n\tread only = %s\n", x.Name, x.Comment, x.Dir, pick(x.Writable, "no", "yes"))
		if !x.Public {
			b.WriteString("\tauth users = backup\n\tsecrets file = /etc/rsyncd.secrets\n")
		}
	}
	return b.String()
}
