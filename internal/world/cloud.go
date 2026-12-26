package world

import (
	"cmp"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // see Object
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
)

// This file is what the organisation has at other people's services: what its account with Amazon holds, and what its
// keys for the rest are. internal/accounts answers for it.

// Object is a file in one of the organisation's buckets.
type Object struct {
	Key  string
	Size int64
	At   time.Time
	Head func() []byte // the first of it, which is all where it is as long as Size
	Sum  string        // its MD5, where Head takes long enough that it is worked out once
}

// Bucket is one of the organisation's.
type Bucket struct {
	Name, What string // what it is for: "checkpoints", "models", "backups" or "terraform"
	Made       time.Time
	Objects    []Object
}

// AWSAccount is the number of the organisation's account.
func AWSAccount(m *identity.Machine) string { return m.Seed.Digits("aws/account", 12) }

// NodeRole is what an instance is allowed to do with the keys that its metadata service gives it, by the role's name.
func NodeRole(m *identity.Machine) string { return "gpu-node-" + strings.SplitN(m.Hostname, "-", 2)[0] }

// Keys are a pair of Amazon's, with the token that goes with those that last a few hours.
type Keys struct{ ID, Secret, Token string }

// NodeKeys are those of the role.
func NodeKeys(m *identity.Machine) Keys {
	return Keys{"ASIA" + Token(m.Seed, "aws/role", base32, 16), Token(m.Seed, "aws/role/secret", alnum+"+/", 40), Token(m.Seed, "aws/session", alnum+"+/", 340) + "=="}
}

// MadeKeys are keys that somebody made in the account, or for a session of a role. Whose they are is in them: a visitor who made
// them on one day and comes back from elsewhere is known by them, and nothing has to be remembered. n tells those of one
// name apart.
func MadeKeys(m *identity.Machine, kind, name string, n int) Keys {
	h := m.Seed.Hex(fmt.Sprintf("aws/made/%s/%s/%d", kind, name, n), 20)
	raw, _ := hex.DecodeString(h[:10])
	body := base32Text(raw) + base32Text(sealed(m, raw)) // eight letters and eight that only this account would put after them
	k := Keys{ID: kind + body}
	k.Secret, k.Token = secretOf(m, k.ID)
	return k
}

// Known gives the keys that go with an ID which MadeKeys made.
func Known(m *identity.Machine, id string) (Keys, bool) {
	if len(id) != 20 || id[:4] != "AKIA" && id[:4] != "ASIA" {
		return Keys{}, false
	}
	raw := base32Raw(id[4:12])
	if raw == nil || base32Text(sealed(m, raw)) != id[12:] {
		return Keys{}, false
	}
	k := Keys{ID: id}
	k.Secret, k.Token = secretOf(m, id)
	return k, true
}

func secretOf(m *identity.Machine, id string) (secret, token string) {
	secret = Token(m.Seed, "aws/made/secret/"+id, alnum+"+/", 40)
	if id[:4] == "ASIA" {
		token = "IQoJb3JpZ2luX2Vj" + Token(m.Seed, "aws/made/token/"+id, alnum+"+/", 700) + "=="
	}
	return secret, token
}

func sealed(m *identity.Machine, raw []byte) []byte {
	h := hmac.New(sha256.New, []byte(m.Seed.Hex("aws/made", 64)))
	h.Write(raw)
	return h.Sum(nil)[:5]
}

// base32Text writes five bytes as eight letters, and base32Raw reads them.
func base32Text(b []byte) string {
	var n uint64
	for _, x := range b {
		n = n<<8 | uint64(x)
	}
	s := make([]byte, 8)
	for i := range s {
		s[7-i] = base32[n>>(5*i)&31]
	}
	return string(s)
}

func base32Raw(s string) []byte {
	var n uint64
	for _, c := range s {
		i := strings.IndexRune(base32, c)
		if i < 0 {
			return nil
		}
		n = n<<5 | uint64(i)
	}
	return []byte{byte(n >> 32), byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

// GitHubToken is the deployment user's.
func GitHubToken(m *identity.Machine) string { return "ghp_" + Token(m.Seed, "github", alnum, 36) }

func init() {
	bait.Register(func(m *identity.Machine) []bait.Item {
		k := NodeKeys(m)
		return []bait.Item{{Name: "GitHub token", Value: GitHubToken(m)}, {Name: "AWS access key of the instance", Value: k.ID}, {Name: "AWS secret key of the instance", Value: k.Secret}}
	})
}

// CheckpointBucket is where the runs are copied to, as root's history says.
func CheckpointBucket(m *identity.Machine) string {
	return strings.SplitN(m.Domain, ".", 2)[0] + "-ckpt"
}

// ModelBucket is what the website's settings call its bucket.
func ModelBucket(m *identity.Machine) string { return m.Story.Name(story.Bucket, "models") }

// BucketNames are the names of Buckets.
func BucketNames(m *identity.Machine) []string {
	l := []string{CheckpointBucket(m), ModelBucket(m), m.Story.Name(story.Bucket, "backups"), m.Story.Name(story.Bucket, "config")}
	slices.Sort(l)
	return slices.Compact(l)
}

var inCloud kept[bucketsOf, []Bucket]

type bucketsOf struct {
	which
	backup int64 // when the last one was made
}

// Buckets are those of the account, by name. What is in them is what is on the machine, where it is there too. The
// objects are not the caller's to change.
func Buckets(m *identity.Machine, now time.Time) []Bucket {
	night := now.UTC().Truncate(24 * time.Hour).Add(time.Duration(60+m.Seed.Int("aws/backup/at", 240)) * time.Minute)
	if night.After(now) {
		night = night.AddDate(0, 0, -1)
	}
	return slices.Clone(inCloud.of(bucketsOf{whichOf(m), night.Unix()}, func() []Bucket { return listBuckets(unrestarted(m), night) }))
}

func listBuckets(m *identity.Machine, night time.Time) []Bucket {
	pl, run := placesOf(m), trained(m)
	since := func(what string, days int) time.Time { // the account is older than the machine
		return m.Installed.Add(-time.Duration(days*24*3600+m.Seed.Int("aws/bucket/"+what, 90*24*3600)) * time.Second).Truncate(time.Second)
	}
	var ckpt, held []Object
	for _, f := range raidFiles(m) {
		if name, ok := strings.CutPrefix(f.path, pl.Ckpt+"/"); ok {
			ckpt = append(ckpt, Object{Key: name, Size: f.size, At: f.at.Add(41 * time.Minute).Truncate(time.Second), Head: f.head})
		}
	}
	ckpt = append(ckpt, text(RunOf(m)+"/config.yaml", run.begun.Add(41*time.Minute), "data: "+run.set+"\nsave_every: 2000\nsteps: 600000\n"))
	at := since("model files", 1)
	name := shared(m)[m.Seed.Int("aws/model", len(shared(m)))]
	_, small := published(name)
	for i, f := range modelBlobs(m, name) {
		held = append(held, Object{Key: name + "/" + f.path, Size: f.size, At: at.Add(time.Duration(i*23) * time.Second), Head: f.head})
	}
	for f, s := range small {
		held = append(held, text(name+"/"+f, at, s))
	}
	b := Bait(m)
	var dumps []Object
	db := AppDB(m)
	for i := range 14 {
		t := night.AddDate(0, 0, -i)
		key := db + "/" + t.Format("2006/01/02/") + db + "-" + t.Format("20060102") + ".dump"
		dump := func() []byte { return AppDump(m, t) }
		made := dump()
		dumps = append(dumps, Object{Key: key, Size: int64(len(made)), At: t.Add(2 * time.Second), Head: dump, Sum: fmt.Sprintf("%x", md5.Sum(made))}) //nolint:gosec // it is what the service calls an ETag
	}
	state := fmt.Sprintf(`{
  "version": 4,
  "terraform_version": "1.14.2",
  "serial": %d,
  "lineage": %q,
  "outputs": {},
  "resources": [
    {
      "mode": "managed",
      "type": "aws_iam_access_key",
      "name": "checkpoints",
      "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
      "instances": [
        {
          "schema_version": 0,
          "attributes": {
            "id": %q,
            "secret": %q,
            "status": "Active",
            "user": %q
          }
        }
      ]
    },
    {
      "mode": "managed",
      "type": "aws_secretsmanager_secret_version",
      "name": "registry",
      "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
      "instances": [
        {
          "schema_version": 0,
          "attributes": {
            "secret_id": "registry",
            "secret_string": "{\"username\":\"ci\",\"password\":\"%s\"}"
          }
        }
      ]
    }
  ],
  "check_results": null
}
`, 20+m.Seed.Int("aws/tf/serial", 300), m.Seed.UUID("aws/tf/lineage"), b.AWSID, b.AWSSecret, Staff(m)[2], b.Registry)
	out := []Bucket{
		{CheckpointBucket(m), "checkpoints", since("checkpoints", 30), ckpt},
		{ModelBucket(m), "models", since("models", 60), held},
		{m.Story.Name(story.Bucket, "backups"), "backups", since("backups", 90), dumps},
		{m.Story.Name(story.Bucket, "config"), "terraform", since("terraform", 120), []Object{text(m.Pick("aws/tf/key", "terraform.tfstate", "prod/terraform.tfstate", "infra/terraform.tfstate", "aws/terraform.tfstate"), since("state", 0), state)}},
	}
	for _, x := range out {
		slices.SortFunc(x.Objects, func(a, b Object) int { return cmp.Compare(a.Key, b.Key) })
	}
	slices.SortFunc(out, func(a, b Bucket) int { return cmp.Compare(a.Name, b.Name) })
	return slices.CompactFunc(out, func(a, b Bucket) bool { return a.Name == b.Name })
}

func text(key string, at time.Time, s string) Object {
	return Object{Key: key, Size: int64(len(s)), At: at.Truncate(time.Second), Head: func() []byte { return []byte(s) }}
}

// AppDump is what pg_dump -Fc made of the application's database at a time. The package that has the tables sets it.
var AppDump = func(*identity.Machine, time.Time) []byte { return nil }

// ModelFiles are the small files of the model that is served here, and the sizes of its weights by name.
func ModelFiles(name string) (sizes map[string]int64, small map[string]string) {
	if !slices.Contains(downloads, name) {
		return nil, nil
	}
	l, small := published(name)
	sizes = map[string]int64{}
	for _, f := range l {
		sizes[f.path] = f.size
	}
	return sizes, small
}

// WeightsOf is the start of a file of weights that are not on the machine: a valid header, then noise.
func WeightsOf(m *identity.Machine, name string) []byte {
	seed := m.Seed
	h := "{\"__metadata__\":{\"format\":\"pt\"}"
	var off int64
	layer := seed.Int("layer/"+name, 60)
	for _, t := range []string{"input_layernorm.weight", "self_attn.q_proj.weight", "self_attn.k_proj.weight", "self_attn.v_proj.weight", "self_attn.o_proj.weight", "mlp.gate.weight"} {
		n := int64(4096 * 7168 * 2)
		h += fmt.Sprintf(",\"model.layers.%d.%s\":{\"dtype\":\"BF16\",\"shape\":[4096,7168],\"data_offsets\":[%d,%d]}", layer, t, off, off+n)
		off += n
	}
	h += "}"
	for len(h)%8 != 0 {
		h += " "
	}
	b := binary.LittleEndian.AppendUint64(make([]byte, 0, 256<<10), uint64(len(h)))
	b = append(b, h...)
	n := len(b)
	b = b[:cap(b)]
	noise(seed.Rand("weights/"+name), b[n:])
	return b
}

// GitHubHosts is the file in which the client of GitHub keeps a token.
func GitHubHosts(m *identity.Machine) string {
	u := GitHubUser(m)
	return "github.com:\n    users:\n        " + u + ":\n            oauth_token: " + GitHubToken(m) + "\n    git_protocol: https\n    oauth_token: " + GitHubToken(m) + "\n    user: " + u + "\n"
}

// GitHubUser is what the deployment user is called there.
func GitHubUser(m *identity.Machine) string {
	return strings.ReplaceAll(Staff(m)[2], "_", "-") + "-" + m.Story.Short
}

// Basic is what a client sends for a name and a password.
func Basic(user, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
}

// GoogleAccount is the service account whose key the website may have, and the project that it is of.
func GoogleAccount(m *identity.Machine) (mail, project string) {
	project = fmt.Sprintf("%s-%06d", strings.SplitN(m.Domain, ".", 2)[0], 100000+m.Seed.Int("web/gcp/project", 900000))
	return Staff(m)[2] + "@" + project + ".iam.gserviceaccount.com", project
}
