package world

import (
	"archive/tar"
	"crypto/md5" //nolint:gosec // the protocol of the store says so
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/big"
	"github.com/the-it-dept/honeypot/internal/git"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Stored is what the object store has under a key.
type Stored struct {
	Key  string
	Size int64
	At   time.Time
	Text string    // of one small enough to be read
	Disk string    // where the same file is on the first machine
	Made vfs.Maker // or what makes it
}

// Tracked is what the runs of MLflow left in the object store, and in which bucket. Its service says so, because it has
// the runs.
var Tracked func(m *identity.Machine, now time.Time) (bucket string, l []Stored)

// Pushed are all repositories of the git server, that of the web site too, which its service makes.
var Pushed func(m *identity.Machine, first *vfs.Tree) []*Project

const (
	wholePart = 16 << 20 // what is longer than this is sent in parts
	stockPart = 1 << 30  // which were as long as this, for what everybody finds
	fewShards = 4        // of the big run's data are in the store, for tests
)

// Parts is in how many parts it was sent, or 0 if it was at once.
func (o Stored) Parts() int64 {
	if o.Size <= wholePart {
		return 0
	}
	return (o.Size + stockPart - 1) / stockPart
}

// ETag is what clients compare what they got with: the MD5 of what was sent at once, and something that they know not to
// compare for what came in parts.
func (o Stored) ETag(m *identity.Machine, bucket string) string {
	if n := o.Parts(); n > 0 {
		return fmt.Sprintf("%s-%d", m.Seed.Hex("minio/etag/"+bucket+"/"+o.Key, 32), n)
	}
	b := []byte(o.Text)
	if o.Made != nil {
		b = make([]byte, o.Size)
		o.Made.Fill(b, 0, 0)
	}
	h := md5.Sum(b) //nolint:gosec // as above
	return hex.EncodeToString(h[:])
}

// Objects are the buckets of the object store and what everybody finds in them.
func Objects(m *identity.Machine, now time.Time) map[string][]Stored {
	f, b := m.Front(), Bait(m)
	at := func(h int) time.Time {
		return m.Installed.Add(time.Duration(h) * time.Hour).UTC().Truncate(time.Millisecond)
	}
	text := func(key string, at time.Time, s string) Stored {
		return Stored{Key: key, Size: int64(len(s)), At: at, Text: s}
	}
	day := now.Truncate(24 * time.Hour).Add(2*time.Hour + 14*time.Minute)
	out := map[string][]Stored{
		"backups": {text("env/mlflow.env", at(90), "DATABASE_URL=postgresql://mlflow:"+b.DBPassword+"@"+m.Story.Host("head")+":5432/mlflow\nAWS_ACCESS_KEY_ID="+b.AWSID+"\nAWS_SECRET_ACCESS_KEY="+b.AWSSecret+"\n"),
			text("env/registry.env", at(91), "REGISTRY_USER="+Puller+"\nREGISTRY_PASSWORD="+b.Registry+"\n")},
		"datasets": {text("README.md", at(40), "# "+m.Pick("datasets/title", "datasets", "data", "corpora", "shards", m.Story.Slug+" data")+"\n\n"+m.Pick("datasets/what", "Tokenised shards", "Shards, tokenised", "Token files for training", "What the trainer reads", "Packed shards, one directory per corpus")+". "+m.Pick("datasets/rule", "Do not edit in place", "Read only please", "New versions get a new directory", "Ask before you delete anything", "Nothing here is backed up")+".\n")},
	}
	for i := range 7 {
		d := day.AddDate(0, 0, -i)
		x := nightly(f, d)
		out["backups"] = append(out["backups"], Stored{Key: "postgres/mlflow-" + d.Format("2006-01-02") + ".sql.gz", Size: x.Size(), At: d, Made: x})
	}
	// The big ones are copies of what is on the disk of the first machine.
	copied := func(bucket, dir string, few int) {
		n := 0
		for _, x := range raidFiles(f) {
			if path.Dir(x.path) != dir || n == few {
				continue
			}
			t := x.at.UTC().Truncate(time.Second)
			if t.Before(m.Installed) { // it was brought here when there was a bucket for it
				t = at(3).Add(time.Duration(n)*4*time.Minute + time.Duration(m.Seed.Int("minio/"+path.Base(x.path), 90_000))*time.Millisecond)
			}
			o := Stored{Key: path.Base(dir) + "/" + path.Base(x.path), Size: x.size, At: t, Disk: x.path, Made: x.body, Text: string(x.text)}
			if x.text != nil {
				o.Size = int64(len(x.text))
			}
			out[bucket] = append(out[bucket], o)
			n++
		}
	}
	served := Served(f)
	copied("models", telemetry.ModelsDir(f)+"/"+served, -1)
	_, small := published(served)
	for _, name := range sortedKeys(small) {
		out["models"] = append(out["models"], text(served+"/"+name, models(f)[served].Add(-time.Minute).UTC().Truncate(time.Second), small[name]))
	}
	copied("datasets", CorpusOf(f), fewShards)
	if m.Serves() { // the site's, where MLflow and Terraform keep what they have
		out["terraform"] = []Stored{text("state/site.tfstate", at(200), TerraformState(m))}
		if Tracked != nil {
			bucket, l := Tracked(m, now)
			out[bucket] = l
		}
	}
	return out
}

// striped is a part of an object as the store keeps it on its only drive: a sum of 32 bytes before each MiB.
type striped struct {
	of  vfs.Maker
	off int64 // where in the object the part begins
	key uint64
}

const (
	stripe    = 1 << 20
	stripeSum = 32
	inlined   = 128 << 10 // what is shorter is in the file that tells about it
)

func stripedSize(n int64) int64 { return n + (n+stripe-1)/stripe*stripeSum }

// Fill implements vfs.Maker.
func (s striped) Fill(b []byte, off int64, mark uint64) {
	for len(b) > 0 {
		block, in := off/(stripe+stripeSum), off%(stripe+stripeSum)
		var n int64
		if in < stripeSum {
			h := sha256.Sum256(binary.LittleEndian.AppendUint64(binary.LittleEndian.AppendUint64(nil, s.key), uint64(s.off+block))) //nolint:gosec // not negative
			n = int64(copy(b, h[in:]))
		} else {
			n = min(int64(len(b)), stripe+stripeSum-in)
			s.of.Fill(b[:n], s.off+block*stripe+in-stripeSum, mark)
		}
		b, off = b[n:], off+n
	}
}

// ObjectMeta is the file xl.meta of an object, and the directory beside it that has its parts, or "" if the object is in
// the file itself.
func ObjectMeta(m *identity.Machine, bucket, key, etag string, size, parts, each int64, at time.Time, data []byte) (meta []byte, dir string) {
	where := bucket + "/" + key
	id, now := m.Own().UUID("minio/data/"+where), at.UnixNano()
	raw, _ := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	var o []byte
	str := func(s string) {
		if len(s) < 32 {
			o = append(o, 0xa0|byte(len(s))) //nolint:gosec // as checked
		} else {
			o = append(o, 0xd9, byte(min(len(s), 255))) //nolint:gosec // as cut
		}
		o = append(o, s[:min(len(s), 255)]...)
	}
	num := func(n int64) { o = binary.BigEndian.AppendUint64(append(o, 0xd3), uint64(n)) }                     //nolint:gosec // the format's
	bin := func(b []byte) { o = append(binary.BigEndian.AppendUint16(append(o, 0xc5), uint16(len(b))), b...) } //nolint:gosec // all are short
	list := func(n int64, f func(i int64) int64) {
		o = binary.BigEndian.AppendUint16(append(o, 0xdc), uint16(n)) //nolint:gosec // at most 10000
		for i := range n {
			num(f(i))
		}
	}
	n := max(1, parts)
	long := func(i int64) int64 { return min(each, size-i*each) }
	if n == 1 {
		long = func(int64) int64 { return size }
	}
	o = append(o, 0x83) // a map of three
	str("Type")
	o = append(o, 1)
	str("V2Obj")
	o = append(o, 0xde, 0, 17)
	str("ID")
	o = append(append(o, 0xc4, 16), make([]byte, 16)...)
	str("DDir")
	o = append(append(o, 0xc4, 16), raw...)
	for _, x := range []struct {
		name string
		n    byte
	}{{"EcAlgo", 1}, {"EcM", 1}, {"EcN", 0}} {
		str(x.name)
		o = append(o, x.n)
	}
	str("EcBSize")
	num(stripe)
	str("EcIndex")
	o = append(o, 1)
	str("EcDist")
	o = append(o, 0x91, 1)
	str("CSumAlgo")
	o = append(o, 1)
	str("PartNums")
	list(n, func(i int64) int64 { return i + 1 })
	str("PartETags")
	o = append(o, 0xc0)
	str("PartSizes")
	list(n, long)
	str("PartASizes")
	list(n, long)
	str("Size")
	num(size)
	str("MTime")
	num(now)
	str("MetaSys")
	o = append(o, 0x80)
	if len(data) > 0 || size == 0 {
		o[len(o)-1] = 0x81
		str("x-minio-internal-inline-data")
		bin([]byte("true"))
	}
	str("MetaUsr")
	o = append(o, 0x82)
	str("content-type")
	str("application/octet-stream")
	str("etag")
	str(etag)
	str("v")
	num(at.Unix())
	version := o

	o = append([]byte("XL2 \x01\x00\x03\x00\xc6"), 0, 0, 0, 0)
	from := len(o)
	o = append(o, 3, 3, 1) // of the header, of the versions, and how many of them
	head := append(append([]byte{0x97, 0xc4, 16}, make([]byte, 16)...), 0xd3)
	head = binary.BigEndian.AppendUint64(head, uint64(now)) //nolint:gosec // the format's
	head = append(append(head, 0xc4, 4), raw[:4]...)
	o = append(append(o, 0xc4, byte(len(head)+4)), append(head, 1, pick[byte](len(data) > 0, 6, 2), 1, 0)...) //nolint:gosec // some 50
	bin(version)
	binary.BigEndian.PutUint32(o[from-4:], uint32(len(o)-from)) //nolint:gosec // some 500
	h := sha256.Sum256(o[from:])
	o = append(append(o, 0xce), h[:4]...)
	if parts > 0 || size > inlined {
		return o, id
	}
	o = append(o, 1, 0x81)
	str("null")
	h = sha256.Sum256(data)
	o = append(binary.BigEndian.AppendUint32(append(o, 0xc6), uint32(len(data)+stripeSum)), h[:]...) //nolint:gosec // below 128 KiB
	return append(o, data...), ""
}

// owned adds a directory and those above it, below top, that are not there yet.
func (b *builder) owned(top, p string, mode fs.FileMode, uid, gid int, at time.Time) {
	if p == top || b.t.Has(p) {
		return
	}
	b.owned(top, path.Dir(p), mode, uid, gid, at)
	b.t.Add(p, &vfs.Node{Mode: fs.ModeDir | mode, UID: uid, GID: gid, MTime: at})
}

// store puts the objects where the file server's MinIO keeps them.
func (b *builder) store(now time.Time) {
	const top, uid, gid = "/export/minio", 134, 135
	m := b.m
	dir := func(p string, at time.Time) { b.owned(top, p, 0o755, uid, gid, at) }
	file := func(p string, n *vfs.Node) {
		dir(path.Dir(p), n.MTime)
		n.Mode, n.UID, n.GID = 0o644, uid, gid
		b.t.Add(p, n)
	}
	for _, d := range []string{"", "/.minio.sys", "/.minio.sys/config"} { // which its unit's directory made for root
		b.t.Add(top+d, &vfs.Node{Mode: fs.ModeDir | 0o755, UID: uid, GID: gid, MTime: m.Installed})
	}
	set := m.Own().UUID("minio/drive")
	file(top+"/.minio.sys/format.json", &vfs.Node{MTime: m.Installed, Data: fmt.Appendf(nil, `{"version":"1","format":"xl-single","id":"%s","xl":{"version":"3","this":"%s","sets":[["%[2]s"]],"distributionAlgo":"SIPMOD+PARITY"}}`, m.Own().UUID("minio/deployment"), set)})
	for _, d := range []string{"tmp", "multipart", "pool.bin", "buckets"} {
		dir(top+"/.minio.sys/"+d, m.Boot)
	}
	all := Objects(m, now)
	for _, bucket := range sortedKeys(all) {
		dir(top+"/"+bucket, m.Installed)
		meta, _ := ObjectMeta(m, ".minio.sys", "buckets/"+bucket+"/.metadata.bin", m.Own().Hex("minio/bucket/"+bucket, 32), 0, 0, 0, m.Installed, nil)
		file(top+"/.minio.sys/buckets/"+bucket+"/.metadata.bin/xl.meta", &vfs.Node{MTime: m.Installed, Data: meta})
		for _, o := range all[bucket] {
			at := top + "/" + bucket + "/" + o.Key
			about := func() ([]byte, string) {
				var data []byte
				if o.Size <= inlined && o.Made == nil {
					data = []byte(o.Text)
				}
				return ObjectMeta(m, bucket, o.Key, o.ETag(m, bucket), o.Size, o.Parts(), stockPart, o.At, data)
			}
			if o.Made == nil || o.Parts() > 0 {
				meta, parts := about()
				file(at+"/xl.meta", &vfs.Node{MTime: o.At, Data: meta})
				if parts != "" {
					b.parts(at+"/"+parts, bucket, o, file)
				}
				continue
			}
			// The sum of one that has to be made waits until somebody asks.
			meta, parts := ObjectMeta(m, bucket, o.Key, strings.Repeat("0", 32), o.Size, 0, 0, o.At, nil)
			file(at+"/xl.meta", &vfs.Node{MTime: o.At, Size: int64(len(meta)), Gen: func(time.Time) []byte { b, _ := about(); return b }})
			b.parts(at+"/"+pick(parts != "", parts, m.Own().UUID("minio/data/"+bucket+"/"+o.Key)), bucket, o, file)
		}
	}
}

// parts are the files with the content of an object.
func (b *builder) parts(dir, bucket string, o Stored, file func(string, *vfs.Node)) {
	of := o.Made
	if of == nil {
		of = said(o.Text)
	}
	for i := range max(1, o.Parts()) {
		p, size := fmt.Sprintf("%s/part.%d", dir, i+1), stripedSize(min(stockPart, o.Size-i*stockPart))
		file(p, &vfs.Node{MTime: o.At, Size: size, Body: vfs.NewBody(p, striped{of, i * stockPart, b.m.Own().Rand("minio/sums/" + bucket + "/" + o.Key).Uint64()}, size)})
	}
}

// said is a text as a Maker.
type said string

// Unmarked implements vfs.Unmarked.
func (said) Unmarked() {}

// Fill implements vfs.Maker.
func (s said) Fill(b []byte, off int64, _ uint64) { copy(b, s[min(int64(len(s)), off):]) }

// archive fills the home of who trains, as full as df says that the file system is: with the runs of before, one archive
// for each.
func (b *builder) archive(now time.Time) {
	t, m, home := b.t, b.m, "/export/home/"+Staff(b.m)[1]
	_, held := shareSize(m)
	left, each := held<<10, checkpointSize(m.Front())
	t.Each(func(p string, n *vfs.Node) {
		if strings.HasPrefix(p, "/export/") {
			left -= n.Len()
		}
	})
	for i := range Staff(m) {
		for f, text := range map[string]string{".bashrc": bashrc, ".profile": profile} {
			t.Add("/export/home/"+Staff(m)[i]+"/"+f, &vfs.Node{Mode: 0o644, UID: 1000 + i, GID: 1000 + i, MTime: m.Installed, Data: []byte(text)})
		}
	}
	dir := home + "/" + m.Pick("archive/dir", "archive", "old-runs", "runs-archive", "ckpt-archive", "finished")
	b.owned(home, dir, 0o755, 1001, 1001, now.AddDate(0, 0, -9))
	span := now.Sub(m.Installed) * 9 / 10
	for i := 0; left > each; i++ {
		label := fmt.Sprint("archive/", i)
		saves := min(left/each, int64(24+m.Seed.Int(label+"/saves", 60)))
		begun := m.Installed.Add(time.Duration(m.Seed.Rand(label).Float64() * float64(span)))
		run := fmt.Sprintf("run-%04d", m.Seed.Int(label+"/run", 10000))
		if t.Has(dir + "/" + run + ".tar") {
			continue
		}
		var l []big.Member
		add := func(name string, size int64, at time.Time) {
			h := tar.Header{Name: name, Size: size, Mode: 0o644, Uid: 1001, Gid: 1001, Uname: Staff(m)[1], Gname: Staff(m)[1], ModTime: at.Truncate(time.Second)}
			if size == 0 {
				h.Typeflag, h.Mode = tar.TypeDir, 0o755
			}
			l = append(l, big.Member{Header: h})
		}
		add(run+"/", 0, begun)
		for s := range saves {
			at := begun.Add(-time.Duration(saves-s) * 11 * time.Minute)
			add(fmt.Sprintf("%s/step-%d/", run, 2000*(s+1)), 0, at)
			add(fmt.Sprintf("%s/step-%d/model.pt", run, 2000*(s+1)), each, at)
		}
		x := big.NewTar(m.Seed.Rand(label+"/data").Uint64(), l)
		p := dir + "/" + run + ".tar"
		t.Add(p, &vfs.Node{Mode: 0o644, UID: 1001, GID: 1001, MTime: begun, Size: x.Size(), Body: vfs.NewBody(p, x, x.Size())})
		left -= x.Size()
	}
}

// repositories puts the projects of the git server where its Gitaly keeps them: below the hash of their number.
func (b *builder) repositories() {
	const top, uid, gid = "/var/opt/gitlab/git-data/repositories", 139, 140
	if Pushed == nil {
		return
	}
	m := b.m
	first := &builder{t: vfs.NewTree(m.Installed), m: m.Front(), unit: map[int]string{}}
	first.homes() // where a clone of one is
	for _, p := range []string{path.Dir(top), top, top + "/@hashed"} {
		b.t.Add(p, &vfs.Node{Mode: fs.ModeDir | pick(p == path.Dir(top), 0o700, 0o770|fs.ModeSetgid), UID: uid, GID: gid, MTime: m.Installed})
	}
	for _, x := range Pushed(m, first.t) {
		at := top + "/" + Hashed(x.ID) + ".git"
		add := func(p string, n *vfs.Node) {
			b.owned(top, path.Dir(p), 0o750|fs.ModeSetgid, uid, gid, n.MTime)
			n.UID, n.GID = uid, gid
			b.t.Add(p, n)
		}
		files, _ := x.Repo.Disk.(git.Memory)
		for _, f := range sortedKeys(files) {
			switch {
			case strings.HasPrefix(f, "objects/"):
				add(at+"/"+f, &vfs.Node{Mode: 0o444, MTime: x.Active, Data: files[f]})
			case f == "HEAD" || strings.HasPrefix(f, "refs/heads/"):
				add(at+"/"+f, &vfs.Node{Mode: 0o644, MTime: pick(f == "HEAD", x.Created, x.Active), Data: files[f]})
			}
		}
		add(at+"/config", &vfs.Node{Mode: 0o644, MTime: x.Created, Data: []byte("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n[gitlab]\n\tfullpath = " + x.Path + "\n")})
		for _, d := range []string{"info", "objects/info", "objects/pack", "refs/tags"} {
			b.owned(top, at+"/"+d, 0o750|fs.ModeSetgid, uid, gid, x.Created)
		}
	}
}

// Hashed is where the git server keeps the project with this number, below its storage.
func Hashed(id int) string {
	h := fmt.Sprintf("%x", sha256.Sum256(fmt.Append(nil, id)))
	return "@hashed/" + h[:2] + "/" + h[2:4] + "/" + h
}
