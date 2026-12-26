package world

import (
	"encoding/base64"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// VaultData is where Vault keeps what it has.
const VaultData = "/opt/vault/data"

// vaultFiles are what Vault has written there: a file for each entry, which is sealed under a key that is nowhere on the
// disk. The names are its own, but for those of the mounts and tokens.
func (b *builder) vaultFiles(id [2]int) {
	m := b.m
	at, last := m.Installed.Add(41*time.Minute), m.Boot
	var dir func(string)
	dir = func(d string) { // the upper ones first, or they would be made for root
		if len(d) >= len(VaultData) && !b.t.Has(d) {
			dir(path.Dir(d))
			b.t.Add(d, &vfs.Node{Mode: fs.ModeDir | 0o700, UID: id[0], GID: id[1], MTime: at})
		}
	}
	put := func(name string, size int, when time.Time) {
		file := path.Join(VaultData, path.Dir(name), "_"+path.Base(name))
		sealed := make([]byte, 0, size)
		sealed = append(sealed, 0, 0, 0, 1, 2) // the term of the key, and AES-GCM
		r := m.Seed.Rand("vault/file/" + name)
		for len(sealed) < size {
			sealed = append(sealed, byte(r.IntN(256)))
		}
		dir(path.Dir(file))
		b.t.Add(file, &vfs.Node{Mode: 0o600, UID: id[0], GID: id[1], MTime: when, Data: []byte(`{"Value":"` + base64.StdEncoding.EncodeToString(sealed) + "\"}\n")})
	}
	hash := func(what string) string { return m.Seed.Hex("vault/"+what, 64) }
	for _, n := range strings.Fields("audit auth cluster/local/info keyring local-audit local-auth local-mounts mounts master seal-config shamir-kek wrapping/jwtkey index-header-hmac-key/header-hmac-key hsm/barrier-unseal-keys") {
		put("core/"+n, 80+m.Seed.Int("vault/size/"+n, 700), at)
	}
	kv := "logical/" + m.Seed.UUID("vault/mount/secret") + "/"
	for i, n := range []string{"config", "upgrading"} {
		put(kv+m.Seed.UUID("vault/kv")+"/"+n, 60+i*31, at)
	}
	for i := range 3 { // a key's versions lie under a name that is a hash, and its metadata under one that is sealed
		put(kv+m.Seed.UUID("vault/kv")+"/versions/"+hash("version")[i:i+3]+"/"+hash("version/"+string(rune('a'+i))), 190+m.Seed.Int("vault/version", 90)+i, last)
		put(kv+m.Seed.UUID("vault/kv")+"/metadata/"+Token(m.Seed, "vault/metadata/"+string(rune('a'+i)), alnum, 60), 260+i, last)
	}
	for _, n := range []string{"counters/activity/acme-regeneration", "counters/requests/local", "policy/default", "policy/response-wrapping", "token/salt", "token/id/h" + hash("root"), "token/accessor/" + hash("accessor")[:40]} {
		put("sys/"+n, 90+m.Seed.Int("vault/size/"+n, 900), at)
	}
	b.t.Add("/opt/vault/tls", &vfs.Node{Mode: fs.ModeDir | 0o700, UID: id[0], GID: id[1], MTime: at})
}
