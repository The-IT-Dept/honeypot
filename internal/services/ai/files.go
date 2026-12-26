package ai

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5" //nolint:gosec // it is what the format has
	"embed"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/sqlitefile"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The databases of these products. Their schemas are what the products' own migrations make of an empty file, in the
// release that is played here, with what the migrations and the first start put into it in lines of "-- word ...".

//go:embed schemas
var schemas embed.FS

func schema(name string) string {
	b, _ := schemas.ReadFile("schemas/" + name)
	return string(b)
}

// noted are the lines of a schema that begin with "-- " and a word, without these.
func noted(schema, word string) (l []string) {
	for s := range strings.SplitSeq(schema, "\n") {
		if t, ok := strings.CutPrefix(s, "-- "+word+" "); ok {
			l = append(l, t)
		}
	}
	return l
}

// database says how a product's SQLite file is made: fill puts the rows into the empty one. own is what a source made in
// it, or nil.
type database[T any] struct {
	file        func(m *identity.Machine) string // where it is
	least, more int                              // pages
	fill        func(m *identity.Machine, own *T) *sqlitefile.DB
}

func (d database[T]) make(m *identity.Machine, own *T) []byte {
	db := d.fill(m, own)
	db.Pages = int(world.Pages(d.least, d.more)(m) / 4096)
	b, err := db.File()
	if err != nil {
		if own != nil { // it is too large with that
			return d.make(m, nil)
		}
		panic(err) // the tests make one for each release
	}
	return b
}

// store is how it is made before anybody has changed something in it.
func (d database[T]) store() world.Store {
	return world.Store{Size: world.Pages(d.least, d.more), Make: func(m *identity.Machine) func(time.Time) []byte {
		return func(time.Time) []byte { return d.make(m, nil) }
	}}
}

// write puts what a source made into the file as that source sees it. It is made when somebody reads it, so own must not
// change any more. Whoever has written to the file himself keeps what he wrote.
func (d database[T]) write(r *web.Req, own *T) {
	m := r.M
	r.FS().Overlay().DeriveAt(d.file(m), r.Now, func([]byte) []byte { return d.make(m, own) })
}

// migrated are the rows of TypeORM's table of migrations.
func migrated(db *sqlitefile.DB, schema string) {
	for i, s := range noted(schema, "migration") {
		at, name, _ := strings.Cut(s, " ")
		n, _ := strconv.Atoi(at)
		db.Add("migrations", "id timestamp name", []any{i + 1, n, name})
	}
}

// sealed is a text as "openssl enc -aes-256-cbc -md md5" and CryptoJS encrypt it with a password: a word, eight bytes of
// salt and the rest, in base64.
func sealed(password string, salt []byte, text string) string {
	var k []byte
	for d := []byte(nil); len(k) < 48; k = append(k, d...) {
		h := md5.Sum(slices.Concat(d, []byte(password), salt)) //nolint:gosec // as above
		d = h[:]
	}
	block, _ := aes.NewCipher(k[:32])
	n := aes.BlockSize - len(text)%aes.BlockSize
	b := append([]byte(text), strings.Repeat(string(rune(n)), n)...)
	cipher.NewCBCEncrypter(block, k[32:48]).CryptBlocks(b, b)
	return base64.StdEncoding.EncodeToString(slices.Concat([]byte("Salted__"), salt, b))
}

// saltOf is the salt of a credential, which nothing else of it depends on.
func saltOf(m *identity.Machine, label string) []byte {
	b, _ := hex.DecodeString(m.Seed.Hex(label+"/salt", 16))
	return b
}

// sqlTime is how TypeORM writes a time.
func sqlTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000") }
