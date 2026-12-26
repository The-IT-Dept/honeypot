package ai

import (
	"crypto/md5" //nolint:gosec // Chroma knows its migrations by it
	"encoding/binary"
	"encoding/hex"
	"math"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/sqlitefile"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	world.AddStore("data/chroma.sqlite3", world.Store{Size: func(m *identity.Machine) int64 { return 4096 * int64(chromaPages(m)) }, Make: func(m *identity.Machine) func(time.Time) []byte {
		return func(time.Time) []byte { return chromaFile(m) }
	}})
}

// chromaPages is how many pages the file has: a vector takes most of one, and what is said of it in tables and indexes a
// part of another.
func chromaPages(m *identity.Machine) int {
	n := 42 + m.Seed.Int("chroma/pages", 40)
	for _, c := range planted(m, true) {
		n += c.points * 4 / 5
	}
	return n
}

// chromaFile has what the service gives of its collections. As none has a thousand points yet, their vectors are still in
// the queue, and there are no files of an index beside this one. What a source adds is not in it.
func chromaFile(m *identity.Machine) []byte {
	db := sqlitefile.Read(schema("chroma.sql"))
	db.Pages = chromaPages(m)
	for _, dir := range []string{"sysdb", "embeddings_queue", "metadb"} {
		l, _ := schemas.ReadDir("schemas/chroma/" + dir)
		for i, f := range l {
			text := schema("chroma/" + dir + "/" + f.Name())
			sum := md5.Sum([]byte(text)) //nolint:gosec // as above
			db.Add("migrations", "dir version filename sql hash", []any{dir, i + 1, f.Name(), text, hex.EncodeToString(sum[:])})
		}
	}
	const (
		tenant = "default_tenant"
		base   = "00000000-0000-0000-0000-000000000000"
	)
	db.Add("acquire_write", "lock_status", []any{1})
	db.Add("tenants", "id", []any{tenant})
	db.Add("databases", "id name tenant_id", []any{base, "default_database", tenant})
	db.Add("embeddings_queue_config", "config_json_str", []any{`{"automatically_purge":true,"_type":"EmbeddingsQueueConfigurationInternal"}`})
	var texts []string
	for _, c := range planted(m, true) {
		conf := web.Compact.JSON(web.O{"vector_index", web.O{"hnsw", web.O{"space", "l2", "ef_construction", 100, "ef_search", 100, "max_neighbors", 16, "num_threads", m.CPUs, "resize_factor", web.Raw("1.2"), "sync_threshold", 1000, "batch_size", 100}}, "embedding_function", web.O{"type", "legacy"}})
		db.Add("collections", "id name dimension database_id config_json_str", []any{c.id, c.name, c.width, base, conf})
		meta := m.Seed.UUID("chroma/meta/" + c.id)
		db.Add("segments", "id type scope collection", []any{meta, "urn:chroma:segment/metadata/sqlite", "METADATA", c.id}, []any{m.Seed.UUID("chroma/vector/" + c.id), "urn:chroma:segment/vector/hnsw-local-persisted", "VECTOR", c.id})
		at := c.made.Format("2006-01-02 15:04:05")
		for n := range c.points {
			p := c.sample(n + 1)
			seq := len(texts) + 1
			v, _ := web.Parse([]byte(p.payload))
			source := web.Str(v, "source")
			var vec []byte
			for _, f := range c.vector(m, p, c.kinds[0]) {
				vec = binary.LittleEndian.AppendUint32(vec, math.Float32bits(f))
			}
			db.Add("embeddings_queue", "seq_id created_at operation topic id vector encoding metadata", []any{seq, at, 0, "persistent://default/default/" + c.id, p.id, vec, "FLOAT32", web.Compact.JSON(web.O{"source", source, "chroma:document", p.doc})})
			db.Add("embeddings", "id segment_id embedding_id seq_id created_at", []any{seq, meta, p.id, seq, at})
			db.Add("embedding_metadata", "id key string_value", []any{seq, "source", source}, []any{seq, "chroma:document", p.doc})
			texts = append(texts, p.doc)
		}
		db.Add("max_seq_id", "segment_id seq_id", []any{meta, len(texts)})
	}
	db.Trigrams("embedding_fulltext_search", texts)
	b, err := db.File()
	if err != nil {
		panic(err) // the tests make some
	}
	return b
}
