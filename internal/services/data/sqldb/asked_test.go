package sqldb

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

// Every file that makes text or lists says by what they are bounded; a new one has to.
func TestMemoryIsAskedFor(t *testing.T) {
	const (
		counted = "what a request makes goes through spend, made, room or replaced, 16 MB for all of it, and one step makes one copy more at most"
		source  = "of the source of a request, which is at most 40000 tokens, or of the names in it"
		names   = "of the names, types and rights that a database has: 256 tables of 256 columns"
		ours    = "of what is written here"
		rows    = "as many as the request has rows or columns, which spend has counted"
	)
	asked.First(t, map[string]string{
		"backup.go":     ours,
		"binlog.go":     "of at most a thousand logs",
		"catalog.go":    names,
		"charset.go":    ours + ", or a word of the request",
		"clickhouse.go": names,
		"copy.go":       counted,
		"dates.go":      "of the text of a date, which moment cuts, or of the names of its parts",
		"demo.go":       ours,
		"errors.go":     "one message",
		"eval.go":       counted,
		"exec.go":       rows,
		"funcs.go":      counted,
		"function.go":   source,
		"index.go":      names,
		"innodb.go":     ours,
		"jsonschema.go": counted + ", and jsonsize has said how large the JSON is",
		"large.go":      counted,
		"lex.go":        source,
		"meta.go":       names + ", or " + rows,
		"mlflow.go":     ours,
		"mysql.go":      names + "; the values of functions " + counted,
		"note.go":       "one word",
		"parse.go":      source,
		"pg.go":         names + "; the values of functions " + counted,
		"plan.go":       source,
		"rights.go":     names,
		"schema.go":     names,
		"sequence.go":   names,
		"special.go":    names,
		"store.go":      names,
		"types.go":      counted,
		"users.go":      names,
		"value.go":      counted,
		"whole.go":      names,
		"window.go":     rows,
		"xml.go":        counted,
	})
}
