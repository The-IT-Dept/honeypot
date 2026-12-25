package mongodb

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

// Every file that makes text or lists says by what they are bounded; a new one has to.
func TestMemoryIsAskedFor(t *testing.T) {
	const (
		counted = "what a command makes of documents goes through take, 32 MB for all of it, before it is made"
		message = "of one message, which is at most 16 MB and has at most 200000 fields"
		names   = "of the names that a server has: 128 collections, 63 indexes and 20 views on each other"
		login   = "of one message of a login, or of a hash"
	)
	asked.First(t, map[string]string{
		"admin.go":    names,
		"bson.go":     message,
		"commands.go": counted,
		"explain.go":  counted,
		"expr.go":     counted,
		"index.go":    counted + "; and of names",
		"mongodb.go":  message,
		"query.go":    counted,
		"scram.go":    login,
		"store.go":    names + "; and the copy of a document that is kept, which is charged",
		"update.go":   counted,
		"view.go":     names,
	})
}
