package git

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

func TestMemoryIsAskedFor(t *testing.T) {
	const (
		name = "of a name of forty letters, or of the names in a directory"
		one  = "of a person, a line of a log or a message, which was paid for as an object, or is an argument"
	)
	asked.First(t, map[string]string{
		"config.go":             "of the first 256 KB of a config",
		"Lines":                 "Hold pays for it",
		"Head":                  "two numbers",
		"Between slices.Sorted": "as many as two trees have files, which were paid for",
		"graph.go":              "of no more than maxCols lines beside each other, and maxDrawn bytes",
		"Index":                 "of an index of 16 MB at most, 20000 files of it",
		"SetIndex":              "eight bytes, and an identifier",
		"Put":                   "asks for it",
		"Object":                "asks for it",
		"List":                  name,
		"ID EncodeToString":     name,
		"String":                one,
		"Subject":               one,
		"PutCommit":             one,
		"Tree EncodeToString":   name,
		"PutTree":               "as many as a tree has files, which were paid for",
		"putTree DecodeString":  name,
		"isID":                  name,
		"SetRef":                name,
		"Note":                  one,
		"Pack":                  name,
		"Log":                   "of the last megabyte of a log",
		"name strings.ToLower":  name,
		"below strings.Split":   "of a revision of 1024 bytes at most",
		"Walk slices.Clone":     name,
		"Bundle":                "Object asked for what goes into it",
		"Unbundle":              "asks for it",
		"apply":                 "asks for it",
		"Line":                  "of the name of a ref, or of a piece that was paid for",
		"Create []byte":         "of what is written here, and an address",
	})
}
