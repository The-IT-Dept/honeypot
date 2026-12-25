package promql

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

func TestAskedFirst(t *testing.T) {
	asked.First(t, map[string]string{
		"parse.go": "of the query's own text",
		"print.go": "of a query that Reads let through, which is at most 4 KB",
		"keep":     "the labels of one series", "key": "the labels of one series", "String": "the labels of one series", "counters": "the name of a metric, ten times at most",
		"quantile": "as long as what it is given, and gone at once", "init slices.Clone": "as long as what it is given, which each made", "replaced": "as long as what it is given",
		"eval": "a value for each series, which spend has counted, and the arguments of one call", "each": "as long as what it is given, and in its place", "aggregate": "as long as what it is given, and gone at once", "values": "as long as the series, which spend has counted, and gone at once",
		"JSON": "an answer, each point of which hold has counted for more than its text",
	})
}
