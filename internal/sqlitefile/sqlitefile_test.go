package sqlitefile

import (
	"encoding/binary"
	"strings"
	"testing"
)

// The pages are where the head says, and hold what was put in, in order.
func TestFile(t *testing.T) {
	var rows [][]any
	for i := range 300 {
		rows = append(rows, []any{i + 1, strings.Repeat("x", 40)})
	}
	b, err := File(31, []Table{
		{Name: "a", SQL: "CREATE TABLE a (id INTEGER PRIMARY KEY, t TEXT)", Key: 1, Rows: rows},
		{Name: "b", SQL: "CREATE TABLE b (k TEXT PRIMARY KEY)", Rows: [][]any{{"z"}, {"y"}}, Indexes: []Index{{Name: "sqlite_autoindex_b_1", Cols: []int{0}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), "SQLite format 3\x00") || len(b)%page != 0 || int(binary.BigEndian.Uint32(b[28:])) != len(b)/page || binary.BigEndian.Uint32(b[60:]) != 31 ||
		binary.BigEndian.Uint32(b[92:]) != binary.BigEndian.Uint32(b[24:]) || binary.BigEndian.Uint32(b[96:]) != 3046001 {
		t.Errorf("the head is %q", b[:100])
	}
	count := 0
	for i := page; i < len(b); i += page {
		if b[i] == 0x0d {
			count += int(binary.BigEndian.Uint16(b[i+3:]))
		}
	}
	if count != len(rows)+2 {
		t.Errorf("%d rows", count)
	}
	if last := b[len(b)-page:]; last[0] != 0x0a || strings.Index(string(last), "y") < strings.Index(string(last), "z") { // from the back
		t.Error("the index is not in order")
	}
	if _, err := File(0, []Table{{Name: "c", Rows: [][]any{{strings.Repeat("x", page)}}}}); err == nil {
		t.Error("a row of more than a page")
	}
}
