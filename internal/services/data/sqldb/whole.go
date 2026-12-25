package sqldb

import (
	"regexp"
	"strings"
)

// whole matches the statements by which clients read all of a table: mysqldump, pg_dump and whoever does it by hand.
var whole = regexp.MustCompile("(?is)^\\s*(?:select\\s+(/\\*!\\d+ sql_no_cache \\*/)\\s*[^()]+?\\s+from\\s+([\\w`\".$-]+)(?:\\s+where\\s+1)?|select\\s+\\*\\s+from\\s+([\\w`\".$-]+)|copy\\s+([\\w\".$-]+)\\s*(?:\\([^()]*\\))?\\s+to\\s+stdout[^;]*)\\s*;?\\s*$")

// Whole says which table q reads all of, and with what. ok is false if it does not do that.
func Whole(q, db string) (table, how string, ok bool) {
	if len(q) > 8<<10 {
		return "", "", false
	}
	m := whole.FindStringSubmatch(q)
	if m == nil {
		return "", "", false
	}
	table, how = m[2]+m[3]+m[4], "SELECT"
	switch {
	case m[1] != "":
		how = "mysqldump"
	case m[4] != "":
		how = "COPY"
	}
	table = strings.NewReplacer("`", "", `"`, "").Replace(table)
	if low := strings.ToLower(table); strings.HasPrefix(low, "information_schema.") || strings.HasPrefix(low, "pg_") || strings.HasPrefix(low, "performance_schema.") || strings.HasPrefix(low, "sys.") {
		return "", "", false
	}
	if db != "" && (how != "mysqldump" && how != "SELECT" || !strings.Contains(table, ".")) {
		table = db + "." + table
	}
	return table, how, true
}

// Bytes is the length of the values of a result, or of what COPY gives.
func (r Result) Bytes() (n int) {
	if r.Copy != nil {
		return len(r.Copy.Text)
	}
	for _, row := range r.Rows {
		for _, v := range row {
			n += len(v.S)
		}
	}
	return n
}
