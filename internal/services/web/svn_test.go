package web

import (
	"regexp"
	"strings"
	"testing"
)

// From the list in wc.db to every file, as the dumpers do it, with the passwords in one of them.
func TestSubversion(t *testing.T) {
	b := open(t)
	b.check(b.get("/.svn/entries"), 200, "12\n")
	db := b.check(b.get("/.svn/wc.db"), 200, "SQLite format 3\x00", "CREATE TABLE NODES").body
	found := false
	for _, m := range regexp.MustCompile(`normalfile\$sha1\$([0-9a-f]{40})`).FindAllStringSubmatch(db, -1) {
		r := b.check(b.get("/.svn/pristine/"+m[1][:2]+"/"+m[1]+".svn-base"), 200)
		found = found || strings.Contains(r.body, secretsOf(b.d.Machine).DBPassword)
	}
	if !found {
		t.Error("none of the files has the password")
	}
}
