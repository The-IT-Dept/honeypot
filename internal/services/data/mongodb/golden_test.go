package mongodb

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
)

var (
	someUUID = regexp.MustCompile(`[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}`)
	varies   = strings.Fields("queryHash planCacheKey optimizationTimeMillis executionTimeMillis executionTimeMillisEstimate totalDataSizeSorted maxAccumulatorMemoryUsageBytes totalOutputDataSizeBytes fsUsedSize fsTotalSize avgObjSize dataSize storageSize indexSize totalSize uuid command serverInfo serverParameters $clusterTime operationTime works needTime saveState restoreState")
)

// revive makes values of what extended JSON has as documents.
func revive(v any) any {
	switch v := v.(type) {
	case array:
		for i := range v {
			v[i] = revive(v[i])
		}
	case doc:
		if len(v) == 1 && v[0].k == "$oid" {
			var o oid
			_, _ = hex.Decode(o[:], []byte(v[0].v.(string)))
			return o
		}
		if r, ok := v.get("$regularExpression").(doc); ok {
			return raw{0x0b, []byte(r.str("pattern") + "\x00" + r.str("options") + "\x00")}
		}
		for i := range v {
			v[i].v = revive(v[i].v)
		}
	}
	return v
}

// plain writes a reply without what is another one each time, and with numbers as mongosh shows them.
func plain(v any) string {
	switch v := v.(type) {
	case doc:
		var l []string
		for _, f := range v {
			if !slices.Contains(varies, f.k) {
				l = append(l, f.k+": "+plain(f.v))
			}
		}
		return "{" + strings.Join(l, ", ") + "}"
	case array:
		var l []string
		for _, x := range v {
			l = append(l, plain(x))
		}
		return "[" + strings.Join(l, ", ") + "]"
	case string:
		return fmt.Sprintf("%q", someUUID.ReplaceAllString(v, "UUID"))
	}
	if n, ok := number(v); ok {
		return fmt.Sprint(n)
	}
	var b strings.Builder
	show(&b, v, 4096)
	return b.String()
}

// The file has commands and what a real mongod 7.0.50 answered, as mongosh wrote both: a line with the database and the
// command, and a line with the reply. It is one long session, so that a wrong answer can lead to more.
func TestGolden(t *testing.T) {
	f, err := os.Open("testdata/mongod.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c := client{wiretest.Dial(t, wiretest.Make(t, New), "mongodb"), ""}
	in := bufio.NewScanner(f)
	in.Buffer(nil, 1<<20)
	read := func(s string) doc {
		v, err := extended(json.NewDecoder(strings.NewReader(s)))
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		return revive(v).(doc)
	}
	for in.Scan() {
		db, cmd, _ := strings.Cut(in.Text(), " ")
		in.Scan()
		reply, real := c.in(db, read(cmd)), read(in.Text())
		if strings.Contains(cmd, "listCollections") { // in no order
			for _, l := range []array{first(reply), first(real)} {
				slices.SortFunc(l, func(a, b any) int { return strings.Compare(plain(a), plain(b)) })
			}
		}
		if got, want := plain(reply), plain(real); got != want {
			t.Errorf("%s %s\n got %s\nwant %s", db, cmd, got, want)
		}
	}
	c.End()
}
