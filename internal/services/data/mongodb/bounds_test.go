package mongodb

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func times(n int, f func(i int) any) (l array) {
	for i := range n {
		l = append(l, f(i))
	}
	return l
}

func TestBombs(t *testing.T) {
	if raced.On {
		t.Skip("it measures memory and time")
	}
	s := wiretest.Make(t, New)
	c := client{wiretest.Dial(t, s, "mongodb"), "x"}
	long := strings.Repeat("x", 1_000_000)
	for range 14 {
		c.do(doc{{"insert", "c"}, {"documents", array{doc{{"k", 1}, {"s", long}}}}})
	}
	c.do(doc{{"insert", "few"}, {"documents", array{doc{{"_id", 1}, {"k", 1}}, doc{{"_id", 2}, {"k", array{1, 2, doc{{"k", 1}}}}}}}})
	c.do(doc{{"insert", "many"}, {"documents", times(9000, func(i int) any { return doc{{"_id", i}, {"k", 1}} })}})
	if n, _ := number(c.do(doc{{"count", "many"}}).get("n")); n != 9000 {
		t.Fatalf("%v documents", n)
	}
	c.do(doc{{"insert", "far"}, {"documents", times(30, func(i int) any { return doc{{"l", times(1000, func(k int) any { return i*1000 + k })}} })}})
	in := func(coll string, stages ...any) doc {
		return doc{{"aggregate", coll}, {"cursor", doc{}}, {"pipeline", array(stages)}}
	}
	lookup := func(coll string) func(int) any {
		return func(i int) any {
			return doc{{"$lookup", doc{{"from", coll}, {"localField", "k"}, {"foreignField", "k"}, {"as", fmt.Sprint("a", i)}}}}
		}
	}
	twice := doc{{"$addFields", doc{{"a", "$$ROOT"}, {"b", "$$ROOT"}}}}
	roots := func(n int) array { return times(n, func(int) any { return "$$ROOT" }) }
	stages := array{twice, doc{{"$group", doc{{"_id", "$$ROOT"}, {"l", doc{{"$push", "$$ROOT"}}}, {"s", doc{{"$addToSet", "$$ROOT"}}}, {"m", doc{{"$max", "$$ROOT"}}}}}}, doc{{"$unwind", "$l"}}, doc{{"$unwind", "$k"}}, doc{{"$sort", doc{{"l", 1}, {"a", -1}}}},
		doc{{"$project", doc{{"l", doc{{"$concat", array{"$s", "$s", "$s", "$s"}}}}, {"s", doc{{"$concat", times(1000, func(int) any { return "$s" })}}}, {"k", 1}}}}, doc{{"$sortByCount", "$$ROOT"}}, doc{{"$replaceRoot", doc{{"newRoot", doc{{"k", roots(500)}}}}}},
		doc{{"$match", doc{{"a.b.a.b.a", doc{{"$ne", "$a"}}}}}}, doc{{"$match", doc{{"$expr", doc{{"$eq", array{"$a", "$b"}}}}}}}, doc{{"$unset", array{"a.b.a", "b.a"}}}, doc{{"$out", "made"}}, lookup("many")(0), lookup("few")(1), lookup("c")(2), doc{{"$limit", 1}}}
	bombs := map[string]doc{
		"lookups":  in("c", append(array{doc{{"$limit", 1}}}, times(99, lookup("c"))...)...),
		"doubling": in("few", times(99, func(int) any { return twice })...),
		"list":     in("few", times(50, func(int) any { return doc{{"$project", doc{{"k", roots(20)}}}} })...),
		"wide":     in("few", doc{{"$replaceRoot", doc{{"newRoot", doc{{"k", roots(150_000)}}}}}}, doc{{"$unwind", "$k"}}, doc{{"$unwind", "$k.k"}}),
		"pairs":    in("many", lookup("many")(0), doc{{"$unwind", "$a0"}}),
		"sort":     in("c", doc{{"$group", doc{{"_id", nil}, {"l", doc{{"$push", "$$ROOT"}}}}}}, doc{{"$unwind", "$l"}}, doc{{"$sort", doc{{"l", 1}}}}),
		"set":      {{"update", "many"}, {"updates", array{doc{{"q", doc{}}, {"multi", true}, {"u", doc{{"$set", doc{{"big", long}}}}}}}}},
		"far":      {{"update", "many"}, {"updates", array{doc{{"q", doc{}}, {"multi", true}, {"u", doc{{"$push", doc{{"l", doc{{"$each", times(50_000, func(int) any { return 1 })}}}}}}}}}}},
		"pipe":     {{"update", "few"}, {"updates", array{doc{{"q", doc{}}, {"multi", true}, {"u", times(60, func(int) any { return twice })}}}}},
		"regexps": {{"find", "many"}, {"filter", doc{{"$or", times(5000, func(i int) any {
			return doc{{"_id", doc{{"$regex", fmt.Sprintf("(?:%s%d){1000}", strings.Repeat("x", 250), i)}}}}
		})}}}},
		"filter": {{"find", "many"}, {"filter", doc{{"$and", times(60_000, func(int) any { return doc{{"k", 1}} })}}}},
		"plan": {{"find", "few"}, {"projection", append(doc{}, func() (d doc) {
			for i := range 100_000 {
				d = append(d, field{fmt.Sprint("f", i), 1})
			}
			return d
		}()...)}},
		"concat": in("few", doc{{"$project", doc{{"x", doc{{"$reduce", doc{{"input", doc{{"$range", array{0, 5000}}}}, {"initialValue", "xxxxxxxx"}, {"in", doc{{"$concat", array{"$$value", "$$value"}}}}}}}}}}}),
		"nested": in("many", doc{{"$project", doc{{"x", doc{{"$map", doc{{"input", doc{{"$range", array{0, 5000}}}}, {"in", doc{{"$map", doc{{"input", doc{{"$range", array{0, 5000}}}}, {"in", "$$this"}}}}}}}}}}}}),
		"sets":   in("few", doc{{"$project", doc{{"x", doc{{"$setUnion", array{doc{{"$range", array{0, 200_000}}}, doc{{"$range", array{0, 200_000}}}}}}}}}}),
		"zip":    in("few", doc{{"$project", doc{{"x", doc{{"$zip", doc{{"inputs", times(300, func(int) any { return doc{{"$range", array{0, 100_000}}} })}}}}}}}}),
		"plans":  {{"explain", doc{{"find", "many"}, {"filter", doc{{"$and", times(30_000, func(int) any { return doc{{"_id", doc{{"$gt", 1}}}} })}}}}}},
		"unique": {{"createIndexes", "far"}, {"indexes", times(60, func(i int) any {
			return doc{{"key", doc{{"l", 1}, {fmt.Sprint("s", i), 1}}}, {"name", fmt.Sprint(i)}, {"unique", true}}
		})}},
		"distinct": {{"distinct", "c"}, {"key", "s"}},
		"all":      {{"find", "c"}, {"batchSize", 1000}},
	}
	for i := range 60 {
		var l array
		for k := range 6 {
			l = append(l, stages[(i*7+k*k*5+i/16*k)%len(stages)])
		}
		bombs[fmt.Sprint("mixed", i)] = in([]string{"c", "few", "many"}[i%3], l...)
	}
	for _, k := range names(bombs) {
		wiretest.Bomb(t, s, k, command(append(bombs[k], field{"$db", "x"})))
	}
	if d := c.do(bombs["doubling"]); d.get("code") != int32(10334) || !strings.HasPrefix(d.str("errmsg"), "BSONObj size: ") {
		t.Errorf("%s", d)
	}
	if d := c.do(bombs["nested"]); d.get("code") != int32(292) { // it takes a second, and no client believes in a time limit then
		t.Errorf("%s", d)
	}
	if n, _ := number(c.do(doc{{"count", "few"}}).get("n")); n != 2 {
		t.Errorf("%v documents", n)
	}
	c.End()
}

// What is deep or large comes back after a restart.
func TestDeepDocuments(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	s := wiretest.Restart(t, New, d, func(s any) {
		c := client{wiretest.Dial(t, s, "mongodb"), "x"}
		c.do(doc{{"insert", "c"}, {"documents", array{doc{{"_id", 1}}}}})
		c.do(in3("c", slices.Repeat(array{doc{{"$addFields", doc{{"a", doc{{"b", doc{{"c", "$$ROOT"}}}}}}}}}, 40), doc{{"$out", "deep"}}))
		c.End()
	})
	c := client{wiretest.Dial(t, s, "mongodb"), "x"}
	if n, _ := number(c.do(doc{{"count", "c"}}).get("n")); n != 1 {
		t.Error("nothing was kept")
	}
	c.End()
}

func in3(coll string, stages array, more ...any) doc {
	return doc{{"aggregate", coll}, {"cursor", doc{}}, {"pipeline", append(stages, more...)}}
}
