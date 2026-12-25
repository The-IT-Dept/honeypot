package cloud

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// The request that ended the honeypot has the answer of a node that runs out of memory, and the next one is served.
func TestElasticNestedAggregations(t *testing.T) {
	c := webtest.New(t, "elasticsearch")
	n := make([]string, 1000)
	for i := range n {
		n[i] = strconv.Itoa(i)
	}
	c.JSON(201, "PUT", "/zz/_doc/1", `{"n":[`+strings.Join(n, ",")+`]}`)
	aggs := ""
	for range 3 {
		aggs = `{"a":{"terms":{"field":"n","size":1000}` + strings.TrimSuffix(`,"aggs":`+aggs, `,"aggs":`) + `}}`
	}
	res, body := c.Do("POST", "/zz/_search", `{"size":0,"aggs":`+aggs+`}`)
	if res.StatusCode != http.StatusTooManyRequests && res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "circuit_breaking_exception") && !strings.Contains(body, "too_many_buckets_exception") {
		t.Errorf("%d %.300s", res.StatusCode, body)
	}
	c.JSON(200, "POST", "/zz/_search", `{"size":0,"aggs":{"a":{"terms":{"field":"n"},"aggs":{"b":{"max":{"field":"n"}}}}}}`)
}

// TestManyFieldsAreMerged has as many fields as a document may have, and all of them again: to look for each took minutes.
func TestManyFieldsAreMerged(t *testing.T) {
	a, b := web.O{}, web.O{}
	for i := range 100_000 {
		a = append(a, "a"+strconv.Itoa(i), 1)
		b = append(b, "a"+strconv.Itoa(2*i), 2)
	}
	start := time.Now()
	c := esMerge(a, b, 0)
	if took := time.Since(start); took > raced.Limit(time.Second) || len(c) != 300_000 || c[1] != 2 || c[3] != 1 {
		t.Errorf("%d in %v", len(c), took)
	}
	if got := esText(esMerge(web.O{"x", web.O{"y", 1, "z", 2}, "x", 5}, web.O{"x", web.O{"z", 3, "w", 4}, "v", 6, "v", 7}, 0)); got != `{"x":{"y":1,"z":3,"w":4},"x":5,"v":7}` {
		t.Error(got)
	}
}
