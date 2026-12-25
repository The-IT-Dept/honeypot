package ai

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

// TestQdrantKeeps has the answers of a real Qdrant 1.21.0 to the same requests, but for the time that they took.
func TestQdrantKeeps(t *testing.T) {
	c := webtest.New(t, "qdrant")
	for _, x := range []struct {
		code                   int
		method, path, in, want string
	}{
		{200, "PUT", "q1", `{"vectors":{"size":4,"distance":"Dot"}}`, `{"result":true,"status":"ok"`},
		{409, "PUT", "q1", `{"vectors":{"size":4,"distance":"Dot"}}`, "{\"status\":{\"error\":\"Wrong input: Collection `q1` already exists!\"}"},
		{400, "PUT", "q4", `{"vectors":{"size":0,"distance":"Dot"}}`, `{"status":{"error":"Format error in JSON body: data did not match any variant of untagged enum VectorsConfig at line 1 column`},
		{200, "PUT", "q2", `{"vectors":{"size":2,"distance":"Cosine"}}`, `{"result":true`},
		{200, "PUT", "q3", `{"vectors":{"a":{"size":2,"distance":"Euclid"}}}`, `{"result":true`},
		{200, "PUT", "q1/points?wait=true", `{"points":[{"id":2,"vector":[0.1,0.2,0.3,0.4],"payload":{"city":"Rome","n":5}},{"id":1,"vector":[1,0,0,0],"payload":{"city":"Oslo","tags":["a","b"]}},{"id":"5c56c793-69f3-4fbf-87e6-c4bf54c28c26","vector":[0,0,2,0]}]}`, `{"result":{"operation_id":1,"status":"completed"},"status":"ok"`},
		{200, "PUT", "q1/points", `{"batch":{"ids":[7],"vectors":[[1,1,1,1]],"payloads":[{"x":1}]}}`, `{"result":{"operation_id":2,"status":"acknowledged"}`},
		{400, "PUT", "q1/points", `{"points":[{"id":3,"vector":[1,2]}]}`, `{"status":{"error":"Wrong input: Vector dimension error: expected dim: 4, got 2"}`},
		{400, "PUT", "q1/points", `{"points":[{"id":"abc","vector":[1,2,3,4]}]}`, `{"status":{"error":"Format error in JSON body: value abc is not a valid point ID, valid values are either an unsigned integer or a UUID"},"time":0.0}`},
		{400, "PUT", "q1/points", `{"points":[]}`, `{"status":{"error":"Bad request: Empty update request"}`},
		{200, "POST", "q1/points/scroll", `{}`, `{"result":{"points":[{"id":1,"payload":{"city":"Oslo","tags":["a","b"]}},{"id":2,"payload":{"city":"Rome","n":5}},{"id":7,"payload":{"x":1}},{"id":"5c56c793-69f3-4fbf-87e6-c4bf54c28c26","payload":{}}],"next_page_offset":null}`},
		{200, "POST", "q1/points/scroll", `{"limit":2,"with_vector":true,"with_payload":false}`, `{"result":{"points":[{"id":1,"vector":[1.0,0.0,0.0,0.0]},{"id":2,"vector":[0.1,0.2,0.3,0.4]}],"next_page_offset":7}`},
		{200, "POST", "q1/points/scroll", `{"limit":2,"offset":7}`, `{"result":{"points":[{"id":7,"payload":{"x":1}},{"id":"5c56c793-69f3-4fbf-87e6-c4bf54c28c26","payload":{}}],"next_page_offset":null}`},
		{200, "POST", "q1/points/scroll", `{"filter":{"must":[{"key":"city","match":{"value":"Rome"}}]}}`, `{"result":{"points":[{"id":2,"payload":{"city":"Rome","n":5}}],`},
		{200, "POST", "q1/points/scroll", `{"filter":{"must_not":[{"key":"n","range":{"gte":5}}]}}`, `{"result":{"points":[{"id":1,"payload":{"city":"Oslo","tags":["a","b"]}},{"id":7,`},
		{200, "POST", "q1/points/search", `{"vector":[0,0,1,0],"limit":3,"with_payload":true,"with_vector":true}`, `{"result":[{"id":"5c56c793-69f3-4fbf-87e6-c4bf54c28c26","version":1,"score":2.0,"payload":{},"vector":[0.0,0.0,2.0,0.0]},{"id":7,"version":2,"score":1.0,"payload":{"x":1},"vector":[1.0,1.0,1.0,1.0]},{"id":2,"version":1,"score":0.3,"payload":{"city":"Rome","n":5},"vector":[0.1,0.2,0.3,0.4]}]`},
		{400, "POST", "q1/points/search", `{"vector":[0,0,1],"limit":3}`, `{"status":{"error":"Wrong input: Vector dimension error: expected dim: 4, got 3"}`},
		{400, "POST", "q1/points/search", `{"vector":[0,0,1,0]}`, "{\"status\":{\"error\":\"Format error in JSON body: missing field `limit` at line 1 column 20\"},\"time\":0.0}"},
		{200, "POST", "q1/points/query", `{"query":1}`, `{"result":{"points":[{"id":7,"version":2,"score":1.0},{"id":2,"version":1,"score":0.1},{"id":"5c56c793-69f3-4fbf-87e6-c4bf54c28c26","version":1,"score":0.0}]}`},
		{200, "POST", "q1/points/count", `{"exact":true,"filter":{"must":[{"key":"tags","match":{"any":["b"]}}]}}`, `{"result":{"count":1}`},
		{200, "GET", "q1/points/1", ``, `{"result":{"id":1,"payload":{"city":"Oslo","tags":["a","b"]},"vector":[1.0,0.0,0.0,0.0]}`},
		{404, "GET", "q1/points/99", ``, `{"status":{"error":"Not found: Point with id 99 does not exists!"}`},
		{200, "POST", "q1/points/payload?wait=true", `{"payload":{"z":1},"points":[1]}`, `{"result":{"operation_id":3,"status":"completed"}`},
		{200, "POST", "q1/points", `{"ids":[1,99]}`, `{"result":[{"id":1,"payload":{"city":"Oslo","tags":["a","b"],"z":1}}]`},
		{200, "POST", "q1/points/delete?wait=true", `{"points":[1]}`, `{"result":{"operation_id":4,"status":"completed"}`},
		{200, "POST", "q1/points/count", `{}`, `{"result":{"count":3}`},
		{200, "PUT", "q2/points", `{"points":[{"id":1,"vector":[3,4],"payload":{"a":{"b":1}}},{"id":2,"vector":[1,0]}]}`, `{"result"`},
		{200, "POST", "q2/points/scroll", `{"with_vector":true}`, `{"result":{"points":[{"id":1,"payload":{"a":{"b":1}},"vector":[0.6,0.8]},{"id":2,"payload":{},"vector":[1.0,0.0]}]`},
		{200, "POST", "q2/points/search", `{"vector":[1,1],"limit":5,"score_threshold":0.8}`, `{"result":[{"id":1,"version":1,"score":0.9899495}]`},
		{200, "PUT", "q3/points", `{"points":[{"id":1,"vector":{"a":[3,4]}},{"id":2,"vector":{"a":[0,0]}}]}`, `{"result"`},
		{200, "POST", "q3/points/search", `{"vector":{"name":"a","vector":[0,1]},"limit":5}`, `{"result":[{"id":2,"version":1,"score":1.0},{"id":1,"version":1,"score":4.2426405}]`},
		{404, "GET", "zz", ``, "{\"status\":{\"error\":\"Not found: Collection `zz` doesn't exist!\"}"},
		{200, "DELETE", "zz", ``, `{"result":false,"status":"ok"`},
	} {
		res, b := c.Do(x.method, "/collections/"+x.path, x.in)
		if res.StatusCode != x.code || !strings.HasPrefix(b, x.want) {
			t.Errorf("%s %s %s: %d %s", x.method, x.path, x.in, res.StatusCode, b)
		}
	}
	if n := web.Int(c.JSON(200, "GET", "/collections/q1", ""), 0, 0, 100, "result", "points_count"); n != 3 {
		t.Errorf("%d points", n)
	}

	// What was there before can be read in pieces, found, and deleted.
	name := web.Str(c.JSON(200, "GET", "/collections", ""), "result", "collections", "0", "name")
	v := c.JSON(200, "POST", "/collections/"+name+"/points/scroll", `{"limit":3}`)
	if web.Int(v, 0, 0, 9, "result", "next_page_offset") != 4 {
		t.Errorf("%v", v)
	}
	n := web.Int(c.JSON(200, "GET", "/collections/"+name, ""), 0, 0, 1<<30, "result", "points_count")
	c.JSON(200, "POST", "/collections/"+name+"/points/delete", `{"points":[1,2]}`)
	if m := web.Int(c.JSON(200, "GET", "/collections/"+name, ""), 0, 0, 1<<30, "result", "points_count"); m != n-2 {
		t.Errorf("%d points of %d after two were deleted", m, n)
	}
	near := web.List(c.JSON(200, "POST", "/collections/"+name+"/points/query", `{"query":7,"limit":4,"with_payload":true}`), "result", "points")
	if len(near) != 4 || web.Str(near[0], "payload", "text") == "" {
		t.Errorf("%v", near)
	}
}

func TestChromaKeeps(t *testing.T) {
	c := webtest.New(t, "chroma")
	const at = "/api/v2/tenants/default_tenant/databases/default_database/collections"
	id := web.Str(c.JSON(200, "POST", at, `{"name":"mine"}`), "id")
	c.JSON(409, "POST", at, `{"name":"mine"}`)
	c.JSON(201, "POST", at+"/"+id+"/add", `{"ids":["a","b"],"embeddings":[[1,0],[0,1]],"documents":["one","two"],"metadatas":[{"n":1},{"n":2}]}`)
	c.JSON(400, "POST", at+"/"+id+"/add", `{"ids":["c"],"embeddings":[[1,0,3]]}`)
	if _, b := c.Do("GET", at+"/"+id+"/count", ""); b != "2" {
		t.Errorf("%s points", b)
	}
	_, b := c.Do("POST", at+"/"+id+"/query", `{"query_embeddings":[[0,0.5]],"n_results":2}`)
	if !strings.HasPrefix(b, `{"ids":[["b","a"]],"embeddings":null,"documents":[["two","one"]],"uris":null,"metadatas":[[{"n":2},{"n":1}]],"distances":[[0.25,1.25]]`) {
		t.Error(b)
	}
	c.JSON(200, "POST", at+"/"+id+"/delete", `{"where":{"n":{"$gt":1}}}`)
	if _, b := c.Do("POST", at+"/"+id+"/get", `{}`); !strings.HasPrefix(b, `{"ids":["a"],"embeddings":null,"documents":["one"]`) {
		t.Error(b)
	}
}
