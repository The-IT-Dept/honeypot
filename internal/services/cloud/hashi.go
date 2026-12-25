package cloud

import (
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

func init() {
	web.Register("consul", consul) // 8500
	web.Register("vault", vault)   // 8200
	web.Register("nomad", nomad)   // 4646
}

// folder is a small key and value store of one source, laid over what everybody finds.
type folder struct {
	mu   sync.Mutex
	m    map[string]string // an empty string is a deleted key
	size int
}

func (f *folder) set(k, v string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil {
		f.m = map[string]string{}
	}
	if len(f.m) >= 128 || f.size+len(k)+len(v)-len(f.m[k]) > 128<<10 {
		return false
	}
	f.size += len(k) + len(v) - len(f.m[k])
	f.m[k] = v
	return true
}

// over returns base with the source's changes, and its keys in order.
func (f *folder) over(base map[string]string) (m map[string]string, keys []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m = map[string]string{}
	for _, l := range []map[string]string{base, f.m} {
		for k, v := range l {
			if m[k] = v; v == "" {
				delete(m, k)
			}
		}
	}
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return m, keys
}

// hashiStyle is Go's server with the products' own JSON: no newline at the end, indented for ?pretty.
var hashiStyle = func() web.Style { s := web.GoHTTP; s.JSON = web.Go; return s }()

func hashiSend(r *web.Req, code int, v any) {
	if r.Query().Has("pretty") {
		r.Raw(code, web.Format{Comma: ",", Colon: ": ", Indent: "    ", HTML: true}.JSON(v))
		return
	}
	r.JSON(code, v)
}

// altered is o with other values, which leaves o itself as it was.
func altered(o web.O, kv ...any) web.O {
	o = slices.Clone(o)
	for i := 0; i+1 < len(kv); i += 2 {
		o = o.Set(kv[i].(string), kv[i+1]) //nolint:forcetypeassert // the names are ours
	}
	return o
}

// hashiNames gives the fields of what a client sent the names that the documentation has for them. They may be written in
// any way: "name" and "Service_Name" are taken for "Name" and "ServiceName".
func hashiNames(v any, depth int) any {
	switch t := v.(type) {
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = hashiNames(x, depth+1)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, x := range t {
			n, ok := hashiFields[strings.ToLower(strings.ReplaceAll(k, "_", ""))]
			if !ok {
				n = k
			}
			if out[n] = x; n != "Meta" && depth < 8 {
				out[n] = hashiNames(x, depth+1)
			}
		}
		return out
	}
	return v
}

var hashiFields = func() map[string]string {
	m := map[string]string{}
	for _, k := range strings.Fields("ID Name Tags Address Port Meta Check Checks CheckID Notes Args ScriptArgs Script HTTP TCP UDP GRPC TTL Interval Timeout Status Output ServiceID Node Service AliasNode AliasService OSService H2PING KV Verb Key Value") {
		m[strings.ToLower(k)] = k
	}
	return m
}()
