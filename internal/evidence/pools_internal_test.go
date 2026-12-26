package evidence

import "testing"

// The quick look before the slow expression must let everything by that the expression finds.
func TestQuickLookForPools(t *testing.T) {
	for _, s := range []string{
		"./m -o pool.example.org:3333 -u w", "./m -O=pool.example.org:3333", "./m --url=pool.example.org:3333", "./m --URL pool.example.org:3333",
		"-o\tx; ./m -o a.example.org:1", "STRATUM+TCP://pool.example.org:3333", `{"url": "stratum2+tls://10.0.0.1:443"}`, "stratum+ssl://pool.example.org:1",
	} {
		if !pools.MatchString(s) {
			t.Errorf("%q has no pool", s)
		}
		if !mayNamePool(s) {
			t.Errorf("%q is passed over", s)
		}
	}
	if mayNamePool("curl -s http://192.0.2.1:8080/") {
		t.Error("looks for a pool where none can be")
	}
}
