package identity

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"strings"
	"testing"
)

// Installs that are out there must stay who they are: it has to be HMAC, whatever the lengths.
func TestSumIsHMAC(t *testing.T) {
	long := strings.Repeat("a label and a seed ", 30)
	for _, k := range []int{0, 1, 31, 32, 63, 64, 65, 128, 300} {
		for _, n := range []int{0, 1, 55, 56, 64, 191, 192, 193, 500} {
			m := hmac.New(sha256.New, []byte(long[:k]))
			m.Write([]byte(long[:n]))
			if got := Seed(long[:k]).sum(long[:n]); !bytes.Equal(got, m.Sum(nil)) {
				t.Errorf("a seed of %d and a label of %d: %x", k, n, got)
			}
		}
	}
}

func TestSumAllocatesNoMoreThanItGives(t *testing.T) {
	s := Seed("the seed of a test, of 32 bytes.")
	if n := testing.AllocsPerRun(100, func() { s.sum("a label/such as/there are") }); n > 1 {
		t.Errorf("%v allocations", n)
	}
}

func BenchmarkSum(b *testing.B) {
	s := Seed("the seed of a test, of 32 bytes.")
	for b.Loop() {
		s.sum("a label/such as/there are")
	}
}
