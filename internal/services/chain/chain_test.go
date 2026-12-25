package chain

import (
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/identity"
)

// TestChain checks what a client can: that the blocks follow each other in time and number, by their hashes and by the
// rule for the base fee, and that every transaction is signed by whom it says and has the next number of that sender.
func TestChain(t *testing.T) {
	e := newEther(identity.Seed("one"))
	at := time.Date(2026, 12, 25, 15, 36, 20, 0, time.UTC)
	head := e.at(at)
	if head < 26708250 || head > 26708350 {
		t.Fatalf("the head is %d", head)
	}
	if n := e.at(at.Add(365 * 24 * time.Hour)); n-head < 2_600_000 || n-head > 2_620_000 {
		t.Errorf("%d blocks in a year", n-head)
	}
	bad, low, high := 0, uint64(1<<60), uint64(0)
	for n := head - 5000; n < head; n++ {
		h, before := e.header(n), e.header(n-1)
		if e.at(time.Unix(int64(h.time)+2, 0)) != n || h.time <= before.time { //nolint:gosec // of this century
			t.Fatalf("block %d is at %d, after one at %d", n, h.time, before.time)
		}
		if h.parent != before.hash {
			t.Fatalf("block %d does not follow", n)
		}
		if hash(coin.Keccak(h.rlp())) != h.hash || h.fee != next(before.fee, before.gas) {
			bad++
		}
		low, high = min(low, h.fee), max(high, h.fee)
	}
	if bad > 3 || low < 10e6 || high > 3e9 {
		t.Errorf("%d blocks do not hold together; the base fee is from %d to %d", bad, low, high)
	}
	b, later := e.block(head-70), e.block(head-70+phases)
	nonces := map[coin.Address]uint64{}
	var gas uint64
	for i := range b.txs {
		x := &b.txs[i]
		y, err := coin.ParseTx(x.Raw())
		if err != nil {
			t.Fatal(err)
		}
		if from, err := y.From(); err != nil || from != x.from || hash(y.Hash()) != x.hash {
			t.Fatalf("transaction %d is not signed: %v", i, err)
		}
		if x.price.Uint64() < b.fee || x.Gas < x.used {
			t.Errorf("transaction %d pays %d and uses %d of %d", i, x.price, x.used, x.Gas)
		}
		gas += x.used
		nonces[x.from] = x.Nonce
	}
	if gas != b.gas || len(b.txs) < 40 {
		t.Errorf("%d transactions use %d of %d", len(b.txs), gas, b.gas)
	}
	for _, x := range later.txs {
		if n, ok := nonces[x.from]; ok && n+1 != x.Nonce {
			t.Errorf("%s goes from %d to %d", x.from, n, x.Nonce)
		}
	}
	if n, ok := e.find(b.hash, head); !ok || n != b.number {
		t.Errorf("a block is not found by its hash")
	}
	if n, ok := e.known(b.txs[3].hash); !ok || n != b.number {
		t.Errorf("a transaction is not found by its hash")
	}
}

// TestOldHeaders walks through the past: what everybody needs has to stay where it is.
func TestOldHeaders(t *testing.T) {
	e := newEther(identity.Seed("one"))
	now := e.at(time.Now()) / epochLen
	last, before := e.of(now), e.of(now-1)
	var wg sync.WaitGroup
	for i := range uint64(8) {
		wg.Go(func() { e.of(now - 9 + i%4) })
	}
	wg.Wait()
	for i := range uint64(4) {
		e.of(now - 20 + i)
	}
	if e.of(now) != last || e.of(now-1) != before || len(e.epochs) != maxEpochs || len(e.used) != maxEpochs {
		t.Errorf("%d epochs are kept, and not the last", len(e.epochs))
	}
}

func BenchmarkBlock(b *testing.B) {
	e := newEther(identity.Seed("one"))
	n := e.at(time.Now())
	e.header(n)
	for i := range b.N {
		e.fill(e.header(n - uint64(i)%1000)) //nolint:gosec // positive
	}
}
func BenchmarkEpoch(b *testing.B) {
	e := newEther(identity.Seed("one"))
	for i := range b.N {
		e.of(6000 + uint64(i)) //nolint:gosec // positive
	}
}
