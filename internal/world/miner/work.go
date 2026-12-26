package miner

import (
	"math"
	"time"
)

// work is what an algorithm takes of a GPU, and what a B200 makes of it.
type work struct {
	rate float64
	unit scale
	mib  int
	load int     // per cent of the GPU
	fee  float64 // per cent that SRBMiner-MULTI takes
	dag  float64 // GB that are made first
}

// works are the figures of the algorithms. That of pearlhash was measured by others on the same GPU. The rest are those
// of an H100, or of a large consumer card, times what this one has more of what the algorithm needs: memory bandwidth or
// integer units.
var works = map[string]work{
	"pearlhash": {1.38e15, tera, 2914, 100, 2, 0},
	"kawpow":    {4.7e8, mega, 6874, 100, 0.85, 5.6}, "progpow_zano": {4.4e8, mega, 6402, 100, 1, 5.1}, "firopow": {4.4e8, mega, 6790, 100, 0.85, 5.5}, "evrprogpow": {4.5e8, mega, 5120, 100, 0.85, 3.9}, "meowpow": {4.5e8, mega, 5320, 100, 0.85, 4.1},
	"autolykos2": {1.71e9, mega, 7422, 96, 1, 0}, "octopus": {6.5e8, mega, 9310, 97, 2, 8.2}, "ethash": {7.1e8, mega, 7318, 88, 0.65, 6.7}, "etchash": {7.4e8, mega, 4802, 88, 0.65, 3.9}, "fishhash": {2.1e8, mega, 7166, 94, 1, 4.6}, "ubqhash": {7.2e8, mega, 4300, 88, 0.65, 3.4},
	"karlsenhashv2": {2e8, mega, 7166, 94, 1, 4.6}, "nexapow": {6.2e8, mega, 3240, 100, 2, 0}, "alephium": {1.1e10, giga, 1190, 100, 0.7, 0}, "sha256ton": {1.6e10, giga, 1190, 100, 1, 0}, "sha512256d": {7.3e9, giga, 1190, 100, 1, 0}, "sha3x": {2.9e9, giga, 1190, 100, 1, 0},
	"xelishashv3": {1.12e5, kilo, 22_310, 92, 3, 0}, "dynexsolve": {9.4e4, kilo, 29_800, 98, 2, 0}, "verushash": {2.6e8, mega, 1190, 100, 0.85, 0}, "qhash": {1.8e9, giga, 1650, 100, 2, 0}, "blake3": {1.1e10, giga, 1190, 100, 1, 0},
	"equi125_4": {290, sols, 3410, 100, 2, 0}, "equi144_5": {560, sols, 3120, 100, 1, 0}, "equi192_7": {270, sols, 3980, 100, 1, 0}, "beam-iii": {240, sols, 3900, 100, 1, 0}, "cr29": {41, grph, 5870, 99, 2, 0}, "c30ctx": {8.6, grph, 7340, 99, 2.5, 0}, "c31": {7.7, grph, 8100, 99, 2, 0}, "c32": {4.6, grph, 7900, 99, 2, 0},
}

// alias are other names of the same.
var alias = map[string]string{
	"etc": "etchash", "eth": "ethash", "autolykos": "autolykos2", "autolykos_v2": "autolykos2", "progpowz": "progpow_zano", "progpow-zano": "progpow_zano", "blake3_alephium": "alephium", "zelhash": "equi125_4", "flux": "equi125_4", "xelishashv2_pepew": "xelishashv3", "xelishashv2": "xelishashv3", "progpow_epic": "progpow_zano",
	"nexa": "nexapow", "karlsenhash": "karlsenhashv2", "blake3-alephium": "alephium", "sha3x_tari": "sha3x", "progpow-veil": "progpow_zano", "progpow_veil": "progpow_zano", "progpow": "progpow_zano", "prl": "pearlhash", "pearl": "pearlhash", "rvn": "kawpow", "beamhash": "beam-iii",
}

// workOf is the work of an algorithm. One that is not known does about as much as the usual ones.
func workOf(algo string) work {
	a := lower(algo)
	if n, ok := alias[a]; ok {
		a = n
	}
	if w, ok := works[a]; ok {
		return w
	}
	return work{3.6e8, mega, 5642, 100, 1, 0}
}

// hashes is what card i makes at a time, or all of them together if i is below 0.
func (r *Run) hashes(i int, at time.Duration) float64 {
	if i < 0 {
		sum := 0.0
		for k := range r.Cards {
			sum += r.hashes(k, at)
		}
		return sum
	}
	card := r.near(r.rate, 0.012, aCard, i) // no two are quite alike
	return r.near(card, 0.006, aRate, i<<32+int(at/(15*time.Second)))
}

// mean is what card i makes over a longer time, or all if i is below 0.
func (r *Run) mean(i int) float64 {
	if i < 0 {
		sum := 0.0
		for k := range r.Cards {
			sum += r.mean(k)
		}
		return sum
	}
	return r.near(r.rate, 0.012, aCard, i)
}

// watts, warm and mhz are what a GPU shows under the load of the miner. The readings of nvidia-smi come to the same.
func (r *Run) watts(i int, at time.Duration) float64 {
	c := r.Cards[i]
	return float64(r.host.Machine.GPUPowerW) * (0.2 + 0.72*float64(c.Load)/100 + 0.02*float64(r.noise(aWatt, i<<32+int(at/(5*time.Second)), 2001)-1000)/1000)
}

func (r *Run) warm(i int, at time.Duration) (core, mem int) {
	c, up := r.Cards[i], 1-math.Exp(-max(0, (at-r.Busy).Seconds())/25)
	was := [2]int{34 + c.GPU%3, 40 + c.GPU%3}
	if c.GPU < len(r.host.Warm) {
		was = r.host.Warm[c.GPU]
	}
	hot := func(is, to int) int { return is + int(math.Round(float64(max(0, to-is))*up)) }
	return hot(was[0], 46+17*c.Load/100+c.GPU%3), hot(was[1], 56+18*c.Load/100+c.GPU%3)
}

func (r *Run) mhz(i int) int { return 1830 - 15*(r.Cards[i].GPU%3) }

// shares is how many shares have been found by a time, by card i or by all if i is below 0, and how many of them the
// pool did not take.
func (r *Run) shares(b beat, i int, at time.Duration) (good, bad int) {
	n := r.upTo(b, at)
	if i < 0 {
		bad = refusals(r, n)
		return n - bad, bad
	}
	cards := max(1, len(r.Cards))
	for k := n / cards * cards; k < n; k++ {
		if r.finder(k) == i {
			good++
		}
	}
	good += n / cards
	bad = (refusals(r, n) + (cards-1-i+r.firstRefusal())%cards) / cards // the cards take turns at that as well
	return max(0, good-bad), bad
}

// finder is the card that found the kth share: each finds one before any finds another.
func (r *Run) finder(k int) int {
	n := max(1, len(r.Cards))
	return (k + r.noise(aShare, k/n, n)) % n
}

// refusal is how many shares there are to one that comes too late.
const refusal = 173

func (r *Run) firstRefusal() int { return 40 + r.noise(aStart, 0, refusal-40) }

func (r *Run) refused(k int) bool {
	return k >= r.firstRefusal() && (k-r.firstRefusal())%refusal == 0
}

func refusals(r *Run, n int) int {
	if n <= r.firstRefusal() {
		return 0
	}
	return (n-r.firstRefusal()-1)/refusal + 1
}

// reply is how long the pool took to answer to the kth share, in milliseconds.
func (r *Run) reply(k int) int { return int(r.way.Trip/time.Millisecond) + 1 + r.noise(aReply, k, 9) }

// found is how often shares come. That is much the same for a large machine as for a small one, since pools set the
// difficulty by how fast a miner is.
func (r *Run) found(from time.Duration, say func(k int, at time.Duration) string) beat {
	r.every = seconds(16 + float64(r.noise(aShare, -1, 90))/10)
	return beat{first: from, every: r.every, spread: r.every - time.Second, what: aShare, say: say}
}
