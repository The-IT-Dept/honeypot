package story

import (
	"maps"
	"strconv"
	"sync"
)

// mostKept is more labels than an install has. Should a label ever follow what a visitor sends, this is where it ends.
const mostKept = 6000

// Kept are the choices that an install has made from the lists in this program, by label. The lists change from one
// release to the next, and the machine must not: what was chosen once is saved, and wins over what the seed would choose
// now. A nil one keeps nothing.
type Kept struct {
	mu    sync.Mutex
	words map[string]string
	grown bool
}

// Keep begins with what was saved earlier, or with nothing.
func Keep(words map[string]string) *Kept {
	k := &Kept{words: maps.Clone(words)}
	if k.words == nil {
		k.words = map[string]string{}
	}
	return k
}

// Word is what was chosen under a label the first time. It is chosen now if there is nothing yet.
func (k *Kept) Word(label string, choose func() string) string {
	if k == nil {
		return choose()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	w, ok := k.words[label]
	if !ok {
		w = choose()
		if len(k.words) < mostKept {
			k.words[label], k.grown = w, true
		}
	}
	return w
}

// number is Word for a number below n. One that is not below it now belongs to a list that has become shorter.
func (k *Kept) number(label string, n int, choose func() int) int {
	if v, err := strconv.Atoi(k.Word(label, func() string { return strconv.Itoa(choose()) })); err == nil && v >= 0 && v < n {
		return v
	}
	return choose()
}

// Grown gives all choices if there are more of them than the last time it was asked, and otherwise nil.
func (k *Kept) Grown() map[string]string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.grown {
		return nil
	}
	k.grown = false
	return maps.Clone(k.words)
}
