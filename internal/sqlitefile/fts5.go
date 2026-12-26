package sqlitefile

import (
	"bytes"
	"encoding/binary"
	"maps"
	"slices"
	"strings"
)

// Trigrams puts texts into a table of FTS5 with one column and the tokenizer "trigram": the texts themselves, and an
// index of one segment in which each three letters are found. No list of an index may be longer than a page.
func (d *DB) Trigrams(table string, texts []string) {
	const leafSize = 4050 // FTS5's own size of a page of the index
	lists, last, tokens := map[string][]byte{}, map[string]int{}, 0
	for i, t := range texts {
		id := i + 1
		low := []rune(strings.ToLower(t))
		at := map[string][]int{}
		n := max(len(low)-2, 0)
		for p := range n {
			w := string(low[p : p+3])
			at[w] = append(at[w], p)
		}
		tokens += n
		for w, l := range at {
			var where []byte
			was := 0
			for _, p := range l {
				where, was = varint(where, uint64(p-was+2)), p //nolint:gosec // they go up
			}
			lists[w] = append(varint(varint(lists[w], uint64(id-last[w])), uint64(2*len(where))), where...) //nolint:gosec // as above
			last[w] = id
		}
		d.Add(table+"_content", "id c0", []any{id, t})
		d.Add(table+"_docsize", "id sz", []any{id, varint(nil, uint64(n))}) //nolint:gosec // a length
	}
	d.Add(table+"_config", "k v", []any{"version", 4})
	if len(lists) == 0 {
		d.Add(table+"_data", "id block", []any{1, []byte{}}, []any{10, make([]byte, 7)})
		return
	}
	var leaf, places []byte // a page of the index, and where words begin in it
	var word string         // the last on it
	begun, number := 0, 0
	first := []byte{}
	flush := func() {
		number++
		binary.BigEndian.PutUint16(leaf[2:], uint16(len(leaf)))                              //nolint:gosec // within a page
		d.Add(table+"_data", "id block", []any{1<<37 + number, slices.Concat(leaf, places)}) // of the first segment
		d.Add(table+"_idx", "segid term pgno", []any{1, first, 2 * number})
	}
	for _, w := range slices.Sorted(maps.Keys(lists)) {
		term := "0" + w // the main index, and not one of prefixes
		if leaf != nil && len(leaf)+len(places)+len(term)+len(lists[w])+8 > leafSize {
			flush()
			first = []byte(term[:shared(word, term)+1])
			leaf = nil
		}
		if leaf == nil {
			leaf, places, begun, word = make([]byte, 4, leafSize), nil, 0, ""
		} else {
			leaf = varint(leaf, uint64(shared(word, term))) //nolint:gosec // a length
		}
		at := len(leaf)
		if word != "" {
			at -= len(varint(nil, uint64(shared(word, term)))) //nolint:gosec // as above
		}
		places, begun = varint(places, uint64(at-begun)), at //nolint:gosec // they go up
		rest := term[shared(word, term):]
		leaf = slices.Concat(leaf, varint(nil, uint64(len(rest))), []byte(rest), lists[w])
		word = term
		if len(leaf)+len(places) > leafSize && d.err == nil {
			d.err = ErrLarge
		}
	}
	flush()
	var sizes, structure bytes.Buffer
	sizes.Write(varint(varint(nil, uint64(len(texts))), uint64(tokens))) //nolint:gosec // counts
	structure.Write(make([]byte, 4))
	for _, n := range []int{1, 1, 1, 0, 1, 1, 1, number} { // levels, segments, writes, and of the one level: none merging, one segment, which it is, from which page to which
		structure.Write(varint(nil, uint64(n))) //nolint:gosec // counts
	}
	d.Add(table+"_data", "id block", []any{1, sizes.Bytes()}, []any{10, structure.Bytes()})
}

// shared is how many bytes two words have in common at the front.
func shared(a, b string) int {
	n := 0
	for n < min(len(a), len(b)) && a[n] == b[n] {
		n++
	}
	return n
}
