package py

import (
	"encoding/binary"
	"strings"
	"time"
)

// zoneFile is the file of a time zone in /usr/share/zoneinfo, which the pretend machine does not have: what Go knows of
// the zone, for as long as anybody will ask about. nil means that there is no such zone.
func zoneFile(name string) Value {
	l, err := time.LoadLocation(name)
	if err != nil || name == "" || name == "Local" {
		return nil
	}
	type kind struct {
		off  int32
		dst  byte
		name string
	}
	var kinds []kind
	var at, which, names []byte
	begins := map[string]byte{}
	last := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	n := uint32(0)
	for t := time.Date(1901, 1, 1, 0, 0, 0, 0, time.UTC).In(l); ; {
		abbr, off := t.Zone()
		k := kind{int32(off), 0, abbr}
		if t.IsDST() {
			k.dst = 1
		}
		i := 0
		for i < len(kinds) && kinds[i] != k {
			i++
		}
		if i == len(kinds) {
			kinds = append(kinds, k)
			if _, ok := begins[abbr]; !ok {
				begins[abbr] = byte(len(names))
				names = append(names, abbr+"\x00"...)
			}
		}
		if len(kinds) > 1 {
			at = binary.BigEndian.AppendUint64(at, uint64(t.Unix()))
			which = append(which, byte(i))
			n++
		}
		_, end := t.ZoneBounds()
		if end.IsZero() || end.After(last) {
			break
		}
		t = end.In(l)
	}
	head := func(b []byte, counts ...uint32) []byte {
		b = append(b, "TZif2"+strings.Repeat("\x00", 15)...)
		for _, n := range counts {
			b = binary.BigEndian.AppendUint32(b, n)
		}
		return b
	}
	b := head(nil, 0, 0, 0, 0, 1, 1)
	b = append(b, make([]byte, 7)...)
	b = head(b, 0, 0, 0, n, uint32(len(kinds)), uint32(len(names)))
	b = append(append(b, at...), which...)
	for _, k := range kinds {
		b = append(binary.BigEndian.AppendUint32(b, uint32(k.off)), k.dst, begins[k.name])
	}
	return Bytes(append(b, string(names)+"\n\n"...))
}
