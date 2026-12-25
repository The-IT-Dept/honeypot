package git

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/textdiff"
)

// Change is a file that two states of a repository do not have alike. A mode of "" is for one that is not there.
type Change struct {
	Path     string
	From     string // the name it had, for one that was only moved
	Old, New File
	A, B     []byte // what they hold
	in       Repo
}

// Letter is how git names the change.
func (c Change) Letter() string {
	switch {
	case c.From != "":
		return "R"
	case c.Old.Mode == "":
		return "A"
	case c.New.Mode == "":
		return "D"
	case (c.Old.Mode == Link) != (c.New.Mode == Link):
		return "T"
	}
	return "M"
}

func binaryText(b []byte) bool { return bytes.IndexByte(b[:min(len(b), 8000)], 0) >= 0 }

// Versions are two of the same file.
func (r Repo) Versions(a, b []byte) Change { return Change{A: r.Hold(a), B: r.Hold(b), in: r} }

// Lines cuts a text after each line feed.
func Lines(b []byte) []string {
	l := strings.SplitAfter(string(b), "\n")
	if l[len(l)-1] == "" {
		l = l[:len(l)-1]
	}
	return l
}

// Edits are the lines that changed.
func (c Change) Edits() (a, b []string, l []textdiff.Edit) {
	a, b = Lines(c.A), Lines(c.B)
	return a, b, textdiff.Slide(a, b, textdiff.Compare(c.in.Rest, a, b))
}

// Count is how many lines were added and removed. They are -1 for a binary file.
func (c Change) Count() (added, removed int) {
	if binaryText(c.A) || binaryText(c.B) {
		return -1, -1
	}
	_, _, l := c.Edits()
	for _, e := range l {
		added += e.B2 - e.B1
		removed += e.A2 - e.A1
	}
	return added, removed
}

// Header is what comes before the hunks.
func (c Change) Header() string {
	if c.From != "" {
		return "diff --git a/" + c.From + " b/" + c.Path + "\nsimilarity index 100%\nrename from " + c.From + "\nrename to " + c.Path + "\n"
	}
	s := "diff --git a/" + c.Path + " b/" + c.Path + "\n"
	oldID, newID := Short(c.Old.ID), Short(c.New.ID)
	from, to := "a/"+c.Path, "b/"+c.Path
	mode := ""
	switch {
	case c.Old.Mode == "":
		s += "new file mode " + c.New.Mode + "\n"
		oldID, from = Zero[:7], "/dev/null"
	case c.New.Mode == "":
		s += "deleted file mode " + c.Old.Mode + "\n"
		newID, to = Zero[:7], "/dev/null"
	case c.Old.Mode != c.New.Mode:
		s += "old mode " + c.Old.Mode + "\nnew mode " + c.New.Mode + "\n"
	default:
		mode = " " + c.Old.Mode
	}
	if oldID == newID {
		return s
	}
	s += "index " + oldID + ".." + newID + mode + "\n"
	switch {
	case binaryText(c.A) || binaryText(c.B):
		return s + "Binary files " + from + " and " + to + " differ\n"
	case len(c.A) == 0 && len(c.B) == 0:
		return s
	}
	return s + "--- " + from + "\n+++ " + to + "\n"
}

// Hunk is a run of changes with the lines around it.
type Hunk struct {
	A, B   int // the first lines, from 0
	NA, NB int
	Func   string   // the line that git shows after the numbers
	Lines  []string // each with its sign and its line feed
}

// Head is the line that begins it.
func (h Hunk) Head() string {
	span := func(at, n int) string {
		if n != 0 {
			at++
		}
		if n == 1 {
			return fmt.Sprint(at)
		}
		return fmt.Sprintf("%d,%d", at, n)
	}
	s := "@@ -" + span(h.A, h.NA) + " +" + span(h.B, h.NB) + " @@"
	if h.Func != "" {
		s += " " + h.Func
	}
	return s
}

// Hunks are the changes with around lines on each side.
func (c Change) Hunks(around int) (out []Hunk) {
	if binaryText(c.A) || binaryText(c.B) {
		return nil
	}
	a, b, l := c.Edits()
	for i := 0; i < len(l); {
		j := i
		for j+1 < len(l) && l[j+1].A1-l[j].A2 <= 2*around {
			j++
		}
		h := Hunk{A: max(0, l[i].A1-around)}
		h.B = l[i].B1 - (l[i].A1 - h.A)
		add := func(sign, s string) bool {
			if !c.in.room(hunkCost + len(s)) {
				return false
			}
			if !strings.HasSuffix(s, "\n") {
				s += "\n\\ No newline at end of file\n"
			}
			h.Lines = append(h.Lines, sign+s)
			return true
		}
		at := h.A
		for _, e := range l[i : j+1] {
			for ; at < e.A1; at++ {
				if !add(" ", a[at]) {
					return nil
				}
			}
			for ; at < e.A2; at++ {
				if !add("-", a[at]) {
					return nil
				}
			}
			for _, s := range b[e.B1:e.B2] {
				if !add("+", s) {
					return nil
				}
			}
		}
		end := min(len(a), l[j].A2+around)
		for ; at < end; at++ {
			if !add(" ", a[at]) {
				return nil
			}
		}
		h.NA = end - h.A
		h.NB = l[j].B2 + end - l[j].A2 - h.B
		for k := h.A - 1; k >= 0; k-- { // the last line before it that begins at the margin
			if s := a[k]; s != "" && (s[0] == '_' || s[0] == '$' || s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z') {
				s = strings.TrimRight(s, "\n")
				h.Func = strings.TrimRight(s[:min(len(s), 80)], " \t\r")
				break
			}
		}
		out = append(out, h)
		i = j + 1
	}
	return out
}

// Renames joins a file that went with one of the same content that came.
func Renames(l []Change) []Change {
	gone := map[string]int{}
	for i, c := range l {
		if _, ok := gone[c.Old.ID]; c.New.Mode == "" && !ok && len(c.A) > 0 {
			gone[c.Old.ID] = i
		}
	}
	used := map[int]bool{}
	for i := range l {
		c := &l[i]
		if k, ok := gone[c.New.ID]; ok && c.Old.Mode == "" && !used[k] {
			c.From, c.Old, c.A = l[k].Path, l[k].Old, l[k].A
			used[k] = true
		}
	}
	var out []Change
	for i, c := range l {
		if !used[i] {
			out = append(out, c)
		}
	}
	return out
}

// Between are the files in which two states differ, in the order of their paths. read gives their content.
func (r Repo) Between(a, b map[string]File, read func(path string, f File, isNew bool) []byte) (l []Change) {
	names := map[string]bool{}
	for p, f := range a {
		if b[p] != f {
			names[p] = true
		}
	}
	for p, f := range b {
		if a[p] != f {
			names[p] = true
		}
	}
	for _, p := range slices.Sorted(maps.Keys(names)) {
		c := Change{Path: p, Old: a[p], New: b[p], in: r}
		if c.Old.Mode != "" {
			c.A = r.Hold(read(p, c.Old, false))
		}
		if c.New.Mode != "" {
			c.B = r.Hold(read(p, c.New, true))
		}
		l = append(l, c)
	}
	return l
}
