package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(cat, "cat")
	bin(tac, "tac")
	bin(nl, "nl")
	bin(head, "head")
	bin(tail, "tail")
	bin(wc, "wc")
	bin(sortCmd, "sort")
	bin(uniq, "uniq")
	bin(cut, "cut")
	bin(tr, "tr")
	bin(rev, "rev")
	bin(fold, "fold")
	bin(fmtCmd, "fmt")
	bin(expand, "expand")
	bin(unexpand, "unexpand")
	bin(paste, "paste")
	bin(join, "join")
	bin(comm, "comm")
	bin(shuf, "shuf")
	bin(tee, "tee")
}

func cat(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "A,show-all b,number-nonblank e E,show-ends n,number s,squeeze-blank t T,show-tabs u v,show-nonprinting", 1)
	if f == nil {
		return st
	}
	o := stdout(p)
	defer o.flush()
	ends := f.has("A", "e", "E")
	tabs := f.has("A", "t", "T")
	visible := f.has("A", "e", "t", "v")
	number, nonblank, squeeze := f.has("n", "b"), f.has("b"), f.has("s")
	n, blanks, fresh := 0, 0, true
	status := 0
	names := f.args
	if len(names) == 0 {
		names = []string{"-"}
	}
	for _, name := range names {
		r, err := open(ctx, p, name)
		if err != nil {
			o.flush()
			status = errf(p, "%s: %s", quoteName(name), errno(err))
			continue
		}
		if !ends && !tabs && !visible && !number && !squeeze {
			if d, ok := bigFile(r); ok && o.flush() && appends(p, d) {
				continue
			}
			if !copyOut(ctx, o, r) {
				return 1
			}
			continue
		}
		l := newLines(ctx, r, o)
		for {
			b, ended, ok := l.next()
			if !ok {
				break
			}
			if len(b) == 0 && ended && fresh {
				if blanks++; squeeze && blanks > 1 {
					continue
				}
			} else {
				blanks = 0
			}
			if number && fresh && (!nonblank || len(b) > 0) {
				n++
				o.f("%6d\t", n)
			}
			if visible || tabs {
				b = showBytes(b, visible, tabs)
			}
			o.w(b)
			if ended {
				if ends {
					o.s("$")
				}
				o.s("\n")
			}
			fresh = ended
		}
		if !o.ok {
			return 1
		}
	}
	return status
}

// copyOut streams r, passing on each piece as it comes.
func copyOut(ctx context.Context, o *out, r io.Reader) bool {
	buf := make([]byte, 64<<10)
	for ctx.Err() == nil {
		n, err := r.Read(buf)
		if n > 0 && (!o.w(buf[:n]) || !o.flush()) {
			return false
		}
		if err != nil {
			break
		}
	}
	return o.ok
}

// showBytes is cat -v: ^X for control characters and M- for the high half.
func showBytes(b []byte, visible, tabs bool) []byte {
	var o bytes.Buffer
	for _, c := range b {
		if c == '\t' {
			if tabs {
				o.WriteString("^I")
			} else {
				o.WriteByte(c)
			}
			continue
		}
		if !visible {
			o.WriteByte(c)
			continue
		}
		if c >= 0x80 {
			o.WriteString("M-")
			c -= 0x80
		}
		switch {
		case c < 0x20:
			o.WriteByte('^')
			o.WriteByte(c + '@')
		case c == 0x7f:
			o.WriteString("^?")
		default:
			o.WriteByte(c)
		}
	}
	return o.Bytes()
}

func splitKeep(b []byte) [][]byte {
	l := bytes.SplitAfter(b, []byte("\n"))
	if n := len(l); n > 0 && len(l[n-1]) == 0 {
		l = l[:n-1]
	}
	return l
}

// readAllLines gathers the lines of several files, for the commands that need them all at once.
func readAllLines(ctx context.Context, p *shell.Proc, names []string, delim byte) (l []string, status int) {
	total := 0
	status = inputs(ctx, p, names, func(name string, r io.Reader) bool {
		b, err := slurp(ctx, r)
		if total += len(b); err != nil || total > maxSlurp {
			status = errf(p, "write failed: /tmp/%s%s: No space left on device", base(p), "Vq3K9a")
			return false
		}
		if len(b) == 0 {
			return true
		}
		if delim != '\n' && !shell.Charge(ctx, int64(lineCost*bytes.Count(b, []byte{delim}))) {
			return false
		}
		s := strings.TrimSuffix(string(b), string(rune(delim)))
		l = append(l, strings.Split(s, string(rune(delim)))...)
		return true
	})
	return l, status
}

type sortKey struct {
	f1, c1, f2, c2 int
	num, rev, fold bool
	human, ver     bool
	general, dict  bool
	month, blank   bool
	coll           func(a, b string) int
}

func (k *sortKey) flags(s string) bool {
	for _, c := range s {
		switch c {
		case 'n':
			k.num = true
		case 'r':
			k.rev = true
		case 'f':
			k.fold = true
		case 'h':
			k.human = true
		case 'V':
			k.ver = true
		case 'g':
			k.general = true
		case 'd':
			k.dict = true
		case 'M':
			k.month = true
		case 'b':
			k.blank = true
		case 'i':
		default:
			return false
		}
	}
	return true
}

func parseKey(s string) (k sortKey, why string) {
	number := func(rest *string, msg string) int {
		i := 0
		for i < len(*rest) && (*rest)[i] >= '0' && (*rest)[i] <= '9' {
			i++
		}
		if i == 0 && why == "" {
			why = msg + ": invalid count at start of " + curly(*rest)
		}
		v, _ := strconv.Atoi((*rest)[:min(i, 9)])
		*rest = (*rest)[i:]
		return v
	}
	stray := func(m string) {
		if why == "" {
			why = m + ": invalid field specification " + curly(s)
		}
	}
	rest := s
	letters := func() {
		i := strings.IndexByte(rest+",", ',')
		if !k.flags(rest[:i]) {
			stray("stray character in field spec")
		}
		rest = rest[i:]
	}
	if k.f1 = number(&rest, "invalid number at field start"); k.f1 == 0 {
		stray("field number is zero")
	}
	if strings.HasPrefix(rest, ".") {
		rest = rest[1:]
		if k.c1 = number(&rest, "invalid number after '.'"); k.c1 == 0 {
			stray("character offset is zero")
		}
	}
	letters()
	if strings.HasPrefix(rest, ",") {
		rest = rest[1:]
		if k.f2 = number(&rest, "invalid number after ','"); k.f2 == 0 {
			stray("field number is zero")
		}
		if strings.HasPrefix(rest, ".") {
			rest = rest[1:]
			k.c2 = number(&rest, "invalid number after '.'")
		}
		if letters(); rest != "" {
			stray("stray character in field spec")
		}
	}
	return k, why
}

// extract returns the part of a line a key names. Without -t a field starts at the blanks before it.
func (k *sortKey) extract(s, sep string) string {
	if k.f1 == 0 {
		return s
	}
	field := func(n int) (start, end int) { // of field n, from 1
		i := 0
		for f := 1; ; f++ {
			start = i
			if sep != "" {
				if j := strings.Index(s[i:], sep); j >= 0 {
					end = i + j
				} else {
					end = len(s)
				}
				i = min(end+len(sep), len(s))
			} else {
				for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
					i++
				}
				for i < len(s) && s[i] != ' ' && s[i] != '\t' {
					i++
				}
				end = i
			}
			if f == n {
				return start, end
			}
			if end == len(s) {
				return len(s), len(s)
			}
		}
	}
	a, _ := field(k.f1)
	if k.blank || k.c1 > 0 && k.blank {
		for a < len(s) && (s[a] == ' ' || s[a] == '\t') {
			a++
		}
	}
	a = min(a+max(k.c1-1, 0), len(s))
	b := len(s)
	if k.f2 > 0 {
		st, end := field(k.f2)
		b = end
		if k.c2 > 0 {
			b = min(st+k.c2, len(s))
		}
	}
	return s[a:max(a, b)]
}

func leadingNum(s string) float64 {
	s = strings.TrimLeft(s, " \t")
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
		i++
	}
	f, _ := strconv.ParseFloat(s[:i], 64)
	return f
}

// humanUnit is the place of a number's suffix in KMGTPE, below zero for a negative number.
func humanUnit(s string) int {
	s = strings.TrimLeft(s, " \t")
	n := leadingNum(s)
	rest := strings.TrimLeft(s, "-.0123456789")
	if rest == "" || n == 0 {
		return 0
	}
	e := strings.IndexByte("KMGTPEZYRQ", rest[0]) + 1
	if rest[0] == 'k' {
		e = 1
	}
	if n < 0 {
		return -e
	}
	return e
}

// generalNum is a number as strtod reads it. What is not one comes before all that are, and nan before them.
func generalNum(s string) float64 {
	s = strings.TrimLeft(s, " \t\n")
	for n := min(len(s), 64); n > 0; n-- {
		if v, err := strconv.ParseFloat(strings.ReplaceAll(s[:n], "_", "x"), 64); err == nil || errors.Is(err, strconv.ErrRange) {
			switch {
			case v != v:
				return -math.MaxFloat64
			case math.IsInf(v, -1):
				return -math.MaxFloat64 / 2
			}
			return v
		}
		if v, err := strconv.ParseInt(s[:n], 0, 64); err == nil && !strings.Contains(s[:n], "_") {
			return float64(v)
		}
	}
	return math.Inf(-1)
}

func (k *sortKey) compare(a, b string) int {
	c := 0
	switch {
	case k.num, k.human, k.general:
		x, y := leadingNum(a), leadingNum(b)
		if k.human { // the unit counts first, whatever the number
			if i, j := humanUnit(a), humanUnit(b); i != j {
				x, y = float64(i), float64(j)
			}
		}
		if k.general {
			x, y = generalNum(a), generalNum(b)
		}
		switch {
		case x < y:
			c = -1
		case x > y:
			c = 1
		}
	case k.ver:
		c = versionCompare(a, b)
	case k.month:
		c = month(a) - month(b)
	default:
		if k.dict {
			clean := func(r rune) rune {
				if r == ' ' || r == '\t' || r >= '0' && r <= '9' || r|0x20 >= 'a' && r|0x20 <= 'z' {
					return r
				}
				return -1
			}
			a, b = strings.Map(clean, a), strings.Map(clean, b)
		}
		if k.fold {
			a, b = strings.ToUpper(a), strings.ToUpper(b)
		}
		c = k.coll(a, b)
	}
	if k.rev {
		c = -c
	}
	return c
}

func month(s string) int {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) < 3 {
		return 0
	}
	i := strings.Index("JANFEBMARAPRMAYJUNJULAUGSEPOCTNOVDEC", s[:3])
	if i%3 != 0 {
		return 0
	}
	return i/3 + 1
}

// versionCompare orders runs of digits by value: file9 before file10.
func versionCompare(a, b string) int {
	if a == b {
		return 0
	}
	for _, s := range []string{"", ".", ".."} { // these come first
		if a == s {
			return -1
		}
		if b == s {
			return 1
		}
	}
	if x, y := a[0] == '.', b[0] == '.'; x != y { // then hidden files
		if x {
			return -1
		}
		return 1
	} else if x {
		a, b = a[1:], b[1:]
	}
	// The part before the suffix, like .tar.gz, counts first.
	if c := versionPart(a[:versionStem(a)], b[:versionStem(b)]); c != 0 {
		return c
	}
	return versionPart(a, b)
}

// versionStem is the length of a name without its suffixes: dots followed by a letter or ~ and then those or digits.
func versionStem(s string) int {
	i := len(s)
	for {
		j := i
		for j > 0 && (s[j-1] == '~' || isAlnum(s[j-1])) {
			j--
		}
		if j == i || j < 2 || s[j-1] != '.' || s[j] >= '0' && s[j] <= '9' {
			return i
		}
		i = j - 1
	}
}

func isAlnum(c byte) bool { return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z' }

func versionPart(a, b string) int {
	digit := func(s string, i int) bool { return i < len(s) && s[i] >= '0' && s[i] <= '9' }
	order := func(s string, i int) int {
		switch {
		case i >= len(s):
			return -1
		case digit(s, i):
			return 0
		case isAlnum(s[i]):
			return int(s[i])
		case s[i] == '~':
			return -2
		}
		return int(s[i]) + 256
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !digit(a, i) || j < len(b) && !digit(b, j) {
			if d := order(a, i) - order(b, j); d != 0 {
				return d
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		first := 0
		for digit(a, i) && digit(b, j) {
			if first == 0 {
				first = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if digit(a, i) {
			return 1
		}
		if digit(b, j) {
			return -1
		}
		if first != 0 {
			return first
		}
	}
	return 0
}

// oldKeys turns "+1 -2" into "-k 2,2".
func oldKeys(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return append(out, args[i:]...)
		}
		field := func(s string, add int) (string, bool) {
			j := 1
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			n, err := strconv.Atoi(s[1:j])
			if err != nil {
				return "", false
			}
			return strconv.Itoa(n+add) + s[j:], true
		}
		if len(a) > 1 && a[0] == '+' {
			if k, ok := field(a, 1); ok {
				if i+1 < len(args) && len(args[i+1]) > 1 && args[i+1][0] == '-' {
					if to, ok := field(args[i+1], 0); ok {
						k += "," + to
						i++
					}
				}
				out = append(out, "-k", k)
				continue
			}
		}
		out = append(out, a)
	}
	return out
}

func sortCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parseArgs(p, "n,numeric-sort r,reverse f,ignore-case h,human-numeric-sort V,version-sort g,general-numeric-sort d,dictionary-order M,month-sort b,ignore-leading-blanks i,ignore-nonprinting R,random-sort u,unique c C ,check? s,stable m,merge z,zero-terminated k:,key t:,field-separator o:,output S:,buffer-size T:,temporary-directory ,parallel: ,sort: ,random-source: ,batch-size: ,compress-program: ,debug ,files0-from:", 2, oldKeys(p.Args))
	if f == nil {
		return st
	}
	if how := f.get("check", ""); f.has("check") {
		how, ok := argMatch(p, "--check", or(how, "diagnose-first"), [][]string{{"quiet", "silent"}, {"diagnose-first"}})
		if !ok {
			return 2
		}
		f.seq = append(f.seq, opt{map[bool]string{true: "C", false: "c"}[how == "quiet"], ""})
	}
	var def sortKey
	for _, x := range f.seq {
		if len(x.key) == 1 && strings.Contains("nrfhVgdMbi", x.key) {
			def.flags(x.key)
		}
	}
	word, ok := choice(p, f, "sort", "--sort", "general-numeric human-numeric month numeric random version")
	if !ok {
		return 1
	}
	switch word {
	case "numeric":
		def.num = true
	case "human-numeric":
		def.human = true
	case "version":
		def.ver = true
	case "general-numeric":
		def.general = true
	case "month":
		def.month = true
	case "random":
		f.seq = append(f.seq, opt{"R", ""})
	}
	order := ""
	for _, c := range []struct {
		on bool
		c  string
	}{{def.dict, "d"}, {def.general, "g"}, {def.human, "h"}, {def.month, "M"}, {def.num, "n"}, {f.has("R"), "R"}, {def.ver, "V"}} {
		if c.on {
			order += c.c
		}
	}
	switch {
	case f.has("c") && f.has("C"):
		order = "cC"
	case f.has("c", "C") && f.has("o"):
		order = f.last("c", "C") + "o"
	case len(order) < 2 || order == "RV" || order == "dR":
		order = ""
	}
	if order != "" {
		errf(p, "options '-%s' are incompatible", order)
		return 2
	}
	if f.has("c", "C") && len(f.args) > 1 {
		errf(p, "extra operand %s not allowed with -%s", quote(f.args[1]), f.last("c", "C"))
		return 2
	}
	if s := f.get("S", "1"); strings.Trim(s, "0123456789") != "" {
		if _, ok := size(strings.TrimSuffix(strings.TrimSuffix(s, "%"), "b")); !ok {
			errf(p, "invalid -S argument %s", quote(s))
			return 2
		}
	}
	if s := f.get("parallel", "1"); strings.Trim(s, "0123456789") != "" || s == "" {
		errf(p, "invalid --parallel argument %s", quote(s))
		return 2
	}
	if f.has("t") && f.get("t", "") == "" {
		errf(p, "empty tab")
		return 2
	}
	sep := f.get("t", "")
	if sep == `\0` {
		sep = "\x00"
	} else if len(sep) > 1 {
		errf(p, "multi-character tab %s", curly(sep))
		return 2
	}
	var keys []sortKey
	for _, s := range f.all("k") {
		k, why := parseKey(s)
		if why != "" {
			errf(p, "%s", why)
			return 2
		}
		if !strings.ContainsAny(s, "nrfhVgdMbi") { // it takes the global flags if it has none
			r := def
			r.f1, r.c1, r.f2, r.c2 = k.f1, k.c1, k.f2, k.c2
			k = r
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		keys = []sortKey{def}
	}
	delim := byte('\n')
	if f.has("z") {
		delim = 0
	}
	if s := f.get("batch-size", "16"); strings.Trim(s, "0123456789") != "" || s == "" || s == "0" || s == "1" {
		if errf(p, "invalid --batch-size argument %s", curly(s)); s == "0" || s == "1" {
			errf(p, "minimum --batch-size argument is %s", curly("2"))
		}
		return 2
	}
	if from := f.get("files0-from", ""); f.has("files0-from") {
		if len(f.args) > 0 {
			errf(p, "extra operand %s", quote(f.args[0]))
			warn(p, "file operands cannot be combined with --files0-from")
			return mistake(p, 2)
		}
		b, err := slurpFile(ctx, p, from)
		if err != nil {
			errf(p, "open failed: %s: %s", quoteName(from), errno(err))
			return 2
		}
		if f.args = strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00"); len(b) == 0 {
			errf(p, "no input from %s", quote(from))
			return 2
		}
	}
	for _, n := range f.args {
		if _, err := open(ctx, p, n); err != nil && !isDir(p, n) {
			errf(p, "cannot read: %s: %s", quoteName(n), errno(err))
			return 2
		}
	}
	l, st := readAllLines(ctx, p, f.args, delim)
	if st != 0 {
		return 2
	}
	coll := collate(p)
	for i := range keys {
		keys[i].coll = coll
	}
	cmp := func(a, b string) int {
		for i := range keys {
			if c := keys[i].compare(keys[i].extract(a, sep), keys[i].extract(b, sep)); c != 0 {
				return c
			}
		}
		return 0
	}
	if f.has("c", "C") {
		for i := 1; i < len(l); i++ {
			if c := cmp(l[i-1], l[i]); c > 0 || c == 0 && f.has("u") {
				if f.has("c") {
					name := "-"
					if len(f.args) > 0 {
						name = f.args[0]
					}
					errf(p, "%s:%d: disorder: %s", name, i+1, l[i])
				}
				return 1
			}
		}
		return 0
	}
	if f.has("R") {
		rand.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] }) //nolint:gosec // sort -R
	} else {
		sort.SliceStable(l, func(i, j int) bool {
			c := cmp(l[i], l[j])
			if c == 0 && !f.has("s", "u") {
				if c = coll(l[i], l[j]); def.rev {
					c = -c
				}
			}
			return c < 0
		})
	}
	var b strings.Builder
	o := stdout(p)
	defer o.flush()
	last := -1
	for i, s := range l {
		if f.has("u") && last >= 0 && cmp(l[last], s) == 0 {
			continue
		}
		last = i
		if f.has("o") {
			b.WriteString(s)
			b.WriteByte(delim)
		} else if !o.s(s, string(rune(delim))) {
			return 2
		}
	}
	if name := f.get("o", ""); name != "" {
		if err := save(p, name, []byte(b.String()), umasked, false); err != nil {
			errf(p, "open failed: %s: %s", name, errno(err))
			return 2
		}
	}
	return 0
}

func uniq(ctx context.Context, p *shell.Proc) int {
	args := slices.Clone(p.Args)
	for i, a := range args { // the old way: -N skips fields, and +N bytes
		if a == "--" {
			break
		}
		if len(a) > 1 && strings.Trim(a[1:], "0123456789") == "" && (a[0] == '-' || a[0] == '+') {
			args[i] = map[byte]string{'-': "-f", '+': "-s"}[a[0]] + a[1:]
		}
	}
	f, st := parseArgs(p, "c,count d,repeated D,all-repeated? u,unique i,ignore-case f:,skip-fields s:,skip-chars w:,check-chars z,zero-terminated ,group?", 1, args)
	if f == nil {
		return st
	}
	groups, how := f.get("group", ""), f.get("D", "")
	if groups != "" {
		m, ok := argMatch(p, "--group", groups, [][]string{{"prepend"}, {"append"}, {"separate"}, {"both"}})
		if !ok {
			return 1
		}
		groups = m
	} else if f.has("group") {
		groups = "separate"
	}
	if how != "" {
		m, ok := argMatch(p, "--all-repeated", how, [][]string{{"none"}, {"prepend"}, {"separate"}})
		if !ok {
			return 1
		}
		how = m
	}
	if f.has("group") && f.has("c", "d", "D", "u") {
		errf(p, "--group is mutually exclusive with -c/-d/-D/-u")
		return mistake(p, 1)
	}
	if f.has("D") && f.has("c") {
		errf(p, "printing all duplicated lines and repeat counts is meaningless")
		return mistake(p, 1)
	}
	for _, x := range []struct{ o, what string }{{"f", "fields to skip"}, {"s", "bytes to skip"}, {"w", "bytes to compare"}} {
		if v := f.get(x.o, "0"); strings.Trim(v, "0123456789") != "" || v == "" {
			return errf(p, "%s: invalid number of %s", v, x.what)
		}
	}
	if !operands(p, f, 0, 2) {
		return 1
	}
	in := "-"
	if len(f.args) > 0 {
		in = f.args[0]
	}
	r, err := open(ctx, p, in)
	if err != nil {
		return errf(p, "%s: %s", in, errno(err))
	}
	o := stdout(p)
	defer o.flush()
	var file bytes.Buffer
	toFile := len(f.args) > 1 && f.args[1] != "-"
	skipF, _ := strconv.Atoi(f.get("f", "0"))
	skipC, _ := strconv.Atoi(f.get("s", "0"))
	width, err := strconv.Atoi(f.get("w", ""))
	if err != nil {
		width = 1 << 30
	}
	key := func(s string) string {
		for i := 0; i < skipF && s != ""; i++ {
			s = strings.TrimLeft(s, " \t")
			s = s[len(s)-len(strings.TrimLeft(s, " \t")):]
			if j := strings.IndexAny(s, " \t"); j >= 0 {
				s = s[j:]
			} else {
				s = ""
			}
		}
		s = s[min(max(skipC, 0), len(s)):]
		s = s[:min(max(width, 0), len(s))]
		if f.has("i") {
			s = strings.ToLower(s)
		}
		return s
	}
	n, sets := 0, 0
	prev := ""
	end := "\n"
	if f.has("z") {
		end = "\x00"
	}
	emit := func() {
		if n == 0 || f.has("d") && n < 2 || f.has("u") && n > 1 || f.has("D", "group") {
			return
		}
		s := prev + end
		if f.has("c") {
			s = fmt.Sprintf("%7d %s", n, s)
		}
		if toFile {
			if file.Len()+len(s) <= maxSlurp && shell.Charge(ctx, int64(len(s))) {
				file.WriteString(s)
			}
			return
		}
		o.s(s)
	}
	l := newLines(ctx, r, o)
	l.delim = end[0]
	for b, _, ok := l.next(); ok; b, _, ok = l.next() {
		s := string(b)
		if n > 0 && key(s) == key(prev) {
			if n++; f.has("D") {
				if n == 2 && !f.has("u") {
					if sets++; how == "prepend" || how == "separate" && sets > 1 {
						o.s(end)
					}
					o.s(prev, end)
				}
				o.s(s, end)
			} else if groups != "" {
				o.s(s, end)
			}
			continue
		}
		emit()
		if groups != "" {
			if n > 0 || groups == "prepend" || groups == "both" {
				o.s(end)
			}
			o.s(s, end)
		}
		prev, n = s, 1
	}
	emit()
	if n > 0 && (groups == "append" || groups == "both") {
		o.s(end)
	}
	if toFile {
		if err := save(p, f.args[1], file.Bytes(), umasked, false); err != nil {
			return errf(p, "%s: %s", f.args[1], errno(err))
		}
	}
	return 0
}

type span struct{ lo, hi int }

// ranges reads cut's lists: 1,3-5,7-.
func ranges(s string) ([]span, string) {
	var l []span
	for _, part := range strings.Split(strings.NewReplacer(" ", ",", "\t", ",").Replace(s), ",") {
		if part == "" {
			return nil, "fields are numbered from 1"
		}
		a, b, dash := strings.Cut(part, "-")
		x, y := 1, 1<<30
		for _, n := range []string{a, b} {
			if i := strings.IndexFunc(n, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
				return nil, "invalid field value " + curly(n[i:])
			}
		}
		var e1, e2 error
		if a != "" {
			x, e1 = strconv.Atoi(a)
		}
		if b != "" {
			y, e2 = strconv.Atoi(b)
		}
		if !dash {
			y = x
		}
		switch {
		case e1 != nil:
			return nil, "field number " + curly(a) + " is too large"
		case e2 != nil:
			return nil, "field number " + curly(b) + " is too large"
		case a == "" && b == "":
			return nil, "invalid range with no endpoint: " + part
		case x < 1:
			return nil, "fields are numbered from 1"
		case y < x:
			return nil, "invalid decreasing range"
		}
		l = append(l, span{x, y})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].lo < l[j].lo })
	out := l[:1]
	for _, r := range l[1:] { // those that overlap are one
		if last := &out[len(out)-1]; r.lo <= last.hi {
			last.hi = max(last.hi, r.hi)
		} else {
			out = append(out, r)
		}
	}
	return out, ""
}

func inRanges(l []span, n int) bool {
	for _, r := range l {
		if n >= r.lo && n <= r.hi {
			return true
		}
	}
	return false
}

// trSet expands a tr set: ranges, classes and escapes. length pads "[x*]" repeats.
func trSet(s string) ([]byte, string) {
	var b []byte
	for i := 0; i < len(s); {
		if i+3 < len(s) && s[i] == '[' && (s[i+1] == ':' || s[i+1] == '=') {
			if j := strings.Index(s[i+2:], s[i+1:i+2]+"]"); j >= 0 {
				name := s[i+2 : i+2+j]
				n := len(b)
				switch {
				case s[i+1] == ':' && name == "":
					return nil, "missing character class name '[::]'"
				case name == "":
					return nil, "missing equivalence class character '[==]'"
				case s[i+1] == '=' && len(name) > 1:
					return nil, name + ": equivalence class operand must be a single character"
				case s[i+1] == '=':
					b = append(b, name[0])
				default:
					for c := range 256 {
						if inClass(name, byte(c)) {
							b = append(b, byte(c))
						}
					}
					if len(b) == n {
						return nil, "invalid character class " + curly(name)
					}
				}
				i += j + 4
				continue
			}
		}
		if s[i] == '[' && i+3 < len(s) && s[i+2] == '*' {
			if j := strings.IndexByte(s[i:], ']'); j > 0 {
				n, _ := strconv.Atoi(s[i+3 : i+j])
				if n <= 0 || n > 256 {
					n = 256
				}
				b = append(b, bytes.Repeat([]byte{s[i+1]}, n)...)
				i += j + 1
				continue
			}
		}
		c, n := trChar(s[i:])
		i += n
		if i+1 < len(s) && s[i] == '-' {
			hi, n := trChar(s[i+1:])
			if hi < c {
				return nil, fmt.Sprintf("range-endpoints of '%s-%s' are in reverse collating sequence order", string(rune(c)), string(rune(hi)))
			}
			for x := int(c); x <= int(hi); x++ {
				b = append(b, byte(x))
			}
			i += 1 + n
			continue
		}
		b = append(b, c)
		if len(b) > 1<<16 {
			break
		}
	}
	return b, ""
}

func trChar(s string) (byte, int) {
	if s[0] != '\\' || len(s) == 1 {
		return s[0], 1
	}
	if i := strings.IndexByte(`\abfnrtv`, s[1]); i >= 0 {
		return "\\\a\b\f\n\r\t\v"[i], 2
	}
	n := 1
	for n < 4 && n < len(s) && s[n] >= '0' && s[n] <= '7' {
		n++
	}
	if n > 1 {
		v, _ := strconv.ParseUint(s[1:n], 8, 16)
		return byte(v), n
	}
	return s[1], 2
}

func inClass(name string, c byte) bool {
	lower, upper, digit := c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9'
	switch name {
	case "lower":
		return lower
	case "upper":
		return upper
	case "digit":
		return digit
	case "alpha":
		return lower || upper
	case "alnum":
		return lower || upper || digit
	case "space":
		return c == ' ' || c >= 9 && c <= 13
	case "blank":
		return c == ' ' || c == '\t'
	case "cntrl":
		return c < 32 || c == 127
	case "print":
		return c >= 32 && c < 127
	case "graph":
		return c > 32 && c < 127
	case "punct":
		return c > 32 && c < 127 && !lower && !upper && !digit
	case "xdigit":
		return digit || c|0x20 >= 'a' && c|0x20 <= 'f'
	}
	return false
}

func tr(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "+c,C,complement d,delete s,squeeze-repeats t,truncate-set1", 1)
	if f == nil {
		return st
	}
	del, squeeze := f.has("d"), f.has("s")
	need := 2
	if del != squeeze {
		need = 1
	}
	switch {
	case len(f.args) == 0:
		errf(p, "missing operand")
	case len(f.args) < need:
		errf(p, "missing operand after %s", curly(f.args[0]))
		if del {
			warn(p, "Two strings must be given when both deleting and squeezing repeats.")
		} else {
			warn(p, "Two strings must be given when translating.")
		}
	case len(f.args) > 2 || del && !squeeze && len(f.args) > 1:
		errf(p, "extra operand %s", curly(f.args[len(f.args)-1]))
	default:
		need = 0
	}
	if need > 0 {
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	a, msg := trSet(f.args[0])
	var b []byte
	if msg == "" && len(f.args) > 1 {
		b, msg = trSet(f.args[1])
	}
	if msg != "" {
		return errf(p, "%s", msg)
	}
	if f.has("c") {
		var in [256]bool
		for _, c := range a {
			in[c] = true
		}
		a = a[:0:0]
		for c := range 256 {
			if !in[c] {
				a = append(a, byte(c))
			}
		}
	}
	var to [256]byte
	var kill, sq [256]bool
	for i := range to {
		to[i] = byte(i)
	}
	switch {
	case del:
		for _, c := range a {
			kill[c] = true
		}
		for _, c := range b {
			sq[c] = squeeze
		}
	case len(f.args) > 1:
		if len(b) == 0 {
			return errf(p, "when not truncating set1, string2 must be non-empty")
		}
		for i, c := range a {
			if i >= len(b) {
				if f.has("t") {
					break
				}
				to[c] = b[len(b)-1]
			} else {
				to[c] = b[i]
			}
		}
		for _, c := range b {
			sq[c] = squeeze
		}
	default:
		for _, c := range a {
			sq[c] = true
		}
	}
	o := stdout(p)
	defer o.flush()
	last := -1
	buf := make([]byte, 32<<10)
	for ctx.Err() == nil {
		n, err := p.Stdin.Read(buf)
		w := buf[:0]
		for _, c := range buf[:n] {
			if kill[c] {
				continue
			}
			c = to[c]
			if sq[c] && last == int(c) {
				continue
			}
			last = int(c)
			w = append(w, c)
		}
		if !o.w(w) || !o.flush() {
			return 1
		}
		if err != nil {
			break
		}
	}
	return 0
}

// mapLines runs f over every line of the files.
func mapLines(ctx context.Context, p *shell.Proc, names []string, o *out, f func(s string) string) int {
	return inputs(ctx, p, names, func(_ string, r io.Reader) bool {
		l := newLines(ctx, r, o)
		for b, ended, ok := l.next(); ok; b, ended, ok = l.next() {
			o.s(f(string(b)))
			if ended {
				o.s("\n")
			}
		}
		return o.ok
	})
}

func rev(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "0,zero", 1)
	if f == nil {
		return st
	}
	o := stdout(p)
	defer o.flush()
	status := 0
	names := f.args
	if len(names) == 0 {
		names = []string{"-"}
	}
	for _, n := range names {
		if n != "-" && !exists(p, n) {
			status = errf(p, "cannot open %s: No such file or directory", n)
			continue
		}
		status = max(status, mapLines(ctx, p, []string{n}, o, func(s string) string {
			r := []rune(s)
			for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
				r[i], r[j] = r[j], r[i]
			}
			return string(r)
		}))
	}
	return status
}

// grid lays items out in tab-stopped columns, filling down unless across is set.
func grid(o *out, items []string, width, tab int, across bool) {
	most := 0
	for _, s := range items {
		most = max(most, utf8.RuneCountInString(s))
	}
	w := (most/tab + 1) * tab
	cols := max(1, width/w)
	rows := (len(items) + cols - 1) / cols
	for r := range rows {
		for c := range cols {
			i := c*rows + r
			if across {
				i = r*cols + c
			}
			if i >= len(items) {
				break
			}
			next := i + rows
			if across {
				next = i + 1
			}
			o.s(items[i])
			if c < cols-1 && next < len(items) {
				n := utf8.RuneCountInString(items[i])
				o.s(strings.Repeat("\t", (w-n+tab-1)/tab))
			}
		}
		if !o.s("\n") {
			return
		}
	}
}

func shuf(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "n:,head-count e,echo i:,input-range r,repeat o:,output z,zero-terminated ,random-source:", 1)
	if f == nil {
		return st
	}
	n, ok := size(f.get("n", "9223372036854775807"))
	if !ok {
		return errf(p, "invalid line count: %s", curly(f.get("n", "")))
	}
	o := stdout(p)
	defer o.flush()
	if f.has("i") {
		a, b, _ := strings.Cut(f.get("i", ""), "-")
		lo, e1 := strconv.ParseInt(a, 10, 64)
		hi, e2 := strconv.ParseInt(b, 10, 64)
		if e1 != nil || e2 != nil || hi < lo || lo < 0 {
			return errf(p, "invalid input range: %s", curly(f.get("i", "")))
		}
		// A stride that shares no factor with the length visits every number once, in no memory.
		count := hi - lo + 1
		if count <= 0 {
			count = 1<<63 - 1
		}
		at, step := rand.Int64N(count), rand.Int64N(count)|1 //nolint:gosec // shuf
		for gcd(step, count) != 1 {
			step = rand.Int64N(count) | 1 //nolint:gosec // shuf
		}
		for i := int64(0); i < min(n, count) || f.has("r") && i < n; i++ {
			if f.has("r") {
				at = rand.Int64N(count) //nolint:gosec // shuf
			}
			if ctx.Err() != nil || !o.s(strconv.FormatInt(lo+at, 10), "\n") {
				break
			}
			if at += step; at >= count || at < 0 {
				at -= count
			}
		}
		return 0
	}
	l := f.args
	if !f.has("e") {
		if l, st = readAllLines(ctx, p, f.args, '\n'); st != 0 {
			return st
		}
	}
	if f.has("r") && len(l) > 0 {
		for i := int64(0); i < n && ctx.Err() == nil && o.s(l[rand.IntN(len(l))], "\n"); i++ { //nolint:gosec // shuf
		}
		return 0
	}
	l = append([]string(nil), l...)
	rand.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] }) //nolint:gosec // shuf
	for i := 0; i < len(l) && int64(i) < n; i++ {
		o.s(l[i], "\n")
	}
	return 0
}

func gcd(a, b int64) int64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func tee(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "a,append i,ignore-interrupts p ,output-error?", 1)
	if f == nil {
		return st
	}
	if _, ok := choice(p, f, "output-error", "--output-error", "warn warn-nopipe exit exit-nopipe"); !ok {
		return 1
	}
	status := 0
	var names []string
	for _, n := range f.args {
		// An empty write now, so that a file it cannot open is reported before anything is read.
		if err := save(p, n, nil, umasked, f.has("a")); err != nil {
			status = errf(p, "%s: %s", quoteName(n), errno(err))
			continue
		}
		names = append(names, n)
	}
	var all bytes.Buffer
	buf := make([]byte, 32<<10)
	for ctx.Err() == nil {
		n, err := p.Stdin.Read(buf)
		if n > 0 {
			if _, werr := p.Stdout.Write(buf[:n]); werr != nil && len(names) == 0 {
				return 1
			}
			if len(names) > 0 {
				if all.Len()+n > maxSlurp {
					status = errf(p, "%s: No space left on device", names[0])
					break
				}
				if !shell.Charge(ctx, int64(n)) {
					return 137
				}
				all.Write(buf[:n])
			}
		}
		if err != nil {
			break
		}
	}
	for _, n := range names {
		if all.Len() == 0 {
			break
		}
		if err := save(p, n, all.Bytes(), umasked, true); err != nil {
			status = errf(p, "%s: %s", quoteName(n), errno(err))
			continue
		}
		keep(p, n, all.Bytes())
	}
	return status
}
