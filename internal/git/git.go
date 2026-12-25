// Package git reads and writes repositories as git keeps them on the disk: loose objects, the index, refs and their
// logs. It is the one engine for all of them: those that the machine has from the start, that which the web server
// leaves open, and those that visitors make. What it reads may be a visitor's, so every size has a limit.
package git

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1" //nolint:gosec // git's object names
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxObject = 16 << 20 // bytes of one object
	maxTree   = 20000    // files of one commit
	maxWalk   = 5000     // commits that are looked at for one question
	maxDepth  = 64       // directories in each other
	maxPath   = 4096     // bytes of the name of a file
)

// Zero is the name that no object has.
const Zero = "0000000000000000000000000000000000000000"

// EmptyTree is the tree without files, which git knows without having it.
const EmptyTree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

// ErrNotFound is for objects and revisions that are not there.
var ErrNotFound = errors.New("not found")

// Disk holds the files of a .git directory, by their names below it.
type Disk interface {
	Read(name string) ([]byte, error)
	Write(name string, b []byte) error
	Remove(name string) error
	// List has what is directly below a directory; directories end in a slash.
	List(dir string) []string
}

// Memory is a Disk for a repository that is made to be copied elsewhere.
type Memory map[string][]byte

func (m Memory) Read(n string) ([]byte, error) {
	if b, ok := m[n]; ok {
		return b, nil
	}
	return nil, ErrNotFound
}

func (m Memory) Write(n string, b []byte) error { m[n] = b; return nil }
func (m Memory) Remove(n string) error          { delete(m, n); return nil }

// List implements Disk.
func (m Memory) List(dir string) []string {
	l := map[string]bool{}
	for n := range m {
		if r, ok := strings.CutPrefix(n, dir+"/"); ok {
			d, _, deeper := strings.Cut(r, "/")
			if deeper {
				d += "/"
			}
			l[d] = true
		}
	}
	return slices.Sorted(maps.Keys(l))
}

// Repo is a repository on a Disk.
type Repo struct {
	Disk Disk
	// Room, if there is one, is asked before n bytes are held, and told with -n when they are not any more. When it says
	// no the command ends, and with it what Disk reads.
	Room func(n int) bool
	Rest func() error // is called while something takes long, and ends it with an error
}

func (r Repo) room(n int) bool { return r.Room == nil || r.Room(n) }

const (
	lineCost  = 24 // bytes that a line of a file takes besides its text
	hunkCost  = 48 // and one of a hunk
	entryCost = 200
)

// Hold asks for the room of a file whose lines are looked at, and gives it back empty when there is none.
func (r Repo) Hold(b []byte) []byte {
	if !r.room(cost(b)) {
		return nil
	}
	return b
}

func cost(b []byte) int { return len(b) + lineCost*bytes.Count(b, []byte("\n")) }

// Drop gives back what Hold took.
func (r Repo) Drop(b []byte) { r.room(-cost(b)) }

// ID is the name of an object with that content.
func ID(kind string, data []byte) string {
	h := sha1.New() //nolint:gosec // git's object names
	_, _ = fmt.Fprintf(h, "%s %d\x00", kind, len(data))
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// Put stores an object.
func (r Repo) Put(kind string, data []byte) (string, error) {
	id := ID(kind, data)
	name := "objects/" + id[:2] + "/" + id[2:]
	if _, err := r.Disk.Read(name); err == nil {
		return id, nil
	}
	if !r.room(2 * len(data)) {
		return "", ErrNotFound
	}
	defer r.room(-2 * len(data))
	var z bytes.Buffer
	w, _ := zlib.NewWriterLevel(&z, zlib.BestSpeed) // git's own level for loose objects
	_, _ = fmt.Fprintf(w, "%s %d\x00", kind, len(data))
	_, _ = w.Write(data)
	_ = w.Close()
	return id, r.Disk.Write(name, z.Bytes())
}

// Object reads one.
func (r Repo) Object(id string) (kind string, data []byte, err error) {
	if id == EmptyTree {
		return "tree", nil, nil
	}
	if len(id) != 40 {
		return "", nil, ErrNotFound
	}
	b, err := r.Disk.Read("objects/" + id[:2] + "/" + id[2:])
	if err != nil {
		return "", nil, ErrNotFound
	}
	z, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return "", nil, err
	}
	in := bufio.NewReaderSize(z, 512)
	head, err := in.ReadSlice(0)
	if err != nil {
		return "", nil, err
	}
	kind, size, _ := strings.Cut(string(head[:len(head)-1]), " ")
	n, err := strconv.Atoi(size)
	if err != nil || n < 0 || n > maxObject || !r.room(n) {
		return "", nil, errors.New("corrupt object")
	}
	data = make([]byte, n)
	if _, err = io.ReadFull(in, data); err != nil {
		return "", nil, err
	}
	if _, err = in.ReadByte(); !errors.Is(err, io.EOF) {
		return "", nil, errors.New("corrupt object")
	}
	return kind, data, nil
}

// Objects lists the names of all loose objects.
func (r Repo) Objects() (l []string) {
	for _, d := range r.Disk.List("objects") {
		if d = strings.TrimSuffix(d, "/"); len(d) != 2 {
			continue
		}
		for _, n := range r.Disk.List("objects/" + d) {
			if len(n) == 38 {
				l = append(l, d+n)
			}
		}
	}
	slices.Sort(l)
	return l
}

// Person is who made something and when.
type Person struct {
	Name, Email string
	At          time.Time
}

func (p Person) String() string {
	return fmt.Sprintf("%s <%s> %d %s", p.Name, p.Email, p.At.Unix(), p.At.Format("-0700"))
}

func parsePerson(s string) (p Person) {
	name, rest, _ := strings.Cut(s, "<")
	mail, when, _ := strings.Cut(rest, ">")
	p.Name, p.Email = strings.TrimSpace(name), mail
	sec, zone, _ := strings.Cut(strings.TrimSpace(when), " ")
	n, _ := strconv.ParseInt(sec, 10, 64)
	loc := time.UTC
	if z, err := time.Parse("-0700", zone); err == nil && zone != "+0000" {
		loc = z.Location()
	}
	p.At = time.Unix(min(max(n, 0), 1<<40), 0).In(loc)
	return p
}

// Commit is one.
type Commit struct {
	ID, Tree          string
	Parents           []string
	Author, Committer Person
	Message           string // with its last line feed
}

// Subject is the first paragraph of the message on one line, and Body the rest.
func (c Commit) Subject() string {
	s, _, _ := strings.Cut(strings.TrimLeft(c.Message, "\n"), "\n\n")
	return strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", " ")
}

// Body is what follows the subject.
func (c Commit) Body() string {
	_, b, _ := strings.Cut(strings.TrimLeft(c.Message, "\n"), "\n\n")
	return b
}

// PutCommit stores a commit and returns its name.
func (r Repo) PutCommit(c Commit) (string, error) {
	var b strings.Builder
	b.WriteString("tree " + c.Tree + "\n")
	for _, p := range c.Parents {
		b.WriteString("parent " + p + "\n")
	}
	b.WriteString("author " + c.Author.String() + "\ncommitter " + c.Committer.String() + "\n\n" + c.Message)
	return r.Put("commit", []byte(b.String()))
}

// Commit reads the one that id names, through a tag if need be.
func (r Repo) Commit(id string) (Commit, error) {
	for range 5 {
		kind, b, err := r.Object(id)
		if err != nil {
			return Commit{}, err
		}
		if !r.room(len(b)) {
			return Commit{}, ErrNotFound
		}
		head, msg, _ := strings.Cut(string(b), "\n\n")
		c := Commit{ID: id, Message: msg}
		tagged := ""
		for l := range strings.SplitSeq(head, "\n") {
			k, v, _ := strings.Cut(l, " ")
			switch k {
			case "tree":
				c.Tree = v
			case "parent":
				if len(c.Parents) < 64 {
					c.Parents = append(c.Parents, v)
				}
			case "author":
				c.Author = parsePerson(v)
			case "committer":
				c.Committer = parsePerson(v)
			case "object":
				tagged = v
			}
		}
		if kind == "commit" {
			return c, nil
		}
		if id = tagged; kind != "tag" {
			break
		}
	}
	return Commit{}, ErrNotFound
}

// File is an entry of a tree: a file, or in Tree a directory of mode 40000.
type File struct{ Mode, ID string }

// The modes git knows.
const (
	Plain = "100644"
	Exec  = "100755"
	Link  = "120000"
	Dir   = "40000"
)

// Entry is a File with its name.
type Entry struct {
	Name string
	File
}

// Tree reads one directory.
func (r Repo) Tree(id string) (l []Entry, err error) {
	kind, b, err := r.Object(id)
	if err != nil || kind != "tree" {
		return nil, ErrNotFound
	}
	for len(b) > 0 && len(l) < maxTree {
		head, rest, ok := bytes.Cut(b, []byte{0})
		mode, name, _ := strings.Cut(string(head), " ")
		if !ok || len(rest) < 20 || name == "" || strings.Contains(name, "/") {
			return nil, errors.New("corrupt tree")
		}
		if !r.room(entryCost) {
			return nil, ErrNotFound
		}
		l = append(l, Entry{name, File{mode, hex.EncodeToString(rest[:20])}})
		b = rest[20:]
	}
	return l, nil
}

// Files are all the files below a tree, by their paths.
func (r Repo) Files(tree string) map[string]File {
	out := map[string]File{}
	var walk func(id, at string, depth int)
	walk = func(id, at string, depth int) {
		l, err := r.Tree(id)
		if err != nil || depth > maxDepth {
			return
		}
		for _, e := range l {
			if len(at)+len(e.Name) > maxPath {
				continue
			}
			if len(out) >= maxTree {
				return
			}
			if e.Mode == Dir {
				walk(e.ID, at+e.Name+"/", depth+1)
			} else if r.room(entryCost + len(at) + len(e.Name)) {
				out[at+e.Name] = e.File
			}
		}
	}
	walk(tree, "", 0)
	return out
}

// PutTree stores the directories that files need, and returns the one at the top.
func (r Repo) PutTree(files map[string]File) (string, error) {
	return r.putTree(files, slices.Sorted(maps.Keys(files)), "", 0)
}

func (r Repo) putTree(files map[string]File, names []string, at string, depth int) (string, error) {
	if depth > maxDepth {
		return "", errors.New("too deep")
	}
	var kids []Entry
	for i := 0; i < len(names); {
		rest := names[i][len(at):]
		dir, _, deeper := strings.Cut(rest, "/")
		if !deeper {
			kids = append(kids, Entry{rest, files[names[i]]})
			i++
			continue
		}
		j := i
		for j < len(names) && strings.HasPrefix(names[j], at+dir+"/") {
			j++
		}
		id, err := r.putTree(files, names[i:j], at+dir+"/", depth+1)
		if err != nil {
			return "", err
		}
		kids = append(kids, Entry{dir, File{Dir, id}})
		i = j
	}
	key := func(e Entry) string { // git sorts a directory as if its name ended in a slash
		if e.Mode == Dir {
			return e.Name + "/"
		}
		return e.Name
	}
	slices.SortFunc(kids, func(a, b Entry) int { return strings.Compare(key(a), key(b)) })
	var b []byte
	for _, e := range kids {
		id, err := hex.DecodeString(e.ID)
		if err != nil {
			return "", err
		}
		b = append(append(b, e.Mode+" "+e.Name+"\x00"...), id...)
	}
	return r.Put("tree", b)
}

// Head is the ref that HEAD points to, "" when it is detached, and the commit, "" when there is none yet.
func (r Repo) Head() (ref, id string) {
	b, _ := r.Disk.Read("HEAD")
	s := strings.TrimSpace(string(b[:min(len(b), 4096)]))
	if ref, ok := strings.CutPrefix(s, "ref: "); ok {
		return ref, r.Ref(ref)
	}
	return "", s
}

// Branch is a ref's short name.
func Branch(ref string) string {
	for _, p := range []string{"refs/heads/", "refs/tags/", "refs/remotes/"} {
		if s, ok := strings.CutPrefix(ref, p); ok {
			return s
		}
	}
	return ref
}

func isID(s string) bool {
	if len(s) != 40 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// Ref is what one names, or "".
func (r Repo) Ref(name string) string {
	for range 5 {
		b, err := r.Disk.Read(name)
		if err != nil {
			return r.packed()[name]
		}
		s := strings.TrimSpace(string(b[:min(len(b), 4096)]))
		to, more := strings.CutPrefix(s, "ref: ")
		if !more {
			if isID(s) {
				return s
			}
			return ""
		}
		name = to
	}
	return ""
}

func (r Repo) packed() map[string]string {
	m := map[string]string{}
	b, _ := r.Disk.Read("packed-refs")
	for l := range strings.SplitSeq(string(b[:min(len(b), 1<<20)]), "\n") {
		if id, name, ok := strings.Cut(strings.TrimSpace(l), " "); ok && isID(id) {
			m[name] = id
		}
	}
	return m
}

// Refs are all of them below a directory such as "refs/heads", with what they name.
func (r Repo) Refs(under string) map[string]string {
	m := map[string]string{}
	for n, id := range r.packed() {
		if strings.HasPrefix(n, under+"/") {
			m[n] = id
		}
	}
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		for _, n := range r.Disk.List(dir) {
			if d, ok := strings.CutSuffix(n, "/"); ok {
				if depth < 16 {
					walk(dir+"/"+d, depth+1)
				}
			} else if id := r.Ref(dir + "/" + n); id != "" && len(m) < maxTree {
				m[dir+"/"+n] = id
			}
		}
	}
	walk(under, 0)
	return m
}

// SetRef moves a ref and writes that down in its log, and in HEAD's when HEAD points to it. A name of "HEAD" is for one
// that is detached.
func (r Repo) SetRef(name, id string, by Person, why string) error {
	old := r.Ref(name)
	if old == "" {
		old = Zero
	}
	if err := r.Disk.Write(name, []byte(id+"\n")); err != nil {
		return err
	}
	if strings.HasPrefix(name, "refs/tags/") {
		return nil
	}
	if head, _ := r.Head(); head == name {
		r.Note("HEAD", old, id, by, why)
	}
	r.Note(name, old, id, by, why)
	return nil
}

// Note adds a line to a ref's log.
func (r Repo) Note(name, old, id string, by Person, why string) {
	b, _ := r.Disk.Read("logs/" + name)
	b = append(slices.Clone(b), old+" "+id+" "+by.String()+"\t"+strings.ReplaceAll(why, "\n", " ")+"\n"...)
	_ = r.Disk.Write("logs/"+name, b)
}

// DropRef takes a ref away with its log.
func (r Repo) DropRef(name string) {
	_ = r.Disk.Remove(name)
	_ = r.Disk.Remove("logs/" + name)
	if m := r.packed(); m[name] != "" {
		delete(m, name)
		_ = r.Pack(m)
	}
}

// Pack writes the file that holds many refs.
func (r Repo) Pack(m map[string]string) error {
	s := []byte("# pack-refs with: peeled fully-peeled sorted \n")
	for _, n := range slices.Sorted(maps.Keys(m)) {
		s = append(s, m[n]+" "+n+"\n"...)
		if kind, _, err := r.Object(m[n]); err == nil && kind == "tag" {
			if c, err := r.Commit(m[n]); err == nil {
				s = append(s, "^"+c.ID+"\n"...)
			}
		}
	}
	return r.Disk.Write("packed-refs", s)
}

// Move is a line of a ref's log.
type Move struct {
	Old, ID string
	By      Person
	Why     string
}

// Log is that of a ref, the newest first.
func (r Repo) Log(name string) (l []Move) {
	b, _ := r.Disk.Read("logs/" + name)
	for s := range strings.SplitSeq(string(b[max(0, len(b)-1<<20):]), "\n") {
		head, why, _ := strings.Cut(s, "\t")
		f := strings.SplitN(head, " ", 3)
		if len(f) == 3 && isID(f[0]) && isID(f[1]) {
			l = append(l, Move{f[0], f[1], parsePerson(f[2]), why})
		}
	}
	slices.Reverse(l)
	return l
}

// Resolve finds what a revision such as HEAD~2, main@{1}, 4f2a or v1^{tree} names. It may be of any kind.
func (r Repo) Resolve(rev string) (string, error) {
	if len(rev) > 1024 {
		return "", ErrNotFound
	}
	if tree, file, ok := strings.Cut(rev, ":"); ok {
		if tree == "" { // of the index
			for _, e := range r.Index() {
				if e.Path == path.Clean(file) {
					return e.ID, nil
				}
			}
			return "", ErrNotFound
		}
		id, err := r.Resolve(tree)
		if err != nil {
			return "", err
		}
		return r.below(id, file)
	}
	end := strings.IndexAny(rev, "~^")
	base, steps := rev, ""
	if end >= 0 {
		base, steps = rev[:end], rev[end:]
	}
	id, err := r.name(base)
	for err == nil && steps != "" {
		op := steps[0]
		steps = steps[1:]
		if op == '^' && strings.HasPrefix(steps, "{") {
			kind, rest, ok := strings.Cut(steps[1:], "}")
			if !ok {
				return "", ErrNotFound
			}
			steps = rest
			c, bad := r.Commit(id)
			switch {
			case kind == "tree" && bad == nil:
				id = c.Tree
			case kind == "commit" && bad == nil, kind == "" && bad == nil:
				id = c.ID
			case kind != "object":
				return "", ErrNotFound
			}
			continue
		}
		i := 0
		for i < len(steps) && steps[i] >= '0' && steps[i] <= '9' {
			i++
		}
		n := 1
		if i > 0 {
			n, _ = strconv.Atoi(steps[:min(i, 6)])
		}
		steps = steps[i:]
		if op == '^' {
			c, bad := r.Commit(id)
			if n == 0 {
				id, err = c.ID, bad
				continue
			}
			if bad != nil || n > len(c.Parents) {
				return "", ErrNotFound
			}
			id = c.Parents[n-1]
			continue
		}
		for range min(n, maxWalk) {
			c, bad := r.Commit(id)
			if bad != nil || len(c.Parents) == 0 {
				return "", ErrNotFound
			}
			id = c.Parents[0]
		}
	}
	return id, err
}

// name finds what a revision without steps means.
func (r Repo) name(s string) (string, error) {
	if base, n, ok := strings.Cut(s, "@{"); ok {
		k, err := strconv.Atoi(strings.TrimSuffix(n, "}"))
		if base == "" {
			base = "HEAD"
		}
		l := r.Log(r.Full(base))
		if err != nil || k < 0 || k >= len(l) {
			return "", ErrNotFound
		}
		return l[k].ID, nil
	}
	if s == "@" || s == "HEAD" || s == "" {
		if _, id := r.Head(); id != "" && s != "" {
			return id, nil
		}
		return "", ErrNotFound
	}
	if n := r.Full(s); n != "" {
		return r.Ref(n), nil
	}
	if isID(s) {
		return strings.ToLower(s), nil
	}
	if len(s) < 4 || len(s) > 40 || strings.Trim(strings.ToLower(s), "0123456789abcdef") != "" {
		return "", ErrNotFound
	}
	s = strings.ToLower(s)
	var found []string
	for _, n := range r.Disk.List("objects/" + s[:2]) {
		if strings.HasPrefix(s[:2]+n, s) {
			found = append(found, s[:2]+n)
		}
	}
	if len(found) != 1 {
		return "", ErrNotFound
	}
	return found[0], nil
}

// Full is the whole name of the ref that s means, or "".
func (r Repo) Full(s string) string {
	if s == "HEAD" || s == "@" {
		return "HEAD"
	}
	if strings.Contains(s, "..") || strings.HasPrefix(s, "/") {
		return ""
	}
	for _, p := range []string{"", "refs/", "refs/tags/", "refs/heads/", "refs/remotes/"} {
		if p == "" && !strings.HasPrefix(s, "refs/") && s != "FETCH_HEAD" && s != "ORIG_HEAD" {
			continue
		}
		if r.Ref(p+s) != "" {
			return p + s
		}
	}
	return ""
}

// below finds a file or directory of a commit or tree.
func (r Repo) below(id, file string) (string, error) {
	if c, err := r.Commit(id); err == nil {
		id = c.Tree
	}
	file = strings.Trim(path.Clean("/"+file), "/")
	if file == "" {
		return id, nil
	}
	for _, part := range strings.Split(file, "/") {
		l, err := r.Tree(id)
		i := slices.IndexFunc(l, func(e Entry) bool { return e.Name == part })
		if err != nil || i < 0 {
			return "", ErrNotFound
		}
		id = l[i].ID
	}
	return id, nil
}

// Walk lists the commits that from reach, the newest first and each before its parents, without those that not reach.
func (r Repo) Walk(from, not []string) (l []Commit) {
	hidden := map[string]bool{}
	for q := slices.Clone(not); len(q) > 0 && len(hidden) < maxWalk; q = q[1:] {
		if hidden[q[0]] {
			continue
		}
		hidden[q[0]] = true
		if c, err := r.Commit(q[0]); err == nil {
			q = append(q, c.Parents...)
		}
	}
	seen := map[string]bool{}
	kids := map[string]int{} // that have not been listed
	all := map[string]Commit{}
	order := []string{}
	for q := slices.Clone(from); len(q) > 0 && len(seen) < maxWalk; q = q[1:] {
		if seen[q[0]] || hidden[q[0]] {
			continue
		}
		seen[q[0]] = true
		c, err := r.Commit(q[0])
		if err != nil {
			continue
		}
		all[q[0]] = c
		order = append(order, q[0])
		for _, p := range c.Parents {
			kids[p]++
		}
		q = append(q, c.Parents...)
	}
	var ready []Commit
	for _, id := range order {
		if kids[id] == 0 {
			ready = append(ready, all[id])
		}
	}
	for len(ready) > 0 {
		at := 0
		for i, c := range ready {
			if c.Committer.At.After(ready[at].Committer.At) {
				at = i
			}
		}
		c := ready[at]
		ready = slices.Delete(ready, at, at+1)
		l = append(l, c)
		for _, p := range c.Parents {
			if kids[p]--; kids[p] == 0 {
				if x, ok := all[p]; ok {
					ready = append(ready, x)
				}
			}
		}
	}
	return l
}

// Short is as much of a name as git shows.
func Short(id string) string { return id[:min(7, len(id))] }

// Base is the newest commit that both reach, or "".
func (r Repo) Base(a, b string) string {
	in := map[string]bool{}
	for _, c := range r.Walk([]string{a}, nil) {
		in[c.ID] = true
	}
	for _, c := range r.Walk([]string{b}, nil) {
		if in[c.ID] {
			return c.ID
		}
	}
	return ""
}

// Hooks are those that git puts into a new repository as examples.
var Hooks = []string{"applypatch-msg", "commit-msg", "fsmonitor-watchman", "post-update", "pre-applypatch", "pre-commit", "pre-merge-commit", "pre-push", "pre-rebase", "pre-receive", "prepare-commit-msg", "push-to-checkout", "update"}

// Sample is the text of one.
func Sample(hook string) string {
	return "#!/bin/sh\n#\n# An example hook script. To enable it, rename this file to \"" + hook + "\".\n\nexit 0\n"
}

// Create makes the files of a new repository. conf is what its configuration has besides the usual.
func Create(d Disk, branch, conf string) error {
	bare := "false"
	usual := "\tlogallrefupdates = true\n"
	if strings.HasPrefix(conf, "bare") {
		bare, usual, conf = "true", "", strings.TrimPrefix(conf, "bare")
	}
	for _, f := range [][2]string{
		{"config", "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = " + bare + "\n" + usual + conf},
		{"HEAD", "ref: refs/heads/" + branch + "\n"},
		{"description", "Unnamed repository; edit this file 'description' to name the repository.\n"},
		{"info/exclude", "# git ls-files --others --exclude-from=.git/info/exclude\n# Lines that start with '#' are comments.\n# For a project mostly in C, the following would be a good set of\n# exclude patterns (uncomment them if you want to use them):\n# *.[oa]\n# *~\n"},
	} {
		if err := d.Write(f[0], []byte(f[1])); err != nil {
			return err
		}
	}
	return nil
}
