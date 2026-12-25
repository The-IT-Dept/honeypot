package sys

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// This file is aws s3, which moves files as cp and rsync do. What s5cmd and rclone say of the same work is in tools.go.

const (
	maxMoved = 2000    // files in one run
	partSize = 8 << 20 // of what aws sends in pieces
)

// remote is a place in S3.
type remote struct{ bucket, key string }

func parseS3(s string) (r remote, ok bool) {
	s, ok = strings.CutPrefix(s, "s3://")
	r.bucket, r.key, _ = strings.Cut(s, "/")
	return r, ok
}

func (r remote) String() string { return "s3://" + r.bucket + "/" + r.key }

// listed gives all of a bucket under a prefix.
func (c *awsCLI) listed(bucket, prefix, delim string) (files []accounts.Object, dirs []string, f *accounts.Fault, down string) {
	from := ""
	for len(files) < maxMoved*5 {
		in := map[string]any{"Bucket": bucket, "Prefix": prefix, "Delimiter": delim}
		if from != "" {
			in["ContinuationToken"] = from
		}
		out, f, down := c.ask(accounts.Call{Service: "s3", Op: "ListObjectsV2", In: in})
		if f != nil || down != "" {
			return nil, nil, f, down
		}
		l, _ := out.Get("Contents").(accounts.A)
		for _, x := range l {
			o, _ := x.(accounts.O)
			k, _ := o.Get("Key").(string)
			size, _ := o.Get("Size").(int64)
			at, _ := o.Get("LastModified").(time.Time)
			files = append(files, accounts.Object{Key: k, Size: size, At: at})
		}
		l, _ = out.Get("CommonPrefixes").(accounts.A)
		for _, x := range l {
			d, _ := x.(accounts.O).Get("Prefix").(string)
			dirs = append(dirs, d)
		}
		if from, _ = out.Get("NextContinuationToken").(string); from == "" {
			break
		}
	}
	return files, dirs, nil, ""
}

func errnoOf(err error, name string) string {
	var n syscall.Errno
	if errors.As(err, &n) {
		return fmt.Sprintf("[Errno %d] %s: '%s'", int(n), vfs.Errno(err), clip(name, 300))
	}
	return "[Errno 5] Input/output error"
}

// wait is how long so many bytes take, of which nobody waits for more than some.
func (c *awsCLI) wait(n int64) bool {
	d := time.Duration(float64(n) / 6.1e8 * float64(time.Second))
	return pause(c.ctx, c.p, min(d, 8*time.Second))
}

// amount is a size as aws writes it.
func amount(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d Bytes", n)
	}
	f := float64(n)
	for _, u := range []string{"KiB", "MiB", "GiB", "TiB", "PiB"} {
		if f /= 1024; f < 1024 || u == "PiB" {
			return fmt.Sprintf("%.1f %s", f, u)
		}
	}
	return ""
}

func (c *awsCLI) files(op string, args []string) int {
	p := c.p
	o := map[string][]string{}
	var l []string
	takes := strings.Fields("--exclude --include --storage-class --acl --sse --grants --metadata --content-type --expires-in --page-size --request-payer --cache-control --content-encoding --metadata-directive --expected-size --source-region --copy-props --sse-kms-key-id")
	type rule struct {
		out bool
		pat string
	}
	var rules []rule
	for i := 0; i < len(args); i++ {
		k, v, given := strings.Cut(args[i], "=")
		if !strings.HasPrefix(args[i], "--") {
			l = append(l, clip(args[i], 4096))
			continue
		}
		if slices.Contains(takes, k) && !given && i+1 < len(args) {
			i++
			v = args[i]
		}
		o[k] = append(o[k], v)
		if k == "--exclude" || k == "--include" {
			rules = append(rules, rule{k == "--exclude", clip(v, 300)})
		}
	}
	has := func(k string) bool { _, ok := o[k]; return ok }
	passes := func(name string) bool {
		ok := true
		for _, r := range rules { // the last that fits decides
			if globbed(r.pat, name) {
				ok = !r.out
			}
		}
		return ok
	}
	down := func(why string) int {
		if op == "ls" || op == "mb" || op == "rb" {
			return c.failed(255, "%s", why)
		}
		return c.failed(1, "fatal error: %s", why)
	}
	fatal := func(name string, f *accounts.Fault) int {
		return c.failed(1, "fatal error: An error occurred (%s) when calling the %s operation: %s", f.Code, name, f.Message)
	}
	quiet, dry := has("--quiet"), has("--dryrun")
	told := func(f string, a ...any) {
		if !quiet {
			say(p, pick(dry, "(dryrun) ", "")+f+"\n", a...)
		}
	}
	switch op {
	case "ls":
		return c.list(l, has("--recursive"), has("--human-readable"), has("--summarize"))
	case "mb", "rb":
		if len(l) != 1 {
			return c.failed(252, "An error occurred (ParamValidation): the following arguments are required: path\n%s", awsUsage)
		}
		r, ok := parseS3(l[0])
		if !ok {
			return c.failed(252, "An error occurred (ParamValidation): %s\nError: Invalid argument type", "<S3Uri>")
		}
		if op == "rb" && has("--force") {
			if st := c.files("rm", []string{l[0], "--recursive"}); st != 0 {
				return st
			}
		}
		_, f, why := c.ask(accounts.Call{Service: "s3", Op: pick(op == "mb", "CreateBucket", "DeleteBucket"), In: map[string]any{"Bucket": r.bucket}})
		if why != "" {
			return down(why)
		}
		if f != nil {
			warn(p, "%s failed: s3://%s An error occurred (%s) when calling the %s operation: %s", pick(op == "mb", "make_bucket", "remove_bucket"), r.bucket, f.Code, pick(op == "mb", "CreateBucket", "DeleteBucket"), f.Message)
			return 1
		}
		say(p, "%s: %s\n", pick(op == "mb", "make_bucket", "remove_bucket"), r.bucket)
		return 0
	case "presign":
		r, ok := parseS3(word1(l))
		if !ok && len(l) > 0 {
			r.bucket, r.key, _ = strings.Cut(l[0], "/")
		}
		if len(l) != 1 || r.bucket == "" {
			return c.failed(252, "An error occurred (ParamValidation): the following arguments are required: path\n%s", awsUsage)
		}
		secs := 3600
		if x := o["--expires-in"]; len(x) > 0 {
			secs, _ = strconv.Atoi(x[0])
		}
		put(p, accounts.Presign(c.keys, "GET", r.bucket+".s3."+c.at+".amazonaws.com", "/"+r.key, c.at, p.Now(), min(max(secs, 1), 604800))+"\n")
		return 0
	case "rm":
		r, ok := parseS3(word1(l))
		if !ok || len(l) != 1 {
			return c.failed(252, "An error occurred (ParamValidation): the following arguments are required: paths\n%s", awsUsage)
		}
		keys := []string{r.key}
		if has("--recursive") {
			r.key = dirKey(r.key)
			files, _, f, why := c.listed(r.bucket, r.key, "")
			if why != "" {
				return down(why)
			}
			if f != nil {
				return fatal("ListObjectsV2", f)
			}
			keys = nil
			for _, x := range files[:min(len(files), maxMoved)] {
				if passes(strings.TrimPrefix(x.Key, r.key)) {
					keys = append(keys, x.Key)
				}
			}
		}
		st := 0
		for _, k := range keys {
			if c.ctx.Err() != nil {
				return 130
			}
			if !dry {
				if _, f, why := c.ask(accounts.Call{Service: "s3", Op: "DeleteObject", In: map[string]any{"Bucket": r.bucket, "Key": k}}); why != "" {
					return down(why)
				} else if f != nil {
					warn(p, "delete failed: s3://%s/%s An error occurred (%s) when calling the DeleteObject operation: %s", r.bucket, k, f.Code, f.Message)
					st = 1
					continue
				}
			}
			told("delete: s3://%s/%s", r.bucket, k)
		}
		return st
	case "cp", "mv", "sync":
	default:
		return c.failed(252, "An error occurred (ParamValidation): argument subcommand: Found invalid choice '%s'\n\n%s", clip(op, 200), awsUsage)
	}
	if len(l) != 2 {
		return c.failed(252, "An error occurred (ParamValidation): the following arguments are required: paths\n%s", awsUsage)
	}
	from, far1 := parseS3(l[0])
	to, far2 := parseS3(l[1])
	if !far1 && !far2 {
		return c.failed(252, "An error occurred (ParamValidation): usage: aws s3 %s <LocalPath> <S3Uri> or <S3Uri> <LocalPath> or <S3Uri> <S3Uri>\nError: Invalid argument type", op)
	}
	many := op == "sync" || has("--recursive")
	jobs, st := c.plan(l, from, to, far1, far2, many, op == "sync")
	if st != 0 {
		return st
	}
	if many {
		jobs = slices.DeleteFunc(jobs, func(j moved) bool { return !passes(j.name) })
	}
	var left int64
	for _, j := range jobs {
		left += j.size
	}
	all, failed, bar := left, false, ""
	verb := pick(op == "mv", "move", pick(far1 && far2, "copy", pick(far1, "download", "upload")))
	for i, j := range jobs {
		if c.ctx.Err() != nil {
			return 130
		}
		a, b := j.from, j.to
		if !dry {
			why, f, name := c.move(j, op == "mv")
			if why != "" {
				return c.failed(1, "fatal error: %s", why)
			}
			if f != nil {
				say := "An error occurred (" + f.Code + ") when calling the " + name + " operation: " + f.Message
				if name == "" {
					say = f.Message
				}
				warn(p, "%s failed: %s to %s %s", verb, a, b, say)
				failed = true
				continue
			}
			left -= j.size
			if b != "-" && !quiet && !has("--no-progress") && !has("--only-show-errors") && j.size > 0 {
				bar = fmt.Sprintf("Completed %s/%s (%s/s) with %d file(s) remaining", amount(all-left), amount(all), amount(int64(float64(j.size)/(0.003+float64(p.Now().Nanosecond()%2e6)/1e9+float64(j.size)/6.1e8))), len(jobs)-i)
				put(p, bar+"\r")
			}
		}
		if !has("--only-show-errors") && b != "-" {
			told("%-*s", len(bar), verb+": "+a+" to "+b)
		}
	}
	if op == "sync" && has("--delete") && far2 && !dry {
		files, _, _, _ := c.listed(to.bucket, dirKey(to.key), "")
		for _, x := range files {
			if !slices.ContainsFunc(jobs, func(j moved) bool { return j.to == "s3://"+to.bucket+"/"+x.Key }) && !exists(p, path.Join(l[0], strings.TrimPrefix(x.Key, dirKey(to.key)))) {
				_, _, _ = c.ask(accounts.Call{Service: "s3", Op: "DeleteObject", In: map[string]any{"Bucket": to.bucket, "Key": x.Key}})
				told("delete: s3://%s/%s", to.bucket, x.Key)
			}
		}
	}
	return pick(failed, 1, 0)
}

// moved is one file on its way.
type moved struct {
	from, to, name string // name is that in the directory
	size           int64
}

func dirKey(k string) string { return pick(k == "" || strings.HasSuffix(k, "/"), k, k+"/") }

// globbed is the matching of aws: a star stands for slashes as well.
func globbed(pat, name string) bool {
	parts := strings.Split(pat, "*")
	if len(parts) == 1 {
		return pat == name
	}
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	name = name[len(parts[0]):]
	for i, x := range parts[1:] {
		if i == len(parts)-2 {
			return strings.HasSuffix(name, x)
		}
		at := strings.Index(name, x)
		if at < 0 {
			return false
		}
		name = name[at+len(x):]
	}
	return true
}

// plan lists what has to be moved. For a sync that is what is not there yet in the same size.
func (c *awsCLI) plan(l []string, from, to remote, far1, far2, many, sync bool) (jobs []moved, st int) {
	p := c.p
	local := func(s string) string { // as it is shown: from here
		if s == "-" {
			return s
		}
		from, to := strings.Split(strings.Trim(p.Dir, "/"), "/"), strings.Split(strings.Trim(p.Path(s), "/"), "/")
		if from[0] == "" {
			from = nil
		}
		n := 0
		for n < len(from) && n < len(to)-1 && from[n] == to[n] {
			n++
		}
		s = strings.Repeat("../", len(from)-n) + strings.Join(to[n:], "/")
		return pick(strings.Contains(s, "/"), "", "./") + s
	}
	if !many {
		j := moved{name: path.Base(l[0])}
		switch {
		case far1:
			j.name = path.Base(from.key)
			j.from = from.String()
			out, f, down := c.ask(accounts.Call{Service: "s3", Op: "HeadObject", In: map[string]any{"Bucket": from.bucket, "Key": from.key}})
			if down != "" {
				return nil, c.failed(1, "fatal error: %s", down)
			}
			if f != nil {
				return nil, c.failed(1, "fatal error: An error occurred (%s) when calling the HeadObject operation: %s", f.Code, pick(f.Status == 404, "Key \""+from.key+"\" does not exist", f.Message))
			}
			j.size, _ = out.Get("ContentLength").(int64)
		case l[0] == "-":
			j.from = "-"
		default:
			i, err := p.FS.Stat(p.Path(l[0]))
			if err != nil {
				warn(p, "\nThe user-provided path %s does not exist.", l[0])
				return nil, 255
			}
			if i.Mode.IsDir() {
				warn(p, "upload failed: %s/ to %s [Errno 21] Is a directory: '%s/'", strings.TrimPrefix(local(l[0]), "./"), l[1], p.Path(l[0]))
				return nil, 1
			}
			j.from, j.size = local(l[0]), i.Len()
		}
		switch {
		case far2:
			if to.key == "" || strings.HasSuffix(to.key, "/") {
				to.key += j.name
			}
			j.to = to.String()
		case l[1] == "-":
			j.to = "-"
		default:
			at := l[1]
			if i, err := p.FS.Stat(p.Path(at)); err == nil && i.Mode.IsDir() || strings.HasSuffix(at, "/") {
				at = path.Join(at, j.name)
			}
			j.to = local(at)
		}
		return []moved{j}, 0
	}
	type file struct {
		name string
		size int64
	}
	gather := func(at string, r remote, far bool) (m map[string]int64, st int) {
		m = map[string]int64{}
		if far {
			prefix := dirKey(r.key)
			files, _, f, why := c.listed(r.bucket, prefix, "")
			if why != "" {
				return nil, c.failed(1, "fatal error: %s", why)
			}
			if f != nil {
				return nil, c.failed(1, "fatal error: An error occurred (%s) when calling the ListObjectsV2 operation: %s", f.Code, f.Message)
			}
			for _, x := range files {
				m[strings.TrimPrefix(x.Key, prefix)] = x.Size
			}
			return m, 0
		}
		root := p.Path(at)
		var walk func(dir string, depth int)
		walk = func(dir string, depth int) {
			l, err := p.FS.ReadDir(dir)
			if err != nil || depth > 30 {
				return
			}
			for _, x := range l {
				full := path.Join(dir, x.Name)
				i, err := p.FS.Stat(full)
				if err != nil || len(m) >= maxMoved || c.ctx.Err() != nil {
					continue
				}
				if i.Mode.IsDir() {
					walk(full, depth+1)
				} else if i.Mode&fs.ModeType == 0 {
					m[strings.TrimPrefix(strings.TrimPrefix(full, root), "/")] = i.Len()
				}
			}
		}
		walk(root, 0)
		return m, 0
	}
	if !far1 && !exists(p, l[0]) {
		warn(p, "\nThe user-provided path %s does not exist.", l[0])
		return nil, 255
	}
	src, st := gather(l[0], from, far1)
	if st != 0 {
		return nil, st
	}
	dst := map[string]int64{}
	if sync {
		if dst, st = gather(l[1], to, far2); st != 0 {
			return nil, st
		}
	}
	var names []file
	for _, n := range slices.Sorted(maps.Keys(src)) {
		if size, had := dst[n]; n != "" && (!had || size != src[n]) && len(names) < maxMoved {
			names = append(names, file{n, src[n]})
		}
	}
	name := func(at string, r remote, far bool, n string) string {
		if far {
			return "s3://" + r.bucket + "/" + dirKey(r.key) + n
		}
		return local(path.Join(at, n))
	}
	for _, f := range names {
		jobs = append(jobs, moved{from: name(l[0], from, far1, f.name), to: name(l[1], to, far2, f.name), name: f.name, size: f.size})
	}
	return jobs, 0
}

// move takes one file over. name is the operation that went wrong.
func (c *awsCLI) move(j moved, gone bool) (down string, f *accounts.Fault, name string) {
	p := c.p
	from, far1 := parseS3(j.from)
	to, far2 := parseS3(j.to)
	switch {
	case far1 && far2:
		if _, f, down = c.ask(accounts.Call{Service: "s3", Op: "CopyObject", In: map[string]any{"Bucket": to.bucket, "Key": to.key, "CopySource": from.bucket + "/" + from.key}}); f != nil || down != "" {
			return down, f, "CopyObject"
		}
	case far1:
		o, f := c.v.Get(accounts.Call{Region: c.at, Keys: c.keys, In: map[string]any{"Bucket": from.bucket, "Key": from.key}})
		if f != nil {
			return "", f, "GetObject"
		}
		if !c.wait(o.Size) {
			return "", &accounts.Fault{Message: "cancelled"}, ""
		}
		if j.to == "-" {
			b := o.Head()
			put(p, string(b))
			return "", nil, ""
		}
		_ = p.FS.MkdirAll(path.Dir(p.Path(j.to)), 0o755)
		if err := keepSized(p, j.to, o.Head(), o.Size); err != nil {
			return "", &accounts.Fault{Message: errnoOf(err, p.Path(j.to))}, ""
		}
	default:
		var b []byte
		size, file := j.size, ""
		if j.from == "-" {
			h := budget.From(c.ctx)
			b, _ = h.ReadAll(p.Stdin, maxSent)
			size = int64(len(b))
			defer h.Release(size)
		} else {
			file = p.Path(j.from)
			if _, err := p.FS.Open(file); err != nil {
				return "", &accounts.Fault{Message: errnoOf(err, file)}, ""
			}
		}
		if !c.wait(size) {
			return "", &accounts.Fault{Message: "cancelled"}, ""
		}
		c.file = file
		if _, f, down = c.ask(accounts.Call{Service: "s3", Op: "PutObject", In: map[string]any{"Bucket": to.bucket, "Key": to.key}, Body: b, Size: size, Parts: int((size + partSize - 1) / partSize)}); f != nil || down != "" {
			return down, f, "PutObject"
		}
	}
	if gone {
		if far1 {
			_, _, _ = c.ask(accounts.Call{Service: "s3", Op: "DeleteObject", In: map[string]any{"Bucket": from.bucket, "Key": from.key}})
		} else if j.from != "-" {
			_ = p.FS.Remove(p.Path(j.from))
		}
	}
	return "", nil, ""
}

// list is aws s3 ls.
func (c *awsCLI) list(l []string, all, human, sum bool) int {
	p := c.p
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") }
	if len(l) == 0 || strings.TrimPrefix(l[0], "s3://") == "" {
		out, f, down := c.ask(accounts.Call{Service: "s3", Op: "ListBuckets", In: map[string]any{}})
		if down != "" {
			return c.failed(255, "%s", down)
		}
		if f != nil {
			return c.failed(254, "An error occurred (%s) when calling the ListBuckets operation: %s", f.Code, f.Message)
		}
		for _, x := range out.Get("Buckets").(accounts.A) {
			b := x.(accounts.O)
			at, _ := b.Get("CreationDate").(time.Time)
			say(p, "%s %s\n", stamp(at), b.Get("Name"))
		}
		return 0
	}
	at, _ := parseS3("s3://" + strings.TrimPrefix(l[0], "s3://"))
	files, dirs, f, down := c.listed(at.bucket, at.key, pick(all, "", "/"))
	if down != "" {
		return c.failed(255, "%s", down)
	}
	if f != nil {
		return c.failed(254, "An error occurred (%s) when calling the ListObjectsV2 operation: %s", f.Code, f.Message)
	}
	base := at.key[:strings.LastIndexByte(at.key, '/')+1]
	var b strings.Builder
	for _, d := range dirs {
		fmt.Fprintf(&b, "%30s %s\n", "PRE", strings.TrimPrefix(d, base))
	}
	var size int64
	for _, x := range files {
		n := strconv.FormatInt(x.Size, 10)
		if human {
			n = amount(x.Size)
		}
		fmt.Fprintf(&b, "%s %10s %s\n", stamp(x.At), n, pick(all, x.Key, strings.TrimPrefix(x.Key, base)))
		size += x.Size
	}
	if sum {
		fmt.Fprintf(&b, "\nTotal Objects: %d\n   Total Size: %s\n", len(files), pick(human, amount(size), strconv.FormatInt(size, 10)))
	}
	put(p, b.String())
	return pick(len(files)+len(dirs) == 0 && at.key != "", 1, 0)
}
