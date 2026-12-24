package cloud

import (
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// jenkinsCLI is the other end of jenkins-cli.jar: over a pair of HTTP requests with the same Session header, or over a
// WebSocket. Up to version 2.441 an argument "@file" stands for the lines of a file (CVE-2024-23897).
type jenkinsCLI struct {
	mu    sync.Mutex
	sides map[string]*cliSide
	build func(r *web.Req, name string) (string, bool)
	jobs  func(r *web.Req) []string
	store *web.PerSource[jobs]
}

// cliSide is a download that waits for its upload.
type cliSide struct {
	up   chan io.Reader
	done chan struct{}
}

// The operations of a frame: length of the data, operation, data. A WebSocket's messages have no length.
const (
	cliArg = iota
	cliLocale
	cliEncoding
	cliStart
	cliExit
	cliStdin
	cliEndStdin
	cliStdout
	cliStderr
)

const cliPatience = 15 * time.Second

func (c *jenkinsCLI) post(r *web.Req) {
	id := r.Header.Get("Session")
	if len(id) != 36 {
		r.W.WriteHeader(400)
		return
	}
	id = shell.HomeKey(r.Sess.Src.Addr()) + "/" + strings.ToLower(id)
	r.W.Set("Hudson-Duplex", "true")
	if r.Header.Get("Side") == "download" {
		s := &cliSide{up: make(chan io.Reader), done: make(chan struct{})}
		c.mu.Lock()
		full := len(c.sides) >= 256
		if !full {
			c.sides[id] = s
		}
		c.mu.Unlock()
		if full {
			r.W.WriteHeader(503)
			return
		}
		defer close(s.done)
		defer func() {
			c.mu.Lock()
			delete(c.sides, id)
			c.mu.Unlock()
		}()
		r.Stream("", "\x00") // so that the client sees the head
		late := time.NewTimer(cliPatience)
		defer late.Stop()
		select {
		case in := <-s.up:
			c.serve(r, func() ([]byte, error) { return cliFrame(in) }, func(b []byte) error {
				if !r.Stream("", string(binary.BigEndian.AppendUint32(nil, uint32(len(b)-1)))+string(b)) {
					return io.ErrClosedPipe
				}
				return nil
			})
		case <-late.C:
		case <-r.Context().Done():
		}
		return
	}
	var s *cliSide
	for i := 0; i < 40 && s == nil && r.Context().Err() == nil; i++ { // the two may come in either order
		if i > 0 {
			time.Sleep(50 * time.Millisecond)
		}
		c.mu.Lock()
		s = c.sides[id]
		c.mu.Unlock()
	}
	if s == nil {
		r.W.WriteHeader(500)
		return
	}
	select {
	case s.up <- r.Request.Body:
		<-s.done // the context of the other side ends it
	case <-s.done:
	case <-r.Context().Done():
	}
	r.W.WriteHeader(200)
}

func cliFrame(in io.Reader) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(in, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n > 1<<20 {
		return nil, errors.New("a frame is too long")
	}
	b, err := io.ReadAll(io.LimitReader(in, int64(n)+1))
	if err == nil && len(b) != int(n)+1 {
		err = io.ErrUnexpectedEOF
	}
	return b, err
}

func (c *jenkinsCLI) socket(r *web.Req) {
	ws := r.Upgrade()
	if ws == nil {
		return
	}
	defer func() { _ = ws.CloseNow() }()
	c.serve(r, func() ([]byte, error) { _, b, err := ws.Read(r.Context()); return b, err },
		func(b []byte) error { return ws.Write(r.Context(), websocket.MessageBinary, b) })
	_ = ws.Close(websocket.StatusNormalClosure, "")
}

// serve reads the arguments, runs the command and says how it ended.
func (c *jenkinsCLI) serve(r *web.Req, read func() ([]byte, error), write func([]byte) error) {
	x := &cliRun{c: c, r: r, read: read}
	x.say = func(op byte, s string) {
		for len(s) > 0 && x.lost == nil {
			n := min(len(s), 8192)
			x.lost = write(append([]byte{op}, s[:n]...))
			s = s[n:]
		}
	}
	size := 0
	for {
		b, err := read()
		if err != nil || len(b) == 0 {
			return
		}
		if size += len(b); size > 1<<20 {
			return
		}
		if b[0] == cliStart {
			break
		}
		if b[0] == cliArg && len(b) >= 3 { // Java's writeUTF: a length, then the text
			if x.args = append(x.args, string(b[3:])); len(x.args) > 256 {
				return
			}
		}
	}
	r.Log(event.Event{Kind: event.Command, Command: "jenkins-cli " + event.Cut(web.Join(x.args), 4096), Data: map[string]any{"via": "jenkins cli"}, Tags: x.tags()})
	st := x.run()
	_ = write(append([]byte{cliExit}, binary.BigEndian.AppendUint32(nil, uint32(st))...))
}

type cliRun struct {
	c    *jenkinsCLI
	r    *web.Req
	args []string
	read func() ([]byte, error)
	say  func(op byte, s string)
	lost error
}

func (x *cliRun) tags() []string {
	if slices.ContainsFunc(x.args, func(s string) bool { return strings.HasPrefix(s, "@") }) {
		return []string{"exploit", "cve-2024-23897"}
	}
	return nil
}

func (x *cliRun) out(s string) { x.say(cliStdout, s) }
func (x *cliRun) err(s string) { x.say(cliStderr, s) }

// stdin is what the client sends up to the end of its input.
func (x *cliRun) stdin() string {
	var b []byte
	for len(b) < 1<<20 {
		f, err := x.read()
		if err != nil || len(f) == 0 || f[0] == cliEndStdin {
			break
		}
		if f[0] == cliStdin {
			b = append(b, f[1:]...)
		}
	}
	return string(b)
}

// cliCommand is a command with the names of its arguments: "NAME" is one, "[NAME]" may be missing, and "NAME ..." takes
// any number.
type cliCommand struct{ name, about, args, usage string }

var cliCommands = []cliCommand{
	{"add-job-to-view", "Adds jobs to view.", "VIEW JOB ...", " VIEW : Name of the view\n JOB  : Name of the job(s) to add"},
	{"build", "Builds a job, and optionally waits until its completion.", "JOB", " JOB : Name of the job to build"},
	{"cancel-quiet-down", `Cancel the effect of the "quiet-down" command.`, "", ""},
	{"clear-queue", "Clears the build queue.", "", ""},
	{"connect-node", "Reconnect to a node(s)", "NAME ...", " NAME : Agent name, or empty string for built-in node; comma-separated list is supported"},
	{"console", "Retrieves console output of a build.", "JOB [BUILD]", " JOB   : Name of the job\n BUILD : Build number or permalink to point to the build. Defaults to the last build"},
	{"copy-job", "Copies a job.", "SRC DST", " SRC : Name of the job to copy\n DST : Name of the new job to be created."},
	{"create-credentials-by-xml", "Create Credential by XML", "STORE DOMAIN", " STORE  : Store ID\n DOMAIN : Domain Name"},
	{"create-job", "Creates a new job by reading stdin as a configuration XML file.", "NAME", " NAME : Name of the job to create"},
	{"create-node", "Creates a new node by reading stdin as a XML configuration.", "[NODE]", " NODE : Name of the node"},
	{"delete-builds", "Deletes build record(s).", "JOB RANGE", " JOB   : Name of the job to build\n RANGE : Range of the build records to delete. 'N-M', 'N,M', or 'N'"},
	{"delete-job", "Deletes job(s).", "VAL ...", " VAL : Name of the job(s) to delete"},
	{"delete-node", "Deletes node(s)", "NAME ...", " NAME : Name of nodes to delete"},
	{"disable-job", "Disables a job.", "NAME", " NAME : Name of the job"},
	{"disable-plugin", "Disable one or more installed plugins.", "PLUGIN ...", " PLUGIN : Plugins to be disabled."},
	{"disconnect-node", "Disconnects from a node.", "NAME ...", " NAME : Agent name, or empty string for built-in node; comma-separated list is supported"},
	{"enable-job", "Enables a job.", "NAME", " NAME : Name of the job"},
	{"enable-plugin", "Enables one or more installed plugins transitively.", "PLUGIN ...", " PLUGIN : Enables the plugins with the given short names and their dependencies."},
	{"get-credentials-as-xml", "Get a Credentials as XML (secrets redacted)", "STORE DOMAIN CREDENTIAL", " STORE      : Store ID\n DOMAIN     : Domain Name\n CREDENTIAL : Credential ID"},
	{"get-job", "Dumps the job definition XML to stdout.", "JOB", " JOB : Name of the job"},
	{"get-node", "Dumps the node definition XML to stdout.", "NODE", " NODE : Name of the node"},
	{"groovy", "Executes the specified Groovy script.", "SCRIPT [ARGUMENTS ...]", " SCRIPT    : Script to be executed. Only '=' (to represent stdin) is supported.\n ARGUMENTS : Command line arguments to pass into script."},
	{"groovysh", "Runs an interactive groovy shell.", "", ""},
	{"help", "Lists all the available commands or a detailed description of single command.", "[COMMAND]", " COMMAND : Name of the command"},
	{"install-plugin", "Installs a plugin either from a file, an URL, or from update center.", "SOURCE ...", " SOURCE : If this is an URL, Jenkins downloads the URL and installs that as a plugin. If it is the string ‘=’, the file will be read from standard input of the command"},
	{"keep-build", "Mark the build to keep the build forever.", "JOB BUILD", " JOB   : Name of the job\n BUILD : Build number"},
	{"list-changes", "Dumps the changelog for the specified build(s).", "JOB RANGE", " JOB   : Name of the job\n RANGE : Range of the build records"},
	{"list-credentials", "Lists the Credentials in a specific Store", "STORE", " STORE : Store ID"},
	{"list-jobs", "Lists all jobs in a specific view or item group.", "[NAME]", " NAME : Name of the view"},
	{"list-plugins", "Outputs a list of installed plugins.", "[NAME]", " NAME : Name of a specific plugin"},
	{"offline-node", "Stop using a node for performing builds temporarily, until the next \"online-node\" command.", "NAME ...", " NAME : Agent name, or empty string for built-in node"},
	{"online-node", "Resume using a node for performing builds, to cancel out the earlier \"offline-node\" command.", "NAME ...", " NAME : Agent name, or empty string for built-in node"},
	{"quiet-down", "Quiet down Jenkins, in preparation for a restart. Don’t start any builds.", "", ""},
	{"reload-configuration", "Discard all the loaded data in memory and reload everything from file system. Useful when you modified config files directly on disk.", "", ""},
	{"reload-job", "Reload job(s)", "VAL ...", " VAL : Name of the job(s) to reload"},
	{"remove-job-from-view", "Removes jobs from view.", "VIEW JOB ...", " VIEW : Name of the view\n JOB  : Name of the job(s) to remove"},
	{"restart", "Restart Jenkins.", "", ""},
	{"safe-restart", "Safe Restart Jenkins. Don’t start any builds.", "", ""},
	{"safe-shutdown", "Puts Jenkins into the quiet mode, wait for existing builds to be completed, and then shut down Jenkins.", "", ""},
	{"session-id", "Outputs the session ID, which changes every time Jenkins restarts.", "", ""},
	{"set-build-description", "Sets the description of a build.", "JOB BUILD DESCRIPTION", " JOB         : Name of the job\n BUILD       : Build number\n DESCRIPTION : Description to be set. '=' to read from stdin."},
	{"shutdown", "Immediately shuts down Jenkins server.", "", ""},
	{"stop-builds", "Stop all running builds for job(s)", "VAL ...", " VAL : Name of the job(s) to stop all builds"},
	{"update-job", "Updates the job definition XML from stdin. The opposite of the get-job command.", "JOB", " JOB : Name of the job"},
	{"version", "Outputs the current version.", "", ""},
	{"wait-node-offline", "Wait for a node to become offline.", "NODE", " NODE : Name of the node"},
	{"wait-node-online", "Wait for a node to become online.", "NODE", " NODE : Name of the node"},
	{"who-am-i", "Reports your credential and permissions.", "", ""},
}

// bad is an error in the arguments, which shows how the command is used.
func (x *cliRun) bad(c cliCommand, msg, first string) int {
	usage := c.usage
	if usage != "" {
		usage += "\n"
	}
	if c.name == "help" && first != "" {
		usage = strings.TrimSuffix(usage, "\n") + " (default: " + first + ")\n"
	}
	x.err("\nERROR: " + msg + "\njava -jar jenkins-cli.jar " + strings.TrimSpace(c.name+" "+c.args) + "\n" + c.about + "\n" + usage)
	return 2
}

func (x *cliRun) run() int {
	name := "help"
	if len(x.args) > 0 {
		name, x.args = x.args[0], x.args[1:]
	}
	i := slices.IndexFunc(cliCommands, func(c cliCommand) bool { return c.name == name })
	if i < 0 {
		x.err("No such command " + name + "\n")
		return 255
	}
	c := cliCommands[i]
	want := strings.Fields(c.args)
	many := strings.Contains(c.args, "...")
	if many {
		want = want[:1]
	}
	var args []string
	for _, a := range x.args {
		file, ok := strings.CutPrefix(a, "@")
		if !ok {
			args = append(args, a)
			continue
		}
		b, err := jenkinsFS(x.r).ReadFile(file)
		if errors.Is(err, fs.ErrNotExist) {
			return x.bad(c, "No such file: "+file, "")
		} else if err != nil {
			return x.bad(c, "Failed to parse "+file, "")
		}
		args = append(args, strings.Split(strings.TrimSuffix(strings.ToValidUTF8(string(b[:min(len(b), 256<<10)]), "\uFFFD"), "\n"), "\n")...)
	}
	var given []string
	for _, a := range args {
		first := ""
		if len(given) > 0 {
			first = given[0]
		}
		switch {
		case len(a) > 1 && a[0] == '-':
			if c.name != "build" && c.name != "groovy" && c.name != "restart" && c.name != "install-plugin" {
				return x.bad(c, "\""+a+"\" is not a valid option", first)
			}
		case len(want) == 0:
			return x.bad(c, "No argument is allowed: "+a, "")
		case len(given) == len(want) && !many:
			return x.bad(c, "Too many arguments: "+a, first)
		default:
			given = append(given, a)
		}
	}
	for i, w := range want {
		if i >= len(given) && !strings.HasPrefix(w, "[") {
			return x.bad(c, "Argument \""+w+"\" is required", "")
		}
	}
	return x.do(c, given)
}

func (x *cliRun) fail(status int, msg string) int { x.err("\nERROR: " + msg + "\n"); return status }

// each does what a command does to every name, in the order of a Java HashSet, and complains about those that fail.
func (x *cliRun) each(names []string, do func(string) string) int {
	names = hashSet(names)
	var bad strings.Builder
	for _, n := range names {
		why := do(n)
		if why == "" {
			continue
		}
		if len(names) == 1 {
			return x.fail(3, why)
		}
		bad.WriteString(n + ": " + why + "\n")
	}
	if bad.Len() > 0 {
		x.err(bad.String()) // in one piece: scanners look at the first that comes
		return x.fail(5, "Error occurred while performing this command, see previous stderr output.")
	}
	return 0
}

// hashSet drops doubles and orders the rest as new HashSet<>(list) gives them back.
func hashSet(l []string) []string {
	size := 16
	for float32(size) < float32(len(l))/0.75+1 {
		size *= 2
	}
	at := make([][]string, size)
	for _, s := range l {
		var h int32
		for _, c := range utf16.Encode([]rune(s)) {
			h = 31*h + int32(c)
		}
		i := int(uint32(h)^uint32(h)>>16) & (size - 1)
		if !slices.Contains(at[i], s) {
			at[i] = append(at[i], s)
		}
	}
	return slices.Concat(at...)
}

func (x *cliRun) do(c cliCommand, args []string) int {
	r := x.r
	noJob := func(n string) string {
		near := x.c.jobs(r)
		return "No such job ‘" + n + "’; perhaps you meant ‘" + nearest(n, near) + "’?"
	}
	has := func(n string) bool { return slices.Contains(x.c.jobs(r), n) }
	switch c.name {
	case "help":
		if len(args) == 0 {
			x.err(cliHelp())
			return 0
		}
		i := slices.IndexFunc(cliCommands, func(c cliCommand) bool { return c.name == args[0] })
		if i < 0 {
			x.err(cliHelp())
			return x.fail(5, "No such command "+args[0]+". Available commands are above. ")
		}
		h := cliCommands[i]
		x.err("java -jar jenkins-cli.jar " + strings.TrimSpace(h.name+" "+h.args) + "\n" + h.about + "\n")
		if h.usage != "" {
			x.err(h.usage + "\n")
		}
	case "who-am-i":
		x.out("Authenticated as: anonymous\nAuthorities:\n  anonymous\n")
	case "version":
		x.out(r.M.Story.Release("jenkins").Version + "\n")
	case "session-id":
		x.out(r.M.Seed.Hex("jenkins/session", 8) + "\n")
	case "list-jobs":
		for _, j := range x.c.jobs(r) {
			x.out(j + "\n")
		}
	case "list-plugins":
		for _, p := range jenkinsPlugins {
			if len(args) == 0 || args[0] == p[0] {
				x.out(p[0] + strings.Repeat(" ", 26-len(p[0])) + p[2] + strings.Repeat(" ", 38-len(p[2])) + p[1] + "\n")
			}
		}
	case "groovy":
		if args[0] != "=" {
			return x.fail(5, "Only '=' is supported as the script name")
		}
		if res := runScript(r.Context(), r, x.stdin(), "jenkins cli", func(s string) error { x.out(s); return x.lost }); res.Bad != nil {
			return 1
		}
	case "groovysh":
		x.out("Groovy Shell (2.4.21, JVM: 17.0.13)\nType ':help' or ':h' for help.\n" + strings.Repeat("-", 79) + "\n")
		for line := range strings.SplitSeq(strings.TrimSpace(x.stdin()), "\n") {
			x.out("groovy:000> ")
			res := runScript(r.Context(), r, line, "jenkins cli", func(s string) error {
				x.out(strings.Replace(s, "Result: ", "===> ", 1))
				return x.lost
			})
			if !res.Shown && res.Bad == nil {
				x.out("===> null\n")
			}
		}
	case "connect-node", "disconnect-node", "offline-node", "online-node", "delete-node":
		return x.each(args, func(n string) string {
			if n == "" || n == "(built-in)" {
				return ""
			}
			if c.name == "delete-node" {
				return "No such node '" + n + "'"
			}
			return `No such agent "` + n + `" exists.`
		})
	case "wait-node-offline", "wait-node-online", "get-node":
		if args[0] != "" {
			return x.bad(c, `No such node "`+args[0]+`"`, "")
		}
	case "reload-job", "delete-job", "stop-builds":
		s := x.c.store.For(r)
		return x.each(args, func(n string) string {
			if !has(n) {
				if c.name == "reload-job" {
					return "No such item ‘" + n + "’ exists. Perhaps you meant ‘" + nearest(n, x.c.jobs(r)) + "’?"
				}
				return "No such job '" + n + "'"
			}
			if c.name == "delete-job" {
				s.mu.Lock()
				delete(s.config, n)
				s.mu.Unlock()
			}
			return ""
		})
	case "get-job":
		if !has(args[0]) {
			return x.bad(c, noJob(args[0]), "")
		}
		s := x.c.store.For(r)
		s.mu.Lock()
		conf := s.config[args[0]]
		s.mu.Unlock()
		if i := slices.Index(world.JenkinsJobs(r.M), args[0]); conf == "" && i >= 0 {
			conf = world.JenkinsJob(r.M, i)
		}
		x.out(conf)
	case "create-job", "update-job":
		if has(args[0]) == (c.name == "create-job") {
			if c.name == "create-job" {
				return x.fail(4, "Job '"+args[0]+"' already exists")
			}
			return x.bad(c, noJob(args[0]), "")
		}
		conf := x.stdin()
		r.Log(event.Event{Kind: event.Command, Command: c.name + " " + event.Cut(args[0], 100), Data: map[string]any{"config": conf}})
		x.c.store.For(r).keep(event.Cut(args[0], 100), conf)
	case "build":
		if !has(args[0]) {
			return x.bad(c, noJob(args[0]), "")
		}
		out, ok := x.c.build(r, args[0])
		if slices.ContainsFunc(x.args, func(a string) bool { return a == "-s" || a == "-f" }) {
			x.out("Started " + args[0] + " #1\n")
			if slices.Contains(x.args, "-v") {
				x.out(out)
			}
			x.out("Completed " + args[0] + " #1 : " + map[bool]string{true: "SUCCESS", false: "FAILURE"}[ok] + "\n")
			if !ok {
				return 4
			}
		}
	case "console":
		s := x.c.store.For(r)
		s.mu.Lock()
		out, ok := s.log[args[0]]
		s.mu.Unlock()
		if !has(args[0]) {
			return x.bad(c, noJob(args[0]), "")
		}
		if !ok {
			return x.fail(4, "Permalink lastBuild produced no build")
		}
		x.out(out)
	case "list-credentials":
		x.out(strings.Repeat("=", 47) + "\nDomain    (global)\n# of Credentials " + string(rune('0'+len(world.JenkinsCredentials(r.M)))) + "\n" + strings.Repeat("=", 47) + "\nId" + strings.Repeat(" ", 38) + "Name\n" + strings.Repeat("=", 47) + "\n")
		for _, k := range world.JenkinsCredentials(r.M) {
			x.out(k.ID + strings.Repeat(" ", max(1, 40-len(k.ID))) + strings.TrimSpace(k.User+" "+k.Description) + "\n")
		}
	case "install-plugin":
		for _, a := range args {
			if a != "=" {
				x.out("Installing a plugin from: " + a + "\n")
				continue
			}
			b := x.stdin()
			sum, _ := r.Deps.Quarantine.Put([]byte(b))
			r.Log(event.Event{Kind: event.FileUpload, File: "plugin.hpi", SHA256: sum, Size: int64(len(b)), Data: map[string]any{"via": "jenkins cli"}})
			x.out("Installing a plugin from standard input\n")
		}
	}
	return 0
}

// nearest is the name that a typo is closest to, as Jenkins suggests it.
func nearest(s string, l []string) string {
	best, least := "", 1<<30
	a := []rune(s[:min(len(s), 512)])
	for _, x := range l {
		b := []rune(x)
		row := make([]int, len(b)+1)
		for j := range row {
			row[j] = j
		}
		for i, c := range a {
			prev := row[0]
			row[0] = i + 1
			for j, d := range b {
				n := prev
				if c != d {
					n++
				}
				prev = row[j+1]
				row[j+1] = min(n, prev+1, row[j]+1)
			}
		}
		if row[len(b)] < least {
			best, least = x, row[len(b)]
		}
	}
	return best
}

func cliHelp() string {
	var b strings.Builder
	for _, c := range cliCommands {
		b.WriteString("  " + c.name + "\n    " + c.about + "\n")
	}
	return b.String()
}

// keep stores a job of the source's own.
func (s *jobs) keep(name, conf string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.config == nil {
		s.config = map[string]string{}
	}
	if len(s.config) < 16 {
		s.config[name] = event.Cut(conf, 32<<10)
	}
}
