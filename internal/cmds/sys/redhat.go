package sys

import (
	"context"
	_ "embed"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// The machine itself is an Ubuntu: only containers have these.
func init() {
	bin(yum, "yum", "dnf")
	bin(rpm, "rpm")
	world.Spare("/usr/bin/yum", "/usr/bin/dnf", "/usr/bin/rpm")
}

//go:embed redhat.txt
var redhatText string

// rpmPkg is a package that is installed or could be. ver has the epoch, if there is one, and the release.
type rpmPkg struct {
	name, ver, arch string
	size            int64
	programs        []string
	epel            bool
}

// full is the package's name as rpm writes it. dnf leaves the epoch in.
func (x rpmPkg) full(epoch bool) string {
	v := x.ver
	if _, bare, ok := strings.Cut(v, ":"); ok && !epoch {
		v = bare
	}
	return x.name + "-" + v + "." + x.arch
}

// zero is the version as the new dnf and the old yum have it, with an epoch in any case.
func (x rpmPkg) zero() string { return pick(strings.Contains(x.ver, ":"), "", "0:") + x.ver }

// redhatArchive are the packages for release 9 and for release 7.
var redhatArchive = sync.OnceValue(func() (all [2]map[string]rpmPkg) {
	all = [2]map[string]rpmPkg{{}, {}}
	_, text, _ := strings.Cut(redhatText, "\n\n")
	for l := range strings.Lines(text) {
		f := append(strings.Fields(l), "")
		x := rpmPkg{name: strings.TrimPrefix(f[0], "*"), arch: "x86_64", epel: f[0][0] == '*'}
		kb, _ := strconv.ParseInt(f[3], 10, 64)
		x.size = kb << 10
		switch f[4] {
		case "":
			x.programs = []string{x.name}
		case "-":
		default:
			x.programs = strings.Split(f[4], ",")
		}
		for i := range all {
			if x.ver = f[1+i]; x.ver != "-" {
				all[i][x.name] = x
			}
		}
	}
	return all
})

// redhat is what a machine with rpm has, and which of the three yums it is: 3, the one written in Python 2, dnf 4 and
// dnf 5, which have nothing in common but the names of their commands.
type redhat struct {
	file, magic string
	have        []rpmPkg
	el          string // the end of its packages' versions, as el9
	yum         int
	repos       [][3]string // id, name and where it is
}

var releaseNumber = regexp.MustCompile(`release \d+`)

func readRedhat(p *shell.Proc) *redhat {
	f := rootFS(p)
	b, _ := f.ReadFile("/etc/system-release")
	s := &redhat{yum: 4}
	release := string(b)
	s.file, s.magic = box.Packages(release)
	major := strings.TrimPrefix(releaseNumber.FindString(release), "release ")
	switch {
	case strings.HasPrefix(release, "Fedora"):
		s.el, s.yum = "fc"+major, 5
	case strings.HasPrefix(release, "Amazon Linux release 2 "):
		s.el, s.yum = "amzn2", 3
	case strings.HasPrefix(release, "Amazon"):
		s.el = "amzn2023"
	default:
		s.el = "el" + major
		s.yum = pick(major == "7", 3, 4)
	}
	b, _ = f.ReadFile(s.file)
	for l := range strings.Lines(strings.TrimPrefix(clip(string(b), 256<<10), s.magic)) {
		if x := strings.Fields(l); len(x) == 4 {
			size, _ := strconv.ParseInt(x[3], 10, 64)
			s.have = append(s.have, rpmPkg{name: x[0], ver: x[1], arch: x[2], size: size})
		}
	}
	basearch := strings.NewReplacer("$releasever", major, "$basearch", "x86_64", "$infra", "container", "$contentdir", "centos")
	l, _ := f.ReadDir("/etc/yum.repos.d")
	for _, i := range l[:min(len(l), 32)] {
		if !strings.HasSuffix(i.Name, ".repo") {
			continue
		}
		b, _ := f.ReadFile("/etc/yum.repos.d/" + i.Name)
		for _, block := range strings.Split("\n"+clip(string(b), 64<<10), "\n[")[1:] {
			r := [3]string{}
			r[0], block, _ = strings.Cut(block, "]")
			on := true
			for l := range strings.Lines(block) {
				k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
				switch v = basearch.Replace(strings.TrimSpace(v)); strings.TrimSpace(k) {
				case "name":
					r[1] = clip(v, 200)
				case "mirrorlist", "metalink":
					r[2] = clip(v, 300)
				case "baseurl":
					r[2] = pick(r[2] == "", clip(v, 300), r[2])
				case "enabled":
					on = v != "0"
				}
			}
			if on && len(s.repos) < 32 {
				s.repos = append(s.repos, r)
			}
		}
	}
	// The extras come last, whatever their file is called.
	slices.SortStableFunc(s.repos, func(a, b [3]string) int {
		return pick(strings.Contains(a[0], "extras"), 1, 0) - pick(strings.Contains(b[0], "extras"), 1, 0)
	})
	return s
}

func (s *redhat) write(p *shell.Proc) {
	slices.SortFunc(s.have, func(a, b rpmPkg) int { return strings.Compare(a.name, b.name) })
	var b strings.Builder
	b.WriteString(s.magic)
	for _, x := range s.have {
		fmt.Fprintf(&b, "%s %s %s %d\n", x.name, x.ver, x.arch, x.size)
	}
	_ = rootFS(p).WriteFile(s.file, []byte(b.String()), 0o644)
}

func (s *redhat) installed(name string) (rpmPkg, bool) {
	for _, x := range s.have {
		if x.name == name || x.name == "wget2-"+name || x.name+"."+x.arch == name || x.full(false) == name {
			return x, true
		}
	}
	return rpmPkg{}, false
}

var elSuffix = regexp.MustCompile(`\.el[79](_\d+)?(\.\d+)*$`)

// find is a package as this release has it.
func (s *redhat) find(name string) (rpmPkg, bool) {
	name = strings.TrimSuffix(strings.TrimSuffix(name, ".x86_64"), ".noarch")
	x, ok := redhatArchive()[pick(s.yum == 3, 1, 0)][name]
	if s.yum == 5 && (name == "wget" || name == "wget2-wget") {
		x, ok = rpmPkg{name: "wget2-wget", ver: "2.2.1-2.el9", arch: "x86_64", size: 43 << 10, programs: []string{"wget"}}, true
	}
	if !ok {
		return x, false
	}
	if _, epel := s.installed("epel-release"); x.epel && !epel && s.yum != 5 {
		return x, false
	}
	if s.el != "el7" && s.el != "el9" {
		x.ver = elSuffix.ReplaceAllString(x.ver, "."+s.el)
	}
	if name == "epel-release" {
		x.arch = "noarch"
		if s.yum != 3 {
			x.ver = strings.TrimPrefix(s.el, "el") + "-10." + s.el
		}
		if !strings.HasPrefix(s.el, "el") {
			return x, false
		}
	}
	return x, true
}

// from is the repository that a package comes from.
func (s *redhat) from(x rpmPkg) string {
	if x.epel && s.yum != 5 {
		return "epel"
	}
	for _, want := range []string{pick(len(x.name)%3 == 0, "baseos", "appstream"), "base", "updates"} {
		for _, r := range s.repos {
			if strings.Contains(r[0], want) {
				return r[0]
			}
		}
	}
	if len(s.repos) > 0 {
		return s.repos[0][0]
	}
	return "System"
}

// dead is the first repository whose list of mirrors is asked for at a server that is gone: CentOS's went in July 2024,
// and whoever wants packages for it still must write another address into its files.
func (s *redhat) dead() (r [3]string, host string) {
	for _, r := range s.repos {
		for _, h := range []string{"mirrorlist.centos.org", "mirror.centos.org"} {
			if strings.Contains(r[2], "//"+h+"/") {
				return r, h
			}
		}
	}
	return r, ""
}

// about writes a size: 547 k, 1.7 M, 24 M.
func about(n int64) string {
	v, u := float64(n)/1024, " k"
	if v >= 1000 {
		v, u = v/1024, " M"
	}
	return fmt.Sprintf(pick(v < 9.95, "%.1f", "%.0f"), v) + u
}

// iec is a size as the new dnf has it, with its unit in a column.
func iec(n int64) string {
	v := float64(n)
	for _, u := range []string{"  B", "KiB", "MiB"} {
		if v < 1000 || u == "MiB" {
			return fmt.Sprintf("%.1f %s", v, u)
		}
		v /= 1024
	}
	return ""
}

// lists are what yum fetches before it does anything, or how it fails.
func (s *redhat) lists(ctx context.Context, p *shell.Proc, always bool) bool {
	const stamp = "/var/cache/dnf/expired_repos.json"
	f := rootFS(p)
	r, host := s.dead()
	if host != "" && s.yum == 3 {
		put(p, "Determining fastest mirrors\n")
		pause(ctx, p, 2*time.Second)
		warn(p, "Could not retrieve mirrorlist %s error was\n14: curl#6 - \"Could not resolve host: %s; Unknown error\"\n%s\nCannot find a valid baseurl for repo: %s/7/x86_64", r[2], host, yumTrouble, r[0])
		return false
	}
	if host != "" {
		pause(ctx, p, 2*time.Second)
		say(p, "%-47s 0.0  B/s |   0  B     00:00    \n", r[1])
		warn(p, "Errors during downloading metadata for repository '%s':\n  - Curl error (6): Couldn't resolve host name for %s [Could not resolve host: %s]\nError: Failed to download metadata for repo '%[1]s': Cannot prepare internal mirrorlist: Curl error (6): Couldn't resolve host name for %[2]s [Could not resolve host: %[3]s]", r[0], r[2], host)
		return false
	}
	if i, err := f.Stat(stamp); err == nil && !always {
		if s.yum == 4 {
			d := time.Since(i.MTime)
			say(p, "Last metadata expiration check: %d:%02d:%02d ago on %s.\n", int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60, i.MTime.UTC().Format("Mon Jan _2 15:04:05 2006"))
		}
		return true
	}
	seed := p.Deps.Machine.Seed
	switch s.yum {
	case 3:
		put(p, "Determining fastest mirrors\n")
		for _, r := range s.repos {
			say(p, "%-58s | %3.1f kB  00:00:00     \n", r[0], 2.9+float64(seed.Int("yum/"+r[0], 9))/10)
			if !pause(ctx, p, 300*time.Millisecond) {
				return false
			}
		}
	case 5:
		put(p, "Updating and loading repositories:\n")
	}
	for _, r := range s.repos {
		kb := 16 + seed.Int("dnf/"+r[0], 9<<10)
		switch s.yum {
		case 4:
			rate := kb/(1+kb/4000) + 1
			say(p, "%-46s %s | %s     00:%02d    \n", clip(r[1], 46), pick(rate < 1000, fmt.Sprintf("%3d kB/s", rate), fmt.Sprintf("%3.1f MB/s", float64(rate)/1000)), pick(kb < 1000, fmt.Sprintf("%3d kB", kb), fmt.Sprintf("%3.1f MB", float64(kb)/1000)), kb/4000)
		case 5:
			say(p, " %-38s 100%% | %9s/s | %9s |  00m%02ds\n", clip(r[1], 38), iec(int64(kb)<<10/2), iec(int64(kb)<<10), 1+kb/6000)
		}
		if s.yum > 3 && !pause(ctx, p, 400*time.Millisecond) {
			return false
		}
	}
	if s.yum == 5 {
		put(p, "Repositories loaded.\n")
	}
	_ = f.MkdirAll(path.Dir(stamp), 0o755)
	_ = f.WriteFile(stamp, []byte("[]"), 0o644)
	return true
}

const yumTrouble = `

 One of the configured repositories failed (Unknown),
 and yum doesn't have enough cached data to continue. At this point the only
 safe thing yum can do is fail. There are a few ways to work "fix" this:

     1. Contact the upstream for the repository and get them to fix the problem.

     2. Reconfigure the baseurl/etc. for the repository, to point to a working
        upstream. This is most often useful if you are using a newer
        distribution release than is supported by the repository (and the
        packages for the previous distribution release still work).

     3. Run the command with the repository temporarily disabled
            yum --disablerepo=<repoid> ...

     4. Disable the repository permanently, so yum won't use it by default. Yum
        will then just ignore the repository until you permanently enable it
        again or use --enablerepo for temporary usage:

            yum-config-manager --disable <repoid>
        or
            subscription-manager repos --disable=<repoid>

     5. Configure the failing repository to be skipped, if it is unavailable.
        Note that yum will try to contact the repo. when it runs most commands,
        so will have to try and fail each time (and thus. yum will be be much
        slower). If it is a very temporary problem though, this is often a nice
        compromise:

            yum-config-manager --save --setopt=<repoid>.skip_if_unavailable=true
`

// tools are what the group of that name brings.
var devTools = strings.Fields("autoconf automake bison gcc gcc-c++ git make")

func yum(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("y,assumeyes assumeno q,quiet v,verbose version h,help C,cacheonly b,best nobest skip-broken allowerasing nogpgcheck nodocs noplugins refresh c:,config installroot: releasever: setopt: enablerepo: disablerepo: repo:,repoid x:,exclude enable disable set-enabled set-disabled disableplugin: enableplugin: downloadonly downloaddir: security bugfix showduplicates installed available all skip-unavailable allow-downgrade d:,debuglevel e:,errorlevel R:,randomwait t,tolerant add-repo: obsoletes", p.Args)
	s, name := readRedhat(p), self(p)
	greet := func() {
		if s.yum == 3 && !o.has("q") {
			put(p, "Loaded plugins: "+pick(s.el == "amzn2", "ovl, priorities", "fastestmirror, ovl")+"\n")
		}
	}
	version := func() string {
		x, _ := s.installed(map[int]string{3: "yum", 4: "dnf", 5: "dnf5"}[s.yum])
		v, _, _ := strings.Cut(x.ver, "-")
		return pick(v == "", "4.14.0", v)
	}
	switch {
	case bad != "" && s.yum == 3:
		warn(p, "Usage: yum [options] COMMAND\n\n\nCommand line error: no such option: %s", bad)
		return 1
	case bad != "" && s.yum == 5:
		warn(p, "Unknown argument \"%s\" for command \"%s\". Add \"--help\" for more information about the arguments.", bad, name)
		return 2
	case bad != "":
		warn(p, "usage: %s [options] COMMAND\n%[1]s: error: unrecognized arguments: %s", name, bad)
		return 2
	case o.has("version"):
		put(p, version()+"\n")
		return 0
	case len(o.args) == 0 || o.args[0] == "help" || o.has("h"):
		greet()
		if len(o.args) == 0 && !o.has("h") && s.yum == 3 {
			put(p, "You need to give some command\n")
		}
		say(p, "%s: %s [options] COMMAND\n\nList of %sCommands:\n\n%s", pick(s.yum == 4, "usage", "Usage"), name, pick(s.yum == 4, "Main ", ""), yumVerbs)
		return pick(o.has("h") || len(o.args) > 0 || s.yum == 4, 0, 1)
	}
	verb, names := o.args[0], o.args[1:]
	names = names[:min(len(names), 64)]
	greet()
	switch verb {
	case "group", "groups":
		if len(names) > 0 {
			verb, names = "group"+names[0], names[1:]
		}
	case "erase", "autoremove":
		verb = pick(len(names) > 0, "remove", "autoremove")
	case "upgrade", "distro-sync", "upgrade-minimal", "update-minimal", "distribution-synchronization":
		verb = "update"
	}
	needsRoot := []string{"install", "remove", "update", "localinstall", "reinstall", "groupinstall", "autoremove", "downgrade", "swap"}
	if slices.Contains(needsRoot, verb) {
		if len(names) > 0 {
			record(p, event.Event{Kind: Install, Command: clip(typed(p), 4096), Data: map[string]any{"tool": name, "action": verb, "packages": clip(strings.Join(names, " "), 2000)}})
		}
		if !root(p) {
			warn(p, "%s", map[int]string{3: "You need to be root to perform this command.", 4: "Error: This command has to be run with superuser privileges (under the root user on most systems).", 5: "The requested operation requires superuser privileges. Please log in as a user with elevated rights, or use the \"--assumeno\" or \"--downloadonly\" options to run the command without modifying the system state."}[s.yum])
			return 1
		}
	}
	switch verb {
	case "install", "localinstall", "reinstall", "groupinstall":
		return s.install(ctx, p, o, verb, names)
	case "remove":
		return s.remove(ctx, p, o, names)
	case "update", "check-update", "makecache", "downgrade":
		if !s.lists(ctx, p, verb == "makecache") {
			return 1
		}
		switch {
		case verb == "makecache":
			put(p, map[int]string{3: "Metadata Cache Created\n", 4: "Metadata cache created.\n", 5: "Metadata cache created.\n"}[s.yum])
		case verb == "check-update":
		case s.yum == 3:
			put(p, "No packages marked for update\n")
		case s.yum == 5:
			put(p, "Nothing to do.\n")
		default:
			put(p, "Dependencies resolved.\nNothing to do.\nComplete!\n")
		}
	case "autoremove":
		put(p, map[int]string{3: "No Packages marked for removal\n", 4: "Dependencies resolved.\nNothing to do.\nComplete!\n", 5: "Nothing to do.\n"}[s.yum])
	case "clean":
		_ = rootFS(p).Remove("/var/cache/dnf/expired_repos.json")
		if s.yum == 3 {
			var ids []string
			for _, r := range s.repos {
				ids = append(ids, r[0])
			}
			say(p, "Cleaning repos: %s\n", strings.Join(ids, " "))
			return 0
		}
		say(p, pick(s.yum == 5, "Removed %d files, 9 directories (total of 0 B). 0 errors occurred.\n", "%d files removed\n"), 6*len(s.repos))
	case "repolist":
		w := 7
		if s.yum == 3 {
			if r, host := s.dead(); host == "" {
				put(p, pick(s.el == "amzn2", "", "Loading mirror speeds from cached hostfile\n"))
			} else {
				say(p, "Determining fastest mirrors\nCould not retrieve mirrorlist %s error was\n14: curl#6 - \"Could not resolve host: %s; Unknown error\"\n", r[2], host)
			}
			all := 0
			put(p, "repo id                             repo name                             status\n")
			for _, r := range s.repos {
				n := map[string]int{"base": 10072, "updates": 6173, "extras": 526, "epel": 13791, "amzn2-core": 36781}[r[0]]
				if _, host := s.dead(); host != "" {
					n = 0
				}
				all += n
				say(p, "%-35s %-37s %s\n", r[0]+pick(s.el == "amzn2", "/2/x86_64", "/7/x86_64"), r[1], commas(n))
			}
			say(p, "repolist: %s\n", commas(all))
			return 0
		}
		slices.SortFunc(s.repos, func(a, b [3]string) int { return strings.Compare(a[0], b[0]) })
		for _, r := range s.repos {
			w = max(w, len(r[0]))
		}
		say(p, "%-*s %s\n", w+8, "repo id", "repo name")
		for _, r := range s.repos {
			say(p, "%-*s %s\n", w+8, r[0], r[1])
		}
	case "list", "info", "search", "provides", "whatprovides":
		return s.query(ctx, p, verb, names, o)
	case "config-manager", "module", "mark", "history", "check", "alias", "repoquery", "deplist", "shell", "updateinfo", "grouplist", "groupinfo", "download", "repository-packages", "swap", "versionlock":
	default:
		if s.yum == 5 {
			warn(p, "Unknown argument \"%s\" for command \"%s\". Add \"--help\" for more information about the arguments.\nIt could be a command provided by a plugin, try: dnf5 install 'dnf5-command(%[1]s)'", clip(verb, 100), name)
			return 2
		}
		warn(p, "No such command: %s. Please use /usr/bin/%s --help%s", clip(verb, 100), name, pick(s.yum == 4, "\nIt could be a "+strings.ToUpper(name)+" plugin command, try: \""+name+" install 'dnf-command("+clip(verb, 100)+")'\"", ""))
		return 1
	}
	return 0
}

const yumVerbs = `check-update              check for available package upgrades
clean                     remove cached data
info                      display details about a package or group of packages
install                   install a package or packages on your system
list                      list a package or groups of packages
makecache                 generate the metadata cache
provides                  find what package provides the given value
reinstall                 reinstall a package
remove                    remove a package or packages from your system
repolist                  display the configured software repositories
search                    search package details for the given string
upgrade                   upgrade a package or packages on your system
`

// agree asks before anything is done.
func (s *redhat) agree(ctx context.Context, p *shell.Proc, o *opts) bool {
	if o.has("y") {
		return true
	}
	put(p, pick(s.yum == 3, "Is this ok [y/d/N]: ", "Is this ok [y/N]: "))
	b, line := make([]byte, 1), ""
	for !o.has("assumeno") && len(line) < 64 && ctx.Err() == nil {
		if n, err := p.Stdin.Read(b); err != nil || n == 0 || b[0] == '\n' || b[0] == '\r' {
			break
		}
		line += string(b)
	}
	if a := strings.ToLower(strings.TrimSpace(line)); a == "y" || a == "yes" {
		return true
	}
	if s.yum == 3 {
		put(p, "Exiting on user command\n")
		return false
	}
	if s.yum == 5 {
		put(p, "Operation aborted by the user.\n")
		return false
	}
	put(p, "Operation aborted.\n")
	return false
}

func (s *redhat) install(ctx context.Context, p *shell.Proc, o *opts, verb string, names []string) int {
	if len(names) == 0 {
		warn(p, "%s", map[int]string{3: "Error: Need to pass a list of pkgs to install", 4: "usage: " + self(p) + " install [-c CONFIG_FILE] [-q] [-v] PACKAGE [PACKAGE ...]\n" + self(p) + " install: error: the following arguments are required: PACKAGE", 5: "Missing positional argument \"specs\" for command \"install\". Add \"--help\" for more information about the arguments."}[s.yum])
		return pick(s.yum == 3, 1, 2)
	}
	if !s.lists(ctx, p, false) {
		return 1
	}
	var fresh []rpmPkg
	var missing []string
	add := func(n string) {
		x, ok := s.find(n)
		old, have := s.installed(n)
		if !have && ok {
			old, have = s.installed(x.name)
		}
		switch {
		case have && verb != "reinstall":
			say(p, map[int]string{3: "Package %s already installed and latest version\n", 4: "Package %s is already installed.\n", 5: "Package \"%s\" is already installed.\n"}[s.yum], old.full(s.yum != 5))
		case !ok:
			missing = append(missing, clip(n, 200))
		case !slices.ContainsFunc(fresh, func(y rpmPkg) bool { return y.name == x.name }):
			fresh = append(fresh, x)
		}
	}
	for _, n := range names {
		switch {
		case strings.EqualFold(strings.TrimPrefix(n, "@"), "development tools"), n == "@development", n == "@development-tools":
			for _, x := range devTools {
				if _, have := s.installed(x); !have {
					add(x)
				}
			}
		case strings.HasSuffix(n, ".rpm") && strings.Contains(n, "epel-release"):
			add("epel-release")
		case strings.HasSuffix(n, ".rpm"):
			warn(p, "%s", pick(s.yum == 3, "Cannot open: "+clip(n, 300)+". Skipping.", pick(strings.Contains(n, "://"), "[MIRROR] "+clip(path.Base(n), 200)+": Status code: 404 for "+clip(n, 300)+"\nStatus code: 404 for "+clip(n, 300), "Can not load RPM file: "+clip(n, 300)+".\nCould not open: "+clip(n, 300))))
			missing = append(missing, "")
		default:
			add(n)
		}
	}
	missing = slices.DeleteFunc(missing, func(n string) bool {
		if n != "" && s.yum != 5 {
			say(p, pick(s.yum == 3, "No package %s available.\n", "No match for argument: %s\n"), n)
		}
		return s.yum == 3
	})
	if len(missing) > 0 {
		if s.yum == 5 {
			warn(p, "Failed to resolve the transaction:\nNo match for argument: %s\nYou can try to add to command line:\n  --skip-unavailable to skip unavailable packages", strings.Join(missing, "\nNo match for argument: "))
		} else if missing[0] != "" {
			warn(p, "Error: Unable to find a match: %s", strings.Join(missing, " "))
		}
		return 1
	}
	small, clash := s.installed("curl-minimal")
	if i := slices.IndexFunc(fresh, func(x rpmPkg) bool { return x.name == "curl" }); clash && i >= 0 && !o.has("allowerasing") && s.yum == 4 {
		a, b, from := small.full(false), "curl-"+small.ver+"."+small.arch, s.from(small)
		warn(p, "Error: \n Problem: problem with installed package %s\n  - package %[1]s from @System conflicts with curl provided by %s from %s\n  - package %[1]s from %[3]s conflicts with curl provided by %[2]s from %[3]s\n  - cannot install the best candidate for the job\n(try to add '--allowerasing' to command line to replace conflicting packages or '--skip-broken' to skip uninstallable packages or '--nobest' to use not only best candidate packages)", a, b, from)
		return 1
	}
	if len(fresh) == 0 {
		switch s.yum {
		case 3:
			warn(p, "%s", pick(slices.ContainsFunc(names, func(n string) bool { _, ok := s.installed(n); return ok }), "Nothing to do", "Error: Nothing to do"))
			return pick(slices.ContainsFunc(names, func(n string) bool { _, ok := s.installed(n); return ok }), 0, 1)
		case 4:
			put(p, "Dependencies resolved.\nNothing to do.\nComplete!\n")
		case 5:
			put(p, "\nNothing to do.\n")
		}
		return 0
	}
	slices.SortFunc(fresh, func(a, b rpmPkg) int { return strings.Compare(a.name, b.name) })
	var total int64
	for i, x := range fresh {
		if clash && x.name == "curl" { // of one source, and so of one version
			fresh[i].ver = small.ver
		}
		total += x.size
	}
	s.plan(p, "Installing", fresh, total)
	if !s.agree(ctx, p, o) {
		return 1
	}
	if !s.fetch(ctx, p, fresh, total) || !s.steps(ctx, p, "Installing", fresh) {
		return 130
	}
	for _, x := range fresh {
		if x.name == "curl" {
			s.have = slices.DeleteFunc(s.have, func(y rpmPkg) bool { return y.name == "curl-minimal" })
		}
		s.add(p, x)
	}
	s.write(p)
	return 0
}

// add puts a package's programs on the disk and the package into the database.
func (s *redhat) add(p *shell.Proc, x rpmPkg) {
	for _, n := range x.programs {
		if !exists(p, "/usr/bin/"+n) && !exists(p, "/usr/sbin/"+n) {
			putBinary(p, "/usr/bin", n)
		}
	}
	if x.name == "epel-release" {
		_ = rootFS(p).WriteFile("/etc/yum.repos.d/epel.repo", []byte("[epel]\nname=Extra Packages for Enterprise Linux $releasever - $basearch\nmetalink=https://mirrors.fedoraproject.org/metalink?repo=epel-$releasever&arch=$basearch\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-$releasever\n"), 0o644)
		_ = rootFS(p).Remove("/var/cache/dnf/expired_repos.json")
	}
	x.size *= 3
	s.have = append(slices.DeleteFunc(s.have, func(y rpmPkg) bool { return y.name == x.name }), x)
}

func (s *redhat) remove(ctx context.Context, p *shell.Proc, o *opts, names []string) int {
	var gone []rpmPkg
	for _, n := range names {
		if x, ok := s.installed(n); ok {
			gone = append(gone, x)
		} else {
			say(p, map[int]string{3: "No Match for argument: %s\n", 4: "No match for argument: %s\n", 5: "No packages to remove for argument: %s\n"}[s.yum], clip(n, 200))
		}
	}
	if len(gone) == 0 {
		put(p, map[int]string{3: "No Packages marked for removal\n", 4: "No packages marked for removal.\nDependencies resolved.\nNothing to do.\nComplete!\n", 5: "\nNothing to do.\n"}[s.yum])
		return 0
	}
	var total int64
	for _, x := range gone {
		total += x.size
	}
	s.plan(p, "Removing", gone, total)
	if !s.agree(ctx, p, o) {
		return 1
	}
	if !s.steps(ctx, p, "Erasing", gone) {
		return 130
	}
	s.drop(p, gone)
	return 0
}

// drop takes packages out of the database and their programs off the disk.
func (s *redhat) drop(p *shell.Proc, gone []rpmPkg) {
	for _, x := range gone {
		s.have = slices.DeleteFunc(s.have, func(y rpmPkg) bool { return y.name == x.name })
		for _, n := range s.programs(x.name) {
			_ = rootFS(p).Remove("/usr/bin/" + n)
			_ = rootFS(p).Remove("/usr/sbin/" + n)
		}
	}
	s.write(p)
}

// programs are those of a package, whether or not it could be installed now.
func (s *redhat) programs(name string) []string {
	if x, ok := redhatArchive()[pick(s.yum == 3, 1, 0)][name]; ok {
		return x.programs
	}
	return []string{strings.TrimPrefix(name, "wget2-")}
}

// plan is the table of what will be done.
func (s *redhat) plan(p *shell.Proc, what string, l []rpmPkg, total int64) {
	adding := what == "Installing"
	rows := [][5]string{}
	w := [5]int{}
	for _, x := range l {
		r := [5]string{x.name, x.arch, x.ver, pick(adding, s.from(x), "@System"), about(x.size)}
		if s.yum == 5 {
			r[3], r[4] = strings.TrimPrefix(pick(adding, r[3], "<unknown>"), "@"), iec(x.size)
		}
		for i, v := range r {
			w[i] = max(w[i], len(v))
		}
		rows = append(rows, r)
	}
	if s.yum == 5 {
		w[0], w[1], w[2], w[3] = max(w[0]+1, 7), max(w[1], 4), max(w[2], 7), max(w[3], 10)
		say(p, "%-*s %-*s %-*s %-*s %9s\n%s:\n", w[0], "Package", w[1], "Arch", w[2], "Version", w[3], "Repository", "Size", what)
		for _, r := range rows {
			say(p, " %-*s %-*s %-*s %-*s %9s\n", w[0]-1, r[0], w[1], r[1], w[2], r[2], w[3], r[3], r[4])
		}
		n := fmt.Sprintf("%d package%s", len(l), pick(len(l) == 1, "", "s"))
		say(p, "\nTransaction Summary:\n %-19s %s\n\n", what+":", n)
		if adding {
			say(p, "Total size of inbound packages is %s. Need to download %[1]s.\nAfter this operation, %s extra will be used (install %[2]s, remove 0 B).\n", strings.ReplaceAll(iec(total), "  ", " "), iec(total*3))
		} else {
			say(p, "After this operation, %s will be freed (install 0 B, remove %[1]s).\n", iec(total))
		}
		return
	}
	// The columns share what is left of the line, and the versions get the rest.
	free := 79 - 5 - w[0] - w[1] - w[2] - w[3] - w[4]
	for i := range 4 {
		w[i] += max(0, free/4)
	}
	w[2] += max(0, free%4)
	rule := strings.Repeat("=", 80) + "\n"
	if s.yum == 3 {
		put(p, "Resolving Dependencies\n--> Running transaction check\n")
		for _, x := range l {
			say(p, "---> Package %s.%s %s will be %s\n", x.name, x.arch, x.zero(), pick(adding, "installed", "erased"))
		}
		put(p, "--> Finished Dependency Resolution\n\nDependencies Resolved\n\n")
	} else {
		put(p, "Dependencies resolved.\n")
	}
	say(p, "%s %-*s %-*s %-*s %-*s %*s\n%[1]s%[12]s:\n", rule, w[0], "Package", w[1], pick(w[1] < 12 || s.yum == 3, "Arch", "Architecture"), w[2], "Version", w[3], pick(w[3] < 10, "Repo", "Repository"), w[4], "Size", what)
	for _, r := range rows {
		say(p, " %-*s %-*s %-*s %-*s %*s\n", w[0], r[0], w[1], r[1], w[2], r[2], w[3], r[3], w[4], r[4])
	}
	say(p, "\nTransaction Summary\n%s%s  %d Package%s\n\n", rule, pick(adding, "Install", "Remove"), len(l), pick(len(l) == 1, "", "s"))
	switch {
	case adding:
		say(p, "Total download size: %s\nInstalled size: %s\n", about(total), about(total*3))
	case s.yum == 3:
		say(p, "Installed size: %s\n", about(total))
	default:
		say(p, "Freed space: %s\n", about(total))
	}
}

func (s *redhat) fetch(ctx context.Context, p *shell.Proc, l []rpmPkg, total int64) bool {
	secs := func(n int64) int { return int(n >> 20 / 6) }
	if s.yum != 5 {
		put(p, pick(s.yum == 3, "Downloading packages:\n", "Downloading Packages:\n"))
	}
	for i, x := range l {
		if !pause(ctx, p, 150*time.Millisecond+time.Duration(min(x.size>>10, 12000))*time.Millisecond/8) {
			return false
		}
		file, size := x.full(false)+".rpm", strings.Replace(about(x.size), " k", " kB", 1)
		size = strings.Replace(size, " M", " MB", 1)
		rate := min(x.size/2+1, 6<<20)
		n := fmt.Sprintf("(%d/%d): ", i+1, len(l))
		switch s.yum {
		case 3:
			say(p, "%-58s | %s  00:00:%02d     \n", clip(pick(len(l) == 1, "", n)+file, 58), size, secs(x.size))
		case 4:
			say(p, "%-46s %sB/s | %s     00:%02d    \n", clip(pick(len(l) == 1, "", n)+file, 46), about(rate), size, secs(x.size))
		case 5:
			say(p, "[%d/%d] %s 100%% | %9s/s | %9s |  00m%02ds\n", i+1, len(l), short(x.name+"-"+x.zero()+"."+x.arch, 33), iec(rate), iec(x.size), secs(x.size))
		}
	}
	switch s.yum {
	case 3:
		if len(l) > 1 {
			say(p, "%s\nTotal %47s/s | %s  00:00:%02d     \n", strings.Repeat("-", 80), about(total/2)+"B", about(total)+"B", 1+secs(total))
		}
		put(p, "Running transaction check\nRunning transaction test\nTransaction test succeeded\nRunning transaction\n")
	case 4:
		say(p, "%s\nTotal %47s/s | %s     00:%02d     \nRunning transaction check\nTransaction check succeeded.\nRunning transaction test\nTransaction test succeeded.\nRunning transaction\n", strings.Repeat("-", 80), about(total/2)+"B", about(total)+"B", 1+secs(total))
	case 5:
		say(p, "%s\n[%d/%[2]d] %-33s 100%% | %9s/s | %9s |  00m%02ds\nRunning transaction\n", strings.Repeat("-", 80), len(l), "Total", iec(total/2), iec(total), 1+secs(total))
	}
	return true
}

// short cuts or fills a name to n letters.
func short(s string, n int) string { return fmt.Sprintf("%-*s", n, s[:min(len(s), n)]) }

// steps is the transaction itself, line by line.
func (s *redhat) steps(ctx context.Context, p *shell.Proc, what string, l []rpmPkg) bool {
	adding, w := what == "Installing", 64
	line := func(verb, name string, i, n int) {
		say(p, "  %s: %-*s%d/%d \n", verb, w-2-len(verb)+10, name, i, n)
	}
	n := len(l)
	if !adding && s.yum != 5 {
		put(p, "Running transaction check\n"+pick(s.yum == 4, "Transaction check succeeded.\n", "")+"Running transaction test\nTransaction test succeeded"+pick(s.yum == 4, ".", "")+"\nRunning transaction\n")
	}
	var names []string
	for i, x := range l {
		full := x.full(true)
		switch s.yum {
		case 3:
			line(what+" ", full, i+1, n)
			names = append(names, x.name+"."+x.arch+" "+x.zero())
		case 4:
			if i == 0 {
				line("Preparing        ", "", 1, 1)
			}
			line(short(what, 17), full, i+1, n)
			names = append(names, full)
		case 5:
			if i == 0 {
				say(p, "[1/%d] %-33s 100%% |   1.0 KiB/s |   1.0   B |  00m00s\n[2/%[1]d] %-33[3]s 100%% |  25.0   B/s |   1.0   B |  00m00s\n", n+2, "Verify package files", "Prepare transaction")
			}
			say(p, "[%d/%d] %s 100%% | %9s/s | %9s |  00m00s\n", i+3, n+2, short(pick(adding, "Installing ", "Removing ")+x.name+"-"+x.zero()+"."+x.arch, 33), iec(x.size*2), iec(x.size*3))
		}
		if !pause(ctx, p, 250*time.Millisecond) {
			return false
		}
	}
	if s.yum == 5 {
		put(p, "Complete!\n")
		return true
	}
	for i := range l {
		line(pick(s.yum == 3, "Verifying  ", "Verifying        "), l[i].full(true), i+1, n)
	}
	say(p, "\n%s:\n%s\nComplete!\n", pick(adding, "Installed", "Removed"), columns(names))
	return true
}

// columns sets names in as many columns of one line as there is room for, up to three.
func columns(l []string) string {
	for k := min(3, len(l)); k > 0; k-- {
		w, sum := make([]int, k), 0
		for i, n := range l {
			w[i%k] = max(w[i%k], len(n))
		}
		for _, n := range w {
			sum += n + 2
		}
		if sum > 80 && k > 1 {
			continue
		}
		free := max(0, 80-sum)
		for i := range w {
			w[i] += free / k
		}
		w[k-1] += free % k
		var b strings.Builder
		for i, n := range l {
			fmt.Fprintf(&b, "  %-*s", w[i%k], n)
			if i%k == k-1 || i == len(l)-1 {
				b.WriteByte('\n')
			}
		}
		return b.String()
	}
	return ""
}

func (s *redhat) query(ctx context.Context, p *shell.Proc, verb string, names []string, o *opts) int {
	mode := pick(o.has("installed"), "installed", "")
	if len(names) > 0 && (names[0] == "installed" || names[0] == "available" || names[0] == "all" || names[0] == "updates") {
		mode, names = names[0], names[1:]
	}
	if mode != "installed" && !s.lists(ctx, p, false) {
		return 1
	}
	match := func(n string) bool {
		return len(names) == 0 || slices.ContainsFunc(names, func(a string) bool {
			ok, _ := path.Match(a, n)
			return ok || verb == "search" && strings.Contains(n, a) || (verb == "provides" || verb == "whatprovides") && slices.Contains(s.programs(n), path.Base(a))
		})
	}
	row := func(x rpmPkg, from string) {
		say(p, "%-*s %-*s %s\n", pick(s.yum == 3, 39, 34), x.name+"."+x.arch, pick(s.yum == 3, 27, 29), x.ver, from)
	}
	var have, more []rpmPkg
	for _, x := range s.have {
		if match(x.name) && mode != "available" && mode != "updates" {
			have = append(have, x)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(redhatArchive()[pick(s.yum == 3, 1, 0)])) {
		if x, ok := s.find(n); ok && match(n) && mode != "installed" && mode != "updates" {
			if _, there := s.installed(n); !there || verb == "search" {
				more = append(more, x)
			}
		}
	}
	if len(have)+len(more) == 0 {
		if verb == "search" {
			put(p, "No matches found.\n")
			return 0
		}
		warn(p, "Error: No matching %s", pick(verb == "info" || verb == "list", "Packages to list", "Packages found"))
		return 1
	}
	switch verb {
	case "list":
		if len(have) > 0 {
			put(p, pick(s.yum == 5, "Installed packages\n", "Installed Packages\n"))
			for _, x := range have {
				row(x, pick(s.yum == 3, "@CentOS", "@System"))
			}
		}
		if len(more) > 0 {
			put(p, pick(s.yum == 5, "Available packages\n", "Available Packages\n"))
			for _, x := range more {
				row(x, s.from(x))
			}
		}
	case "info":
		for i, x := range append(have, more...) {
			v, r, _ := strings.Cut(x.ver, "-")
			say(p, "%s Packages\nName         : %s\nVersion      : %s\nRelease      : %s\nArchitecture : %s\nSize         : %s\nSource       : %[2]s-%[3]s-%[4]s.src.rpm\nRepository   : %[7]s\nSummary      : %[2]s\n\n", pick(i < len(have), "Installed", "Available"), x.name, v, r, x.arch, about(x.size), pick(i < len(have), "@System", s.from(x)))
		}
	default:
		if verb == "search" && len(names) > 0 {
			t := pick(s.yum == 3, "N/S matched: ", "Name Matched: ") + clip(names[0], 60)
			pad := max(0, 78-len(t))
			say(p, "%s %s %s\n", strings.Repeat("=", pad/2), t, strings.Repeat("=", pad-pad/2))
		}
		for _, x := range append(have, more...) {
			if verb == "search" {
				say(p, "%s.%s : %[1]s\n", x.name, x.arch)
			} else {
				say(p, "%s : %s\nRepo        : %s\nMatched from:\nFilename    : /usr/bin/%s\n\n", x.full(true), x.name, s.from(x), path.Base(names[0]))
			}
		}
	}
	return 0
}

func rpm(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("q,query a,all i,install,info l,list f,file p,package e,erase U,upgrade F,freshen v,verbose h,hash V,verify version help import: force nodeps noscripts nosignature nodigest replacepkgs replacefiles oldpackage allmatches justdb test quiet root:,r dbpath: qf:,queryformat c,configfiles d,docfiles R,requires provides scripts changelog last K,checksig E:,eval percent excludedocs ignorearch ignoreos noverify", p.Args)
	s := readRedhat(p)
	switch {
	case bad != "":
		warn(p, "rpm: %s: unknown option", bad)
		return 1
	case o.has("version"):
		put(p, "RPM version "+map[int]string{3: "4.11.3", 4: "4.16.1.3", 5: "6.0.1"}[s.yum]+"\n")
		return 0
	case o.has("E"):
		put(p, strings.NewReplacer("%{rhel}", strings.TrimPrefix(s.el, "el"), "%rhel", strings.TrimPrefix(s.el, "el"), "%{_arch}", "x86_64", "%{?dist}", "."+s.el, "%{dist}", "."+s.el, "%fedora", strings.TrimPrefix(s.el, "fc"), "%{fedora}", strings.TrimPrefix(s.el, "fc")).Replace(o.get("E", ""))+"\n")
		return 0
	case o.has("q"):
		return s.ask(p, o)
	case o.has("import"), o.has("V") && len(o.args) > 0, o.has("K"):
		return 0
	case o.has("i", "U", "F"), o.has("e"):
	default:
		put(p, "RPM version "+map[int]string{3: "4.11.3", 4: "4.16.1.3", 5: "6.0.1"}[s.yum]+"\nCopyright (C) 1998-2002 - Red Hat, Inc.\nThis program may be freely redistributed under the terms of the GNU GPL\n\nUsage: rpm [-afgplsiv?] [-a|--all] [-f|--file] [--path] [-g|--group]\n        [-p|--package] [-e|--erase=<package>+] [-F|--freshen=<packagefile>+]\n        [-h|--hash] [-i|--install] [-U|--upgrade=<packagefile>+] [-v|--verbose]\n        [--version] [-?|--help] [--usage]\n")
		return pick(o.has("help"), 0, 1)
	}
	verb := pick(o.has("e"), "erase", "install")
	if len(o.args) == 0 {
		warn(p, "rpm: no packages given for %s", verb)
		return 1
	}
	record(p, event.Event{Kind: Install, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "rpm", "action": verb, "packages": clip(strings.Join(o.args, " "), 2000)}})
	if !root(p) {
		warn(p, "error: can't create transaction lock on /var/lib/rpm/.rpm.lock (Permission denied)")
		return 1
	}
	status := 0
	for _, n := range o.args[:min(len(o.args), 64)] {
		if verb == "erase" {
			if x, ok := s.installed(n); ok {
				s.drop(p, []rpmPkg{x})
			} else {
				warn(p, "error: package %s is not installed", clip(n, 200))
				status = 1
			}
			continue
		}
		url := strings.Contains(n, "://")
		if url && o.has("v") {
			say(p, "Retrieving %s\n", clip(n, 1000))
			pause(ctx, p, 700*time.Millisecond)
		}
		name := rpmFile.ReplaceAllString(path.Base(n), "")
		x, ok := s.find(name)
		if !url {
			b, err := p.FS.ReadFile(p.Path(n))
			if err != nil {
				warn(p, "error: open of %s failed: No such file or directory", clip(n, 300))
				status = 1
				continue
			}
			if !strings.HasPrefix(string(b), "\xed\xab\xee\xdb") {
				warn(p, "error: %s: not an rpm package (or package manifest)", clip(n, 300))
				status = 1
				continue
			}
			if !ok && goodName.MatchString(name) {
				x, ok = rpmPkg{name: name, ver: "1.0-1", arch: "x86_64", size: int64(len(b))}, true
			}
		}
		if !ok {
			warn(p, "error: skipping %s - transfer failed", clip(n, 300))
			status = 1
			continue
		}
		if have, there := s.installed(x.name); there && !o.has("force", "replacepkgs") {
			warn(p, "\tpackage %s is already installed", have.full(false))
			status = 1
			continue
		}
		if o.has("h", "v") {
			bar := strings.Repeat("#", 33) + " [100%]\n"
			title := short(fmt.Sprintf("%4d:%s", 1, strings.TrimSuffix(x.full(false), "."+x.arch)), 38)
			put(p, pick(s.yum == 3, "", "Verifying...                          "+bar)+"Preparing...                          "+bar+"Updating / installing...\n"+title+bar)
		}
		s.add(p, x)
		s.write(p)
	}
	return status
}

// rpmFile is what comes after the name in that of a package's file.
var rpmFile = regexp.MustCompile(`(-latest)?-\d[^/]*\.rpm$|\.rpm$`)

// ask is rpm -q.
func (s *redhat) ask(p *shell.Proc, o *opts) int {
	status := 0
	show := func(x rpmPkg) {
		v, r, _ := strings.Cut(x.ver, "-")
		epoch, bare, ok := strings.Cut(v, ":")
		if !ok {
			epoch, bare = "(none)", v
		}
		switch {
		case o.has("qf"):
			put(p, clip(strings.NewReplacer("%{NAME}", x.name, "%{name}", x.name, "%{VERSION}", bare, "%{version}", bare, "%{RELEASE}", r, "%{release}", r, "%{ARCH}", x.arch, "%{arch}", x.arch, "%{EPOCH}", epoch, "%{SIZE}", strconv.FormatInt(x.size, 10), `\n`, "\n", `\t`, "\t").Replace(o.get("qf", "")), 4096))
		case o.has("i"):
			say(p, "Name        : %s\nVersion     : %s\nRelease     : %s\nArchitecture: %s\nGroup       : Unspecified\nSize        : %d\nSource RPM  : %[1]s-%[2]s-%[3]s.src.rpm\nSummary     : %[1]s\n", x.name, bare, r, x.arch, x.size)
		case o.has("l"):
			for _, n := range s.programs(x.name) {
				if exists(p, "/usr/bin/"+n) {
					put(p, "/usr/bin/"+n+"\n")
				} else if exists(p, "/usr/sbin/"+n) {
					put(p, "/usr/sbin/"+n+"\n")
				}
			}
			say(p, "/usr/share/licenses/%s\n", x.name)
		case o.has("c", "d", "R", "provides", "scripts", "changelog"):
		default:
			put(p, x.full(false)+"\n")
		}
	}
	if len(o.args) == 0 && !o.has("a") {
		warn(p, "rpm: no arguments given for query")
		return 1
	}
	if o.has("a") {
		for _, x := range s.have {
			if len(o.args) == 0 || slices.ContainsFunc(o.args, func(a string) bool { ok, _ := path.Match(a, x.name); return ok }) {
				show(x)
			}
		}
		return 0
	}
	for _, a := range o.args[:min(len(o.args), 256)] {
		if o.has("f") {
			if !exists(p, p.Path(a)) {
				warn(p, "error: file %s: No such file or directory", clip(p.Path(a), 300))
				status = 1
			} else if x, ok := s.owner(path.Base(a)); ok {
				show(x)
			} else {
				say(p, "file %s is not owned by any package\n", clip(p.Path(a), 300))
				status = 1
			}
			continue
		}
		if x, ok := s.installed(a); ok {
			show(x)
		} else {
			say(p, "package %s is not installed\n", clip(a, 200))
			status++
		}
	}
	return status
}

// owner is the package that a program is of: the one of that name, one that brings it, or else the coreutils.
func (s *redhat) owner(program string) (rpmPkg, bool) {
	if x, ok := s.installed(map[string]string{"sh": "bash"}[program]); ok {
		return x, true
	}
	if x, ok := s.installed(program); ok {
		return x, true
	}
	core := rpmPkg{}
	for _, x := range s.have {
		if y, ok := redhatArchive()[pick(s.yum == 3, 1, 0)][x.name]; ok && slices.Contains(y.programs, program) {
			return x, true
		}
		if x.name == "coreutils" || x.name == "coreutils-single" {
			core = x
		}
	}
	return core, core.name != "" && slices.Contains(strings.Fields("ls cat cp mv rm mkdir rmdir ln chmod chown chgrp dd df du echo env head tail id install md5sum sha1sum sha256sum sort uniq wc tr touch true false uname whoami nohup stat date cut base64 printf pwd sleep tee timeout"), program)
}
