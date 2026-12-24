package adb

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// android has the programs that only Android has. What a visitor changes with them is in the visitor's own files.
type android struct {
	m     *identity.Machine
	props [][2]string
	shot  func() []byte
}

// busyApplets is what the box's busybox can do.
const busyApplets = `[ [[ ar arp ash awk base64 basename bunzip2 bzcat bzip2 cal cat chgrp chmod chown chroot cksum clear cmp comm cp cpio cut date dc dd df diff dirname dmesg dos2unix du echo ed egrep env expand expr false fgrep find fold free ` +
	`ftpget ftpput getopt grep groups gunzip gzip halt head hexdump hostname httpd id ifconfig insmod install ip kill killall less ln logname ls lsmod lsof md5sum mkdir mkfifo mknod mktemp more mount mv nc netstat nice nohup nslookup od ` +
	`patch pgrep pidof ping ping6 pkill poweroff printenv printf ps pstree pwd readlink realpath reboot renice rev rm rmdir rmmod route sed seq setsid sh sha1sum sha256sum sha512sum sleep sort split stat strings stty su sync sysctl tac ` +
	`tail tar tee telnet telnetd test tftp time timeout top touch tr traceroute true tty umount uname unexpand uniq unix2dos unlzma unxz unzip uptime usleep uudecode uuencode vi watch wc wget which whoami xargs xz xzcat yes zcat`

func (a *android) commands() map[string]shell.Command {
	a.shot = sync.OnceValue(func() []byte { return screen(a.m.Seed) })
	quiet := func(context.Context, *shell.Proc) int { return 0 }
	return map[string]shell.Command{"getprop": a.getprop, "setprop": a.setprop, "settings": a.settings, "svc": quiet, "input": quiet, "log": quiet, "logcat": logcat,
		"pm": pm, "cmd": command, "am": am, "id": id, "whoami": whoami, "su": su, "ps": ps, "dumpsys": dumpsys, "wm": wm, "service": serviceCmd, "screencap": a.screencap,
		"getenforce": func(_ context.Context, p *shell.Proc) int { return say(p, "Permissive\n") }, "setenforce": setenforce, "toybox": toybox,
		"app_process": appProcess, "app_process32": appProcess, "adbd": quiet}
}

func say(p *shell.Proc, format string, a ...any) int {
	_, _ = fmt.Fprintf(p.Stdout, format, a...)
	return 0
}

func warn(p *shell.Proc, format string, a ...any) int {
	_, _ = fmt.Fprintf(p.Stderr, format+"\n", a...)
	return 1
}

func arg(p *shell.Proc, i int) string {
	if i < len(p.Args) {
		return p.Args[i]
	}
	return ""
}

// own is what the visitor sees, with root's rights: these programs ask a system service to do the work.
func own(p *shell.Proc) *vfs.FS { return p.Deps.Homes.For(shell.HomeKey(p.Sess.Src.Addr())).As(0, 0) }

const propDir = "/data/property/"

func (a *android) all(p *shell.Proc) map[string]string {
	all := map[string]string{}
	for _, kv := range a.props {
		all[kv[0]] = kv[1]
	}
	l, _ := own(p).ReadDir(propDir)
	for _, i := range l[:min(len(l), 512)] {
		all[i.Name] = string(i.Data[:min(len(i.Data), 91)])
	}
	return all
}

func (a *android) getprop(_ context.Context, p *shell.Proc) int {
	all := a.all(p)
	if len(p.Args) > 0 {
		return say(p, "%s\n", cmp.Or(all[p.Args[0]], arg(p, 1)))
	}
	for _, k := range slices.Sorted(maps.Keys(all)) {
		say(p, "[%s]: [%s]\n", k, all[k])
	}
	return 0
}

var propName = regexp.MustCompile(`^[\w.@:-]{1,31}$`)

func (a *android) setprop(_ context.Context, p *shell.Proc) int {
	k, v := arg(p, 0), arg(p, 1)
	switch {
	case len(p.Args) != 2:
		return warn(p, "setprop: Need 2 arguments")
	case !propName.MatchString(k) || strings.HasPrefix(k, "."), len(v) > 91, strings.HasPrefix(k, "ro.") && a.all(p)[k] != "", strings.HasPrefix(k, "ctl."):
		return warn(p, "setprop: failed to set property '%s' to '%s'", k, v)
	}
	_ = own(p).WriteFile(propDir+k, []byte(v), 0o600)
	return 0
}

// settings keeps what is put in it with the properties, under names that no property can have.
func (a *android) settings(_ context.Context, p *shell.Proc) int {
	at := propDir + "settings " + arg(p, 1) + " " + arg(p, 2)
	switch {
	case len(p.Args) < 3 || strings.Contains(at[len(propDir):], "/") || len(at) > 200:
		return warn(p, "usage:  settings [--user <USER_ID> | current] get namespace key\n        settings [--user <USER_ID> | current] put namespace key value\n        settings [--user <USER_ID> | current] delete namespace key\n        settings [--user <USER_ID> | current] list namespace")
	case p.Args[0] == "put":
		_ = own(p).WriteFile(at, []byte(event.Cut(arg(p, 3), 1024)), 0o600)
		return 0
	case p.Args[0] == "delete":
		_ = own(p).Remove(at)
		return say(p, "Deleted 1 rows\n")
	}
	if b, err := own(p).ReadFile(at); err == nil {
		return say(p, "%s\n", b)
	}
	return say(p, "%s\n", cmp.Or(map[string]string{"adb_enabled": "1", "development_settings_enabled": "1", "install_non_market_apps": "1", "device_provisioned": "1", "android_id": a.m.Seed.Hex("adb/android_id", 16)}[arg(p, 2)], "null"))
}

func logcat(ctx context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args, "-c") {
		return 0
	}
	say(p, "--------- beginning of main\n--------- beginning of system\n")
	if !slices.Contains(p.Args, "-d") {
		for p.Sleep(ctx, 1<<40) {
		}
	}
	return 0
}

// installed lists the packages with the file of each: the box's, and what the visitor has installed.
func installed(p *shell.Proc) map[string]string {
	all := maps.Clone(packages)
	f := own(p)
	for k, at := range all {
		if _, err := f.Stat(at); err != nil {
			delete(all, k)
		}
	}
	l, _ := f.ReadDir("/data/app")
	for _, i := range l {
		if name, ok := strings.CutSuffix(i.Name, "-1"); ok {
			all[name] = i.Path + "/base.apk"
		}
	}
	return all
}

func pm(_ context.Context, p *shell.Proc) int {
	last := ""
	for _, a := range p.Args {
		if !strings.HasPrefix(a, "-") {
			last = a
		}
	}
	all := installed(p)
	switch arg(p, 0) {
	case "list":
		if arg(p, 1) != "packages" {
			return 0
		}
		has := func(f string) bool { return slices.Contains(p.Args, f) }
		for _, k := range slices.Backward(slices.Sorted(maps.Keys(all))) {
			third := strings.HasPrefix(all[k], "/data/")
			if last != "packages" && !strings.Contains(k, last) || has("-3") && !third || has("-s") && third || has("-d") {
				continue
			}
			if has("-f") {
				k = all[k] + "=" + k
			}
			say(p, "package:%s\n", k)
		}
	case "path":
		if all[last] == "" || len(p.Args) < 2 {
			return 1
		}
		say(p, "package:%s\n", all[last])
	case "install":
		return install(p, last)
	case "uninstall":
		at := all[last]
		if len(p.Args) < 2 || at == "" {
			say(p, "Failure [DELETE_FAILED_INTERNAL_ERROR]\n")
			return 1
		}
		if strings.HasPrefix(at, "/data/") {
			_ = own(p).RemoveAll(strings.TrimSuffix(at, "/base.apk"))
		} else if !slices.Contains(p.Args, "-k") && !slices.Contains(p.Args, "--user") {
			say(p, "Failure [DELETE_FAILED_INTERNAL_ERROR]\n")
			return 1
		}
		say(p, "Success\n")
	case "clear", "grant":
		say(p, "Success\n")
	case "enable", "disable", "disable-user", "hide", "unhide":
		if all[last] == "" {
			return warn(p, "Error: java.lang.IllegalArgumentException: Unknown package: %s", last)
		}
		say(p, "Package %s new state: %s\n", last, map[string]string{"enable": "enabled", "disable": "disabled", "disable-user": "disabled-user"}[p.Args[0]])
	default:
		return warn(p, "usage: pm path [--user USER_ID] PACKAGE\n       pm install [-lrtsfd] [-i PACKAGE] [--user USER_ID] [PATH]\n       pm uninstall [-k] [--user USER_ID] PACKAGE\n       pm clear [--user USER_ID] PACKAGE\n       pm enable [--user USER_ID] PACKAGE_OR_COMPONENT\n       pm disable [--user USER_ID] PACKAGE_OR_COMPONENT\n       pm list packages [-f] [-d] [-e] [-s] [-3] [-i] [-u] [--user USER_ID] [FILTER]")
	}
	return 0
}

// install puts a package where the next look finds it. It is never run.
func install(p *shell.Proc, name string) int {
	say(p, "\tpkg: %s\n", name)
	b, err := p.FS.ReadFile(p.Path(name))
	if err != nil {
		say(p, "Failure [INSTALL_FAILED_INVALID_URI]\n")
		return 1
	}
	pkg := packageName(b)
	if pkg == "" {
		say(p, "Failure [INSTALL_PARSE_FAILED_NOT_APK: Failed to parse %s]\n", p.Path(name))
		return 1
	}
	if at := installed(p)[pkg]; at != "" && !slices.Contains(p.Args, "-r") {
		say(p, "Failure [INSTALL_FAILED_ALREADY_EXISTS: Attempt to re-install %s without first uninstalling.]\n", pkg)
		return 1
	}
	f := own(p)
	_ = f.MkdirAll("/data/app/"+pkg+"-1", 0o755)
	_ = f.WriteFile("/data/app/"+pkg+"-1/base.apk", b, 0o644)
	sum, _ := p.Deps.Quarantine.Put(b)
	p.Sess.Tag("malware")
	p.Sess.Log(event.Event{Kind: shell.MalwareRun, File: p.Path(name), SHA256: sum, Size: int64(len(b)), Command: "pm install " + name, Data: map[string]any{"package": pkg, "arch": "apk"}})
	return say(p, "Success\n")
}

var dotted = regexp.MustCompile(`^[A-Za-z]\w*(\.[A-Za-z]\w*)+$`)

// packageName finds the name of an application package: the shortest dotted name in its manifest that is not
// Android's own. The strings of a binary manifest are in one table.
func packageName(apk []byte) string {
	z, err := zip.NewReader(bytes.NewReader(apk), int64(len(apk)))
	if err != nil {
		return ""
	}
	f, err := z.Open("AndroidManifest.xml")
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	b, _ := io.ReadAll(io.LimitReader(f, 512<<10))
	best := ""
	for _, s := range manifestStrings(b) {
		if dotted.MatchString(s) && !strings.HasPrefix(s, "android.") && !strings.HasPrefix(s, "com.android.") && len(s) < 128 && (best == "" || len(s) < len(best)) {
			best = s
		}
	}
	return best
}

// manifestStrings reads the string pool of a binary XML file (AOSP ResourceTypes.h, ResStringPool_header), which
// anybody may have written.
func manifestStrings(b []byte) (l []string) {
	u16 := func(at int) int {
		if at < 0 || at+2 > len(b) {
			return 0
		}
		return int(b[at]) | int(b[at+1])<<8
	}
	u32 := func(at int) int { return u16(at) | u16(at+2)<<16 }
	const pool = 8
	if u16(pool) != 1 { // RES_STRING_POOL_TYPE
		return nil
	}
	utf8 := u32(pool+16)&(1<<8) != 0
	start := pool + u32(pool+20)
	for i := range min(u32(pool+8), 4096) {
		at := start + u32(pool+u16(pool+2)+4*i)
		if at < 0 || at+2 > len(b) {
			break
		}
		if utf8 {
			n := int(b[at+1])
			if n < 0x80 && at+2+n <= len(b) {
				l = append(l, string(b[at+2:at+2+n]))
			}
			continue
		}
		n := u16(at)
		if n > 256 || at+2+2*n > len(b) {
			continue
		}
		w := make([]uint16, n)
		for k := range w {
			w[k] = uint16(u16(at + 2 + 2*k)) //nolint:gosec // two bytes
		}
		l = append(l, string(utf16.Decode(w)))
	}
	return l
}

func command(ctx context.Context, p *shell.Proc) int {
	q := *p
	if len(p.Args) > 0 {
		q.Args = p.Args[1:]
	}
	switch arg(p, 0) {
	case "package":
		return pm(ctx, &q)
	case "activity":
		return am(ctx, &q)
	case "":
		return warn(p, "cmd: no service specified; use -l to list all services")
	}
	return warn(p, "cmd: Can't find service: %s", p.Args[0])
}

func am(_ context.Context, p *shell.Proc) int {
	verb := arg(p, 0)
	part := map[string]string{}
	for i := 1; i < len(p.Args)-1; i++ {
		if k := map[string]string{"-a": "act", "-d": "dat", "-n": "cmp", "-t": "typ"}[p.Args[i]]; k != "" {
			i++
			part[k] = p.Args[i]
		}
	}
	text := ""
	for _, k := range []string{"act", "dat", "typ", "cmp"} {
		if part[k] != "" {
			text += k + "=" + part[k] + " "
		}
	}
	pkg, class, ok := strings.Cut(part["cmp"], "/")
	if strings.HasPrefix(class, ".") {
		class = pkg + class
	}
	missing := ok && installed(p)[pkg] == ""
	switch verb {
	case "start", "start-activity":
		say(p, "Starting: Intent { %s}\n", text)
		if missing {
			say(p, "Error type 3\nError: Activity class {%s/%s} does not exist.\n", pkg, class)
			return 1
		}
	case "startservice", "start-service", "start-foreground-service":
		say(p, "Starting service: Intent { %s}\n", text)
		if missing {
			say(p, "Error: Not found; no service started.\n")
			return 1
		}
	case "broadcast":
		say(p, "Broadcasting: Intent { %s}\nBroadcast completed: result=0\n", text)
	case "force-stop", "kill", "kill-all":
	default:
		return warn(p, "usage: am [subcommand] [options]\nusage: am start [-D] [-N] [-W] [-P <FILE>] [--start-profiler <FILE>]\n               [--sampling INTERVAL] [-R COUNT] [-S]\n               [--track-allocation] [--user <USER_ID> | current] <INTENT>")
	}
	return 0
}

func id(_ context.Context, p *shell.Proc) int {
	n, name, ctx := 2000, "shell", "shell"
	if p.User.UID == 0 {
		n, name, ctx = 0, "root", "su"
	}
	switch arg(p, 0) {
	case "-u", "-g", "-G":
		return say(p, "%d\n", n)
	case "-un", "-nu", "-gn":
		return say(p, "%s\n", name)
	}
	return say(p, "uid=%d(%s) gid=%d(%s) groups=%d(%s),1004(input),1007(log),1011(adb),1015(sdcard_rw),1028(sdcard_r),3001(net_bt_admin),3002(net_bt),3003(inet),3006(net_bw_stats) context=u:r:%s:s0\n", n, name, n, name, n, name, ctx)
}

func whoami(_ context.Context, p *shell.Proc) int { return say(p, "%s\n", p.User.Name) }

// su is the one of a userdebug build, which asks nobody: su [WHO] [COMMAND], or -c.
func su(ctx context.Context, p *shell.Proc) int {
	who, args := "root", p.Args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		if who, args = args[0], args[1:]; who == "0" {
			who = "root"
		} else if who == "2000" {
			who = "shell"
		}
	}
	u, ok := p.LookupUser(who)
	if !ok {
		return warn(p, "su: invalid uid/gid '%s'", who)
	}
	sign := "#"
	if u.UID != 0 {
		sign = "$"
	}
	q := p.As(u).With("PS1=" + board + ":$PWD " + sign + " ")
	q.Name = "sh"
	switch {
	case len(args) == 0 || args[0] == "-":
		return q.Exec(ctx, "sh")
	case args[0] == "-c":
		return q.Script(ctx, strings.Join(args[1:], " "))
	}
	return q.Exec(ctx, args[0], args[1:]...)
}

// ps is toolbox's: a name or number picks lines.
func ps(_ context.Context, p *shell.Proc) int {
	want := ""
	for _, a := range p.Args {
		if !strings.HasPrefix(a, "-") {
			want = a
		}
	}
	say(p, "USER      PID   PPID  VSIZE  RSS   WCHAN            PC  NAME\n")
	for _, x := range p.Procs.List() {
		name, _, _ := strings.Cut(x.Args, " ")
		if x.Stat == "" {
			x.Stat = "S"
		}
		if name == "bash" || name == "-bash" {
			name, x.VSZ, x.RSS = "sh", 5544, 1652
		}
		if want != "" && want != name && want != fmt.Sprint(x.PID) {
			continue
		}
		say(p, "%-9s %-5d %-5d %-6d %-5d %10s %s %c %s\n", x.User, x.PID, x.PPID, x.VSZ, x.RSS, "0", "00000000", x.Stat[0], name)
	}
	return 0
}

const services = "SurfaceFlinger activity alarm audio batterystats connectivity cpuinfo display input_method meminfo package power usagestats wifi window"

func dumpsys(_ context.Context, p *shell.Proc) int {
	switch a := arg(p, 0); a {
	case "", "-l":
		say(p, "Currently running services:\n")
		for s := range strings.FieldsSeq(services) {
			say(p, "  %s\n", s)
		}
	case "battery":
		say(p, "Current Battery Service state:\n  AC powered: true\n  USB powered: false\n  Wireless powered: false\n  status: 2\n  health: 2\n  present: false\n  level: 100\n  scale: 100\n  voltage: 0\n  temperature: 0\n  technology: \n")
	case "package":
		if at := installed(p)[arg(p, 1)]; at != "" {
			say(p, "Packages:\n  Package [%s]:\n    codePath=%s\n", arg(p, 1), strings.TrimSuffix(at, "/base.apk"))
		}
	default:
		if !slices.Contains(strings.Fields(services), a) {
			return warn(p, "Can't find service: %s", a)
		}
	}
	return 0
}

func wm(_ context.Context, p *shell.Proc) int {
	switch arg(p, 0) {
	case "size":
		return say(p, "Physical size: 1920x1080\n")
	case "density":
		return say(p, "Physical density: 240\n")
	}
	return warn(p, "usage: wm [subcommand] [options]\n       wm size [reset|WxH|WdpxHdp]\n       wm density [reset|DENSITY]")
}

func serviceCmd(_ context.Context, p *shell.Proc) int {
	l := strings.Fields(services)
	switch arg(p, 0) {
	case "list":
		say(p, "Found %d services:\n", len(l))
		for i, s := range l {
			say(p, "%d\t%s: []\n", i, s)
		}
	case "check":
		found := "not found"
		if slices.Contains(l, arg(p, 1)) {
			found = "found"
		}
		say(p, "Service %s: %s\n", arg(p, 1), found)
	case "call":
		say(p, "Result: Parcel(00000000    '....')\n")
	default:
		say(p, "Usage: service [-h|-?]\n       service list\n       service check SERVICE\n       service call SERVICE CODE [i32 N | i64 N | f N | d N | s16 STR ] ...\n")
	}
	return 0
}

func setenforce(_ context.Context, p *shell.Proc) int {
	if p.User.UID != 0 {
		return warn(p, "setenforce: Couldn't set enforcing status to '%s': Permission denied", arg(p, 0))
	}
	return 0
}

func appProcess(_ context.Context, p *shell.Proc) int {
	return warn(p, "Error: no class name or --zygote supplied.\nUsage: app_process [java-options] cmd-dir start-class-name [options]")
}

func toybox(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) == 0 {
		return say(p, "%s\n", strings.ReplaceAll(toyboxes, " ", "\n"))
	}
	if !slices.Contains(strings.Fields(toyboxes), p.Args[0]) {
		return warn(p, "toybox: Unknown command %s", p.Args[0])
	}
	return p.Exec(ctx, p.Args[0], p.Args[1:]...)
}

func (a *android) screencap(_ context.Context, p *shell.Proc) int {
	file := ""
	for _, x := range p.Args {
		if !strings.HasPrefix(x, "-") {
			file = x
		}
	}
	if file == "" {
		_, _ = p.Stdout.Write(a.shot())
		return 0
	}
	if err := p.FS.WriteFile(p.Path(file), a.shot(), 0o644); err != nil {
		return warn(p, "Error opening file: %s (%s)", file, vfs.Errno(err))
	}
	return 0
}

// screen draws the launcher of a television: a dark wall with rows of tiles.
func screen(s identity.Seed) []byte {
	pal := color.Palette{color.RGBA{16, 20, 38, 255}, color.RGBA{26, 34, 62, 255}}
	r := s.Rand("adb/screen")
	for range 14 {
		pal = append(pal, color.RGBA{uint8(40 + r.IntN(200)), uint8(40 + r.IntN(200)), uint8(40 + r.IntN(200)), 255}) //nolint:gosec // below 256
	}
	img := image.NewPaletted(image.Rect(0, 0, 1920, 1080), pal)
	fill := func(x, y, w, h int, c uint8) {
		for j := y; j < y+h; j++ {
			for i := x; i < x+w; i++ {
				img.Pix[j*img.Stride+i] = c
			}
		}
	}
	fill(0, 0, 1920, 90, 1)
	for row := range 3 {
		for col := range 5 {
			fill(110+col*345, 160+row*290, 320, 260, uint8(2+r.IntN(14))) //nolint:gosec // below 16
		}
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	return b.Bytes()
}
