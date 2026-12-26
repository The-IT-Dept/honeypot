package sys

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(screenCmd, "screen")
	bin(tmux, "tmux")
	bin(sshpass, "sshpass")
	bin(rsync, "rsync")
	bin(nvidiaTool, "nvidia-bug-report.sh", "nvidia-debugdump", "nvidia-modprobe", "nvidia-persistenced", "nvidia-cuda-mps-control")
}

// background runs something whose output nobody sees, and which goes on when the command that started it has returned and
// the visitor has left. The channel is closed when it is over.
func background(p *shell.Proc, run func(context.Context, *shell.Proc)) <-chan struct{} {
	over, _, _ := p.Apart(0, run)
	select { // what a quick one does shows to the next command, as it would
	case <-over:
	case <-time.After(150 * time.Millisecond):
	}
	return over
}

// window is one terminal of a session.
type window struct {
	Name string
	PID  int // its own number in the table of panes, which for the first is the server's
}

// detached is a session of screen or tmux, whether somebody is looking at it or not.
type detached struct {
	Tool, Name string
	PID        int
	At         int64
	ID         int // how many the server had made before it
	Windows    []window
	Active     int
}

func sessions(p *shell.Proc) []detached {
	var l []detached
	load(p, "mux", &l)
	alive := map[int]bool{}
	for _, x := range p.Procs.List() {
		alive[x.PID] = true
	}
	return slices.DeleteFunc(l, func(d detached) bool { return !alive[d.PID] })
}

// change replaces what is known of a session.
func change(p *shell.Proc, d detached) {
	l := sessions(p)
	if i := slices.IndexFunc(l, func(x detached) bool { return x.PID == d.PID }); i >= 0 {
		l[i] = d
		store(p, "mux", l)
	}
}

const maxWindows = 16

// begin starts a session that runs line, or a shell. It is there for as long as that goes on, or a program that it left
// running.
func begin(p *shell.Proc, tool, name, line string) (detached, bool) {
	l := sessions(p)
	id := 0
	for _, d := range l {
		if d.Tool == tool {
			id = max(id, d.ID+1)
		}
	}
	d := detached{Tool: tool, Name: clip(cmpOr(name, strconv.Itoa(id)), 100), At: p.Now().Unix(), ID: id}
	if len(l) >= 64 {
		return d, false
	}
	d.PID = p.Procs.Add(shell.Process{PPID: 1, User: p.User.Name, TTY: "?", Stat: "Ss", Start: p.Now(), VSZ: 9360, RSS: 3204, Args: clip(pick(tool == "screen", "SCREEN ", "tmux ")+strings.Join(p.Args, " "), 1024)})
	store(p, "mux", append(l, d))
	return grow(p, d, "", line)
}

// grow gives a session another window.
func grow(p *shell.Proc, d detached, name, line string) (detached, bool) {
	if len(d.Windows) >= maxWindows {
		return d, false
	}
	pid := d.PID
	if len(d.Windows) > 0 {
		pid = -(d.PID<<8 + d.Windows[len(d.Windows)-1].PID&255 + 1)
	}
	env := map[string]string{"TERM": "tmux-256color", "TERM_PROGRAM": "tmux", "TERM_PROGRAM_VERSION": "3.4", "TMUX": fmt.Sprintf("/tmp/tmux-%d/default,%d,%d", p.User.UID, d.PID, d.ID), "TMUX_PANE": "%" + strconv.Itoa(d.ID+len(d.Windows))}
	if d.Tool == "screen" {
		env = map[string]string{"TERM": "screen.xterm-256color", "STY": strconv.Itoa(d.PID) + "." + d.Name, "WINDOW": strconv.Itoa(len(d.Windows))}
	}
	cols, rows := p.Size()
	began := p.Now()
	server := d.PID
	n := open(p, paneKey{p.FS.Overlay(), pid}, server, "pts/"+strconv.Itoa(1+d.ID+len(d.Windows)), cols, pick(d.Tool == "tmux", rows-1, rows), line, env, func() bool {
		if box.Busy(p.Procs.List(), began) {
			return false // what it started does not need it
		}
		l := sessions(p)
		i := slices.IndexFunc(l, func(x detached) bool { return x.PID == server })
		if i < 0 {
			return true
		}
		x := &l[i]
		if x.Windows = slices.DeleteFunc(x.Windows, func(w window) bool { return w.PID == pid }); len(x.Windows) == 0 {
			l = slices.Delete(l, i, i+1)
			world.Reap(p.Sys, server)
		} else {
			x.Active = min(x.Active, len(x.Windows)-1)
		}
		store(p, "mux", l)
		return true
	})
	if n == nil {
		return d, false
	}
	if name == "" {
		name = "bash"
		if f := strings.Fields(line); len(f) > 0 {
			name = path.Base(f[0])
		}
	}
	d.Windows = append(d.Windows, window{clip(name, 60), pid})
	d.Active = len(d.Windows) - 1
	change(p, d)
	select { // what a quick one does shows to the next command, as it would
	case <-n.over:
	case <-time.After(150 * time.Millisecond):
	}
	return d, true
}

func endSessions(p *shell.Proc, match func(detached) bool) (n int) {
	l := sessions(p)
	for _, d := range l {
		if !match(d) {
			continue
		}
		args := ""
		for _, x := range p.Procs.List() {
			if x.PID == d.PID {
				args = x.Args
			}
		}
		for _, w := range d.Windows {
			if t := paneOf(p, w.PID); t != nil {
				t.desk.Stop()
			}
		}
		for _, x := range p.Procs.List() { // the engine gives a program that was brought to init, but it dies with its terminal
			if hog(p, x) && x.Start.Unix() >= d.At && strings.Contains(args, x.Args) {
				world.Reap(p.Sys, x.PID)
			}
		}
		world.Reap(p.Sys, d.PID)
		n++
	}
	store(p, "mux", slices.DeleteFunc(l, match))
	return n
}

// attach shows a session until the visitor leaves it or it ends.
func attach(ctx context.Context, p *shell.Proc, pid int) int {
	for ctx.Err() == nil {
		l := sessions(p)
		i := slices.IndexFunc(l, func(d detached) bool { return d.PID == pid })
		if i < 0 {
			put(p, pick(self(p) == "screen", "[screen is terminating]\n", "[exited]\n"))
			return 0
		}
		d := l[i]
		isTmux := d.Tool == "tmux"
		left := pick(isTmux, "[detached (from session "+d.Name+")]\n", fmt.Sprintf("[detached from %d.%s]\n", d.PID, d.Name))
		if len(d.Windows) == 0 {
			put(p, left)
			return 0
		}
		n := paneOf(p, d.Windows[min(d.Active, len(d.Windows)-1)].PID)
		if n == nil { // its shell has ended, and what that started goes on
			put(p, left)
			return 0
		}
		var status func(int) string
		if isTmux {
			status = func(cols int) string {
				s := "[" + d.Name + "] "
				for i, w := range d.Windows {
					s += fmt.Sprintf("%d:%s%s", i, w.Name, pick(i == d.Active, "* ", "  "))
				}
				right := fmt.Sprintf("\"%s\" %s", clip(hostName(p), 21), p.Now().Format("15:04 02-Jan-06"))
				s = clip(s, max(0, cols-len(right)-1))
				return s + strings.Repeat(" ", max(0, cols-len([]rune(s))-len(right))) + clip(right, cols)
			}
		}
		switch key := n.attend(ctx, p, pick(isTmux, byte(2), 1), status); {
		case key == 'c':
			grow(p, d, "", "")
		case key == 'n' || key == ' ':
			d.Active = (d.Active + 1) % len(d.Windows)
			change(p, d)
		case key == 'p':
			d.Active = (d.Active + len(d.Windows) - 1) % len(d.Windows)
			change(p, d)
		case key >= '0' && key <= '9':
			if k := int(key - '0'); k < len(d.Windows) {
				d.Active = k
				change(p, d)
			}
		case key != 0:
			put(p, left)
			return 0
		}
	}
	return 0
}

func screenCmd(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+d,D m S: r R x X v,version U a A L h: s: T: t: c: q p: e: i O", slices.DeleteFunc(slices.Clone(p.Args), func(a string) bool { return a == "-ls" || a == "-list" || a == "-wipe" }))
	dir := "/run/screen/S-" + p.User.Name
	name := o.get("S", "")
	of := func(want string) func(detached) bool {
		return func(d detached) bool {
			return d.Tool == "screen" && (want == "" || strings.HasPrefix(d.Name, want) || strings.HasPrefix(strconv.Itoa(d.PID)+"."+d.Name, want))
		}
	}
	first := append(slices.Clone(o.args), "")[0]
	switch {
	case slices.Contains(p.Args, "-ls") || slices.Contains(p.Args, "-list") || slices.Contains(p.Args, "-wipe"):
		l := slices.DeleteFunc(sessions(p), func(d detached) bool { return d.Tool != "screen" })
		if len(l) == 0 {
			put(p, "No Sockets found in "+dir+".\n\n")
			return 1
		}
		put(p, plural(len(l), "There is a screen on:\n", "There are screens on:\n"))
		for _, d := range l {
			say(p, "\t%d.%s\t(%s)\t(%s)\n", d.PID, d.Name, time.Unix(d.At, 0).UTC().Format("01/02/06 15:04:05"), pick(watched(p, d), "Attached", "Detached"))
		}
		say(p, "%d Socket%s in %s.\n", len(l), plural(len(l), "", "s"), dir)
		return 0
	case bad != "":
		put(p, "Use: screen [-opts] [cmd [args]]\n or: screen -r [host.tty]\n\nError: Unknown option "+bad+"\n")
		return 1
	case o.has("v"):
		put(p, "Screen version 4.09.01 (GNU) 20-Aug-23\n")
		return 0
	case o.has("X"):
		l := slices.DeleteFunc(sessions(p), func(d detached) bool { return !of(name)(d) })
		if len(l) == 0 {
			put(p, "No screen session found.\n")
			return 1
		}
		switch d := l[0]; first {
		case "quit":
			endSessions(p, func(x detached) bool { return x.PID == d.PID })
		case "stuff":
			if n := paneOf(p, d.Windows[min(d.Active, len(d.Windows)-1)].PID); n != nil && len(o.args) > 1 {
				n.keys.push([]byte(strings.NewReplacer(`\n`, "\r", `\r`, "\r", `\015`, "\r", `^M`, "\r", `^C`, "\x03", `^D`, "\x04", "\n", "\r").Replace(o.args[1])))
				pause(ctx, p, 100*time.Millisecond)
			}
		case "screen":
			grow(p, d, "", strings.Join(o.args[1:], " "))
		case "kill":
			if n := paneOf(p, d.Windows[min(d.Active, len(d.Windows)-1)].PID); n != nil {
				n.desk.Stop()
			}
		case "hardcopy":
			if n := paneOf(p, d.Windows[min(d.Active, len(d.Windows)-1)].PID); n != nil && len(o.args) > 1 {
				_ = p.FS.WriteFile(p.Path(o.args[len(o.args)-1]), []byte(n.text(pick(slices.Contains(o.args, "-h"), -maxScroll, 0))), 0o644)
			}
		}
		return 0
	}
	line := ""
	if !o.has("r", "R", "x") {
		line = quoted(o.args)
	}
	if o.has("m") && o.has("d") {
		begin(p, "screen", cmpOr(name, "pts-0."+hostName(p)), line)
		return 0
	}
	if !p.IsTTY(0) {
		put(p, "Must be connected to a terminal.\n")
		return 1
	}
	if o.has("r", "R", "x") {
		l := slices.DeleteFunc(sessions(p), func(d detached) bool {
			return !of(cmpOr(first, name))(d) || watched(p, d) && !o.has("x", "d")
		})
		switch {
		case len(l) == 1 || len(l) > 1 && o.has("R", "x"):
			return attach(ctx, p, l[0].PID)
		case len(l) > 1:
			put(p, "There are several suitable screens on:\n")
			for _, d := range l {
				say(p, "\t%d.%s\t(%s)\t(Detached)\n", d.PID, d.Name, time.Unix(d.At, 0).UTC().Format("01/02/06 15:04:05"))
			}
			put(p, "Type \"screen [-d] -r [pid.]tty.host\" to resume one of them.\n")
			return 1
		case !o.has("R"):
			put(p, "There is no screen to be resumed"+pick(first == "", "", " matching "+clip(first, 200))+".\n")
			return 1
		}
	}
	d, ok := begin(p, "screen", cmpOr(name, "pts-0."+hostName(p)), line)
	if !ok {
		put(p, "No more PTYs.\n")
		return 1
	}
	return attach(ctx, p, d.PID)
}

// quoted joins words as a shell would have to be given them.
func quoted(l []string) string {
	var out []string
	for _, w := range l {
		if w == "" || strings.ContainsAny(w, " \t\n'\"\\$`*?[]{}()<>|&;#~!") {
			w = "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
		}
		out = append(out, w)
	}
	return strings.Join(out, " ")
}

func watched(p *shell.Proc, d detached) bool {
	return slices.ContainsFunc(d.Windows, func(w window) bool {
		n := paneOf(p, w.PID)
		if n == nil {
			return false
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.client != nil
	})
}

// tmuxVerbs are its commands with their other names.
var tmuxVerbs = func() map[string]string {
	m := map[string]string{}
	for _, w := range strings.Fields("attach-session:attach bind-key:bind break-pane:breakp capture-pane:capturep choose-buffer choose-client choose-tree clear-history:clearhist clear-prompt-history:clearphist clock-mode command-prompt confirm-before:confirm copy-mode customize-mode delete-buffer:deleteb detach-client:detach display-menu:menu display-message:display display-popup:popup display-panes:displayp find-window:findw has-session:has if-shell:if join-pane:joinp kill-pane:killp kill-server kill-session kill-window:killw last-pane:lastp last-window:last link-window:linkw list-buffers:lsb list-clients:lsc list-commands:lscm list-keys:lsk list-panes:lsp list-sessions:ls list-windows:lsw load-buffer:loadb lock-client:lockc lock-server:lock lock-session:locks move-pane:movep move-window:movew new-session:new new-window:neww next-layout:nextl next-window:next paste-buffer:pasteb pipe-pane:pipep previous-layout:prevl previous-window:prev refresh-client:refresh rename-session:rename rename-window:renamew resize-pane:resizep resize-window:resizew respawn-pane:respawnp respawn-window:respawnw rotate-window:rotatew run-shell:run save-buffer:saveb select-layout:selectl select-pane:selectp select-window:selectw send-keys:send send-prefix server-access set-buffer:setb set-environment:setenv set-hook set-option:set set-window-option:setw show-buffer:showb show-environment:showenv show-hooks show-messages:showmsgs show-options:show show-prompt-history:showphist show-window-options:showw source-file:source split-window:splitw start-server:start suspend-client:suspendc swap-pane:swapp swap-window:swapw switch-client:switchc unbind-key:unbind unlink-window:unlinkw wait-for:wait") {
		long, short, _ := strings.Cut(w, ":")
		m[long] = long
		if short != "" {
			m[short] = long
		}
	}
	return m
}()

// tmuxVerb finds the command that a word means: its name, its other name, or the start of one only.
func tmuxVerb(w string) (verb, fault string) {
	if v := tmuxVerbs[w]; v != "" {
		return v, ""
	}
	var l []string
	for k, v := range tmuxVerbs {
		if k == v && strings.HasPrefix(k, w) {
			l = append(l, k)
		}
	}
	slices.Sort(l)
	switch len(l) {
	case 0:
		return "", "unknown command: " + clip(w, 200)
	case 1:
		return l[0], ""
	}
	return "", "ambiguous command: " + clip(w, 200) + ", could be: " + strings.Join(l, ", ")
}

// typedKeys is what the words of send-keys type.
func typedKeys(words []string, literal bool) []byte {
	var b []byte
	for _, w := range words {
		named, ok := map[string]string{"Enter": "\r", "KPEnter": "\r", "Space": " ", "Tab": "\t", "Escape": "\x1b", "BSpace": "\x7f", "Up": "\x1b[A", "Down": "\x1b[B", "Right": "\x1b[C", "Left": "\x1b[D", "Home": "\x1b[H", "End": "\x1b[F", "DC": "\x1b[3~", "PageUp": "\x1b[5~", "PageDown": "\x1b[6~"}[w]
		switch {
		case ok && !literal:
			b = append(b, named...)
		case !literal && len(w) == 3 && strings.HasPrefix(w, "C-"), !literal && len(w) == 2 && w[0] == '^':
			b = append(b, w[len(w)-1]&31)
		default:
			b = append(b, w...)
		}
	}
	return b
}

func tmux(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+2 u l v V C D N c: f: L: S: T:", p.Args)
	switch {
	case bad != "":
		warn(p, "tmux: unknown option -- %s\nusage: tmux [-2CDlNuVv] [-c shell-command] [-f file] [-L socket-name]\n            [-S socket-path] [-T features] [command [flags]]", strings.TrimLeft(bad, "-"))
		return 1
	case o.has("V"):
		put(p, "tmux 3.4\n")
		return 0
	}
	status := 0
	for {
		one := o.args
		if i := slices.Index(one, ";"); i >= 0 { // several commands
			one, o.args = one[:i], one[i+1:]
		} else {
			o.args = nil
		}
		if status = tmuxDo(ctx, p, one); status != 0 || len(o.args) == 0 {
			return status
		}
	}
}

func tmuxDo(ctx context.Context, p *shell.Proc, args []string) int {
	if len(args) == 0 {
		args = []string{"new-session"}
	}
	verb, fault := tmuxVerb(args[0])
	if fault != "" {
		warn(p, "%s", fault)
		return 1
	}
	spec := "+a d D k h v b l e: E f: F: n: N P p: Z c: s: t: x: y: r A X M H R I g q u w o J C S: O"
	switch verb {
	case "new-session":
		spec = "+A d D E P X c: e: F: f: n: s: t: x: y:"
	case "capture-pane":
		spec = "+a b: C e J M N p P q S: E: t: T"
	case "send-keys":
		spec = "+F H K l M R X N: t: c:"
	case "display-message":
		spec = "+a I N p v c: d: t: F:"
	}
	c, bad := getopt(spec, args[1:])
	if bad != "" {
		warn(p, "command %s: unknown flag %s", verb, bad)
		return 1
	}
	target := strings.TrimPrefix(c.get("t", ""), "=")
	session, place, _ := strings.Cut(target, ":")
	l := slices.DeleteFunc(sessions(p), func(d detached) bool { return d.Tool != "tmux" })
	socket := fmt.Sprintf("/tmp/tmux-%d/default", p.User.UID)
	if len(l) == 0 && verb != "new-session" && verb != "start-server" && verb != "list-commands" {
		if verb == "attach-session" && exists(p, socket) {
			warn(p, "no sessions")
			return 1
		}
		warn(p, "%s", pick(exists(p, socket), "no server running on "+socket, "error connecting to "+socket+" (No such file or directory)"))
		return 1
	}
	at := -1
	for i, d := range l {
		if session == "" || d.Name == session || session == "$"+strconv.Itoa(d.ID) {
			at = i
		}
	}
	if at < 0 && session != "" {
		at = slices.IndexFunc(l, func(d detached) bool { return strings.HasPrefix(d.Name, session) })
	}
	line := strings.Join(c.args, " ")
	if len(c.args) > 1 {
		line = quoted(c.args)
	}
	mayMiss := []string{"new-session", "start-server", "list-commands", "list-sessions", "kill-server", "set-option", "source-file", "set-window-option", "bind-key", "unbind-key", "run-shell", "list-clients"}
	if at < 0 && !slices.Contains(mayMiss, verb) {
		warn(p, "%s", pick(slices.Contains([]string{"send-keys", "capture-pane", "split-window", "kill-pane", "list-panes", "select-pane", "display-message"}, verb), "can't find pane: ", pick(strings.HasSuffix(verb, "window"), "can't find window: ", "can't find session: "))+clip(session, 200))
		return 1
	}
	var d detached
	var n *pane
	if at >= 0 {
		d = l[at]
		if place != "" {
			num, _, _ := strings.Cut(place, ".")
			i := slices.IndexFunc(d.Windows, func(w window) bool { return w.Name == num })
			if k, err := strconv.Atoi(num); err == nil {
				i = pick(k < len(d.Windows), k, -1)
			}
			if i < 0 && num != "" {
				warn(p, "can't find window: %s", clip(num, 200))
				return 1
			}
			d.Active = max(i, 0)
		}
		if len(d.Windows) > 0 {
			d.Active = min(d.Active, len(d.Windows)-1)
			n = paneOf(p, d.Windows[d.Active].PID)
		}
	}
	show := func(f, def string, i int) string {
		w := window{Name: "bash"}
		if i < len(d.Windows) {
			w = d.Windows[i]
		}
		return strings.NewReplacer("#{session_name}", d.Name, "#S", d.Name, "#{window_index}", strconv.Itoa(i), "#I", strconv.Itoa(i), "#{window_name}", w.Name, "#W", w.Name, "#{pane_index}", "0", "#P", "0",
			"#{session_windows}", strconv.Itoa(len(d.Windows)), "#{pane_pid}", strconv.Itoa(d.PID+1), "#{pane_current_command}", w.Name, "#H", hostName(p), "#{pane_id}", "%"+strconv.Itoa(d.ID+i), "#D", "%"+strconv.Itoa(d.ID+i), "#{session_id}", "$"+strconv.Itoa(d.ID),
			"#{session_created}", strconv.FormatInt(d.At, 10), "#{session_attached}", pick(watched(p, d), "1", "0"), "#F", pick(i == d.Active, "*", "-")).Replace(clip(cmpOr(f, def), 1000))
	}
	switch verb {
	case "new-session":
		name := strings.NewReplacer(".", "_", ":", "_").Replace(c.get("s", ""))
		if i := slices.IndexFunc(l, func(d detached) bool { return d.Name == name }); name != "" && i >= 0 {
			if !c.has("A") {
				warn(p, "duplicate session: %s", clip(name, 200))
				return 1
			}
			if !p.IsTTY(0) {
				break
			}
			return attach(ctx, p, l[i].PID)
		}
		if !c.has("d") && !p.IsTTY(0) {
			break
		}
		if !c.has("d") && p.Getenv("TMUX") != "" {
			warn(p, "sessions should be nested with care, unset $TMUX to force")
			return 1
		}
		if !exists(p, socket) {
			_ = ownFS(p).MkdirAll(path.Dir(socket), 0o700)
			_ = ownFS(p).WriteFile(socket, nil, 0o660)
		}
		q := *p
		if dir := c.get("c", ""); dir != "" {
			q.Dir = p.Path(dir)
		}
		s, ok := begin(&q, "tmux", name, line)
		if !ok {
			warn(p, "create session failed: too many sessions")
			return 1
		}
		if w := c.get("n", ""); w != "" && len(s.Windows) > 0 {
			s.Windows[0].Name = clip(w, 60)
			change(p, s)
		}
		if c.has("P") {
			put(p, s.Name+":\n")
		}
		if c.has("d") {
			return 0
		}
		return attach(ctx, p, s.PID)
	case "attach-session":
		if !p.IsTTY(0) {
			break
		}
		if p.Getenv("TMUX") != "" {
			warn(p, "sessions should be nested with care, unset $TMUX to force")
			return 1
		}
		return attach(ctx, p, d.PID)
	case "list-sessions":
		for _, x := range l {
			d = x
			put(p, show(c.get("F", ""), d.Name+": "+strconv.Itoa(max(1, len(d.Windows)))+" windows (created "+time.Unix(d.At, 0).UTC().Format(time.ANSIC)+")"+pick(watched(p, d), " (attached)", ""), d.Active)+"\n")
		}
		return 0
	case "list-windows", "list-panes":
		cols, rows := p.Size()
		for i, w := range d.Windows {
			mark := pick(i == d.Active, "*", pick(i == d.Active-1, "-", ""))
			def := fmt.Sprintf("%d: %s%s (1 panes) [%dx%d] [layout %[6]s,%[4]dx%[5]d,0,0,%[7]d] @%[7]d%[8]s", i, w.Name, mark, cols, rows, p.Deps.Machine.Seed.Hex(fmt.Sprint("tmux/", cols, rows, i), 4), d.ID+i, pick(i == d.Active, " (active)", ""))
			if verb == "list-panes" {
				if i != d.Active {
					continue
				}
				def = fmt.Sprintf("0: [%dx%d] [history 0/2000, 0 bytes] %%%d (active)", cols, rows, d.ID+i)
			}
			put(p, show(c.get("F", ""), def, i)+"\n")
		}
		return 0
	case "new-window", "split-window":
		if _, ok := grow(p, d, c.get("n", ""), line); !ok {
			warn(p, "create %s failed: no space for new pane", pick(verb == "new-window", "window", "pane"))
			return 1
		}
		return 0
	case "send-keys":
		if n != nil {
			n.keys.push(typedKeys(c.args, c.has("l")))
			pause(ctx, p, 100*time.Millisecond)
		}
		return 0
	case "capture-pane":
		if n == nil || !c.has("p") {
			return 0
		}
		from, _ := strconv.Atoi(strings.Replace(c.get("S", "0"), "-", "-", 1))
		if c.get("S", "") == "-" {
			from = -maxScroll
		}
		put(p, n.text(max(from, -maxScroll)))
		return 0
	case "display-message":
		if c.has("p") {
			put(p, show(line, "["+d.Name+"] "+strconv.Itoa(d.Active)+":bash, current pane 0 - ("+p.Now().Format("15:04 02-Jan-06")+")", d.Active)+"\n")
		}
		return 0
	case "kill-server":
		endSessions(p, func(d detached) bool { return d.Tool == "tmux" })
		return 0
	case "kill-session":
		endSessions(p, func(x detached) bool { return x.PID == d.PID || c.has("a") && x.Tool == "tmux" })
		return 0
	case "kill-window", "kill-pane":
		if len(d.Windows) <= 1 {
			endSessions(p, func(x detached) bool { return x.PID == d.PID })
		} else if n != nil {
			n.desk.Stop()
		}
		return 0
	case "rename-session":
		d.Name = clip(strings.NewReplacer(".", "_", ":", "_").Replace(line), 100)
		change(p, d)
		return 0
	case "rename-window":
		if d.Active < len(d.Windows) {
			d.Windows[d.Active].Name = clip(line, 60)
			change(p, d)
		}
		return 0
	case "select-window":
		change(p, d)
		return 0
	case "detach-client":
		if n != nil {
			n.leave()
		}
		return 0
	case "run-shell", "if-shell":
		if line != "" {
			return p.Script(ctx, append(c.args, "")[0])
		}
		return 0
	case "source-file":
		if len(c.args) > 0 && !exists(p, p.Path(c.args[0])) {
			warn(p, "%s: No such file or directory", clip(p.Path(c.args[0]), 300))
			return 1
		}
		return 0
	default:
		return 0
	}
	warn(p, "open terminal failed: not a terminal")
	return 1
}

// sshpass is how worms spread by hand: the password is worth more than the connection.
func sshpass(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+p: f: d: e P: v h V", p.Args)
	if bad != "" || len(o.args) == 0 {
		put(p, "Usage: sshpass [-f|-d|-p|-e] [-hV] command parameters\n   -f filename   Take password to use from file\n   -d number     Use number as file descriptor for getting password\n   -p password   Provide password as argument (security unwise)\n   -e            Password is passed as env-var \"SSHPASS\"\n   With no parameters - password will be taken from stdin\n\n   -P prompt     Which string should sshpass search for to detect a password prompt\n   -v            Be verbose about what you're doing\n   -h            Show help (this screen)\n   -V            Print version information\nAt most one of -f, -d, -p or -e should be used\n")
		return pick(bad != "", 1, 0)
	}
	pw := o.get("p", "")
	if o.has("e") {
		pw = p.Getenv("SSHPASS")
	}
	if f := o.get("f", ""); f != "" {
		b, err := p.FS.ReadFile(p.Path(f))
		if err != nil {
			warn(p, "SSHPASS: Failed to open password file \"%s\": No such file or directory", clip(f, 300))
			return 3
		}
		pw, _, _ = strings.Cut(string(b[:min(len(b), 4096)]), "\n")
	}
	user, host := p.User.Name, ""
	for _, a := range o.args[1:] {
		if u, h, ok := strings.Cut(a, "@"); ok && !strings.HasPrefix(a, "-") {
			user = u
			host, _, _ = strings.Cut(h, ":")
			break
		}
	}
	tag(p, "worm")
	if a, ok := lookup(p, host); !near(p, host) && (!ok || !isDevice(p.Deps.Machine, a)) { // or the server there says so
		record(p, event.Event{Kind: event.Login, User: user, Password: clip(pw, 1024), Host: clip(host, 255), Data: map[string]any{"accepted": false, "tool": "sshpass"}})
	}
	st := p.Exec(context.WithValue(ctx, passKey{}, clip(pw, 1024)), o.args[0], o.args[1:]...)
	return pick(st == 255 && host != "" && near(p, host), 5, st)
}

// RsyncServer is "rsync --server", the other end of a copy over SSH. The rsync service has the protocol and sets it.
var RsyncServer shell.Command

func rsync(ctx context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args, "--server") && RsyncServer != nil {
		return RsyncServer(ctx, p)
	}
	o, bad := getopt("v,verbose q a,archive r,recursive l t p o g D z,compress h,human-readable n,dry-run u,update P progress partial delete e:,rsh exclude: include: bwlimit: remove-source-files stats i c x H A X R W S info: rsync-path: port: timeout: V,version no-owner no-group", p.Args)
	switch {
	case bad != "":
		warn(p, "rsync: %s: unknown option\nrsync error: syntax or usage error (code 1) at main.c(1782) [client=3.2.7]", bad)
		return 1
	case o.has("V"):
		put(p, "rsync  version 3.2.7  protocol version 31\nCopyright (C) 1996-2022 by Andrew Tridgell, Wayne Davison, and others.\nWeb site: https://rsync.samba.org/\n")
		return 0
	case len(o.args) < 2:
		put(p, "rsync  version 3.2.7  protocol version 31\n\nUsage: rsync [OPTION]... SRC [SRC]... DEST\n  or   rsync [OPTION]... SRC [SRC]... [USER@]HOST:DEST\n  or   rsync [OPTION]... [USER@]HOST:SRC [DEST]\n\nPlease see the rsync(1) and rsyncd.conf(5) manpages for full documentation.\nrsync error: syntax or usage error (code 1) at main.c(1782) [client=3.2.7]\n")
		return 1
	}
	for _, a := range o.args {
		host, _, remote := strings.Cut(strings.TrimPrefix(a, "rsync://"), ":")
		if !remote && !strings.HasPrefix(a, "rsync://") || strings.Contains(host, "/") && !strings.HasPrefix(a, "rsync://") {
			continue
		}
		host, _, _ = strings.Cut(host[strings.LastIndexByte(host, '@')+1:], "/")
		host = clip(host, 255)
		if daemon := strings.HasPrefix(a, "rsync://") || strings.Contains(a, "::"); daemon {
			port := o.num("port", 873, 1, 65535)
			connectEvent(p, "rsync", host, port)
			if a, e := reach(ctx, p, host, port, 0); e == noName {
				warn(p, "rsync: getaddrinfo: %s %d: %s\nrsync error: error in socket IO (code 10) at clientserver.c(139) [sender=3.2.7]", host, port, unresolved(p, host))
				return 10
			} else if e != fine {
				warn(p, "rsync: [sender] failed to connect to %s (%s): %s (%d)\nrsync error: error in socket IO (code 10) at clientserver.c(139) [sender=3.2.7]", host, a, e, map[netErr]int{refused: 111, unreachable: 113}[e])
				return 10
			}
		} else {
			who, _, _ := strings.Cut(a, ":")
			with := strings.Fields(o.get("e", "ssh")) // -e "ssh -p 2222 -i key"
			if len(with) == 0 || path.Base(with[0]) != "ssh" {
				with = []string{"ssh"}
			}
			return rsyncOver(ctx, p, o, with[1:], who)
		}
		warn(p, "rsync: connection unexpectedly closed (0 bytes received so far) [sender]\nrsync error: unexplained error (code 255) at io.c(232) [sender=3.2.7]")
		return 255
	}
	if o.has("n") {
		return 0
	}
	if o.has("v") {
		put(p, "sending incremental file list\n")
	}
	return p.Exec(ctx, "cp", append([]string{"-a", "--"}, o.args...)...)
}

// rsyncOver copies over SSH. What crosses the wire is not rsync's own protocol, which nobody here can look at.
func rsyncOver(ctx context.Context, p *shell.Proc, o *opts, given []string, who string) int {
	fail := func(code int) int {
		warn(p, "rsync: connection unexpectedly closed (0 bytes received so far) [%s]\nrsync error: %s (code %d) at io.c(232) [%[1]s=3.2.7]", pick(o.args[len(o.args)-1] == who, "Receiver", "sender"), pick(code == 255, "unexplained error", "error in rsync protocol data stream"), code)
		return code
	}
	s, bad := getopt("p: i: o: l: F: J: A C T q x 4 6", given)
	if bad != "" {
		return fail(255)
	}
	t := &target{user: s.get("l", ""), port: s.num("p", 0, 0, 65535), keys: s.all("i"), jump: s.get("J", "")}
	t.parse(who)
	t.configured(p, s.all("o"), s.get("F", ""))
	connectEvent(p, "rsync", t.host, t.port)
	c, err := t.dial(ctx, p, s.all("o"), s.get("F", ""), 0)
	if err != nil {
		return fail(255)
	}
	defer func() { _ = c.Close() }()
	x, err := newCopier(ctx, p, c, t, true)
	if err != nil {
		return fail(12)
	}
	defer func() { _ = x.c.Close() }()
	to := o.args[len(o.args)-1]
	_, there, up := remotePath(to)
	deep := o.has("a", "r")
	if o.has("v") {
		put(p, pick(up, "sending", "receiving")+" incremental file list\n")
	}
	ok := true
	for _, from := range o.args[:len(o.args)-1] {
		file, dest := from, pick(up, there, to)
		if !up {
			_, file, _ = remotePath(from)
		}
		inside := strings.HasSuffix(file, "/")
		file = cmp.Or(strings.TrimRight(file, "/"), pick(inside, "/", "."))
		dir := false
		if up {
			i, err := p.FS.Stat(p.Path(file))
			dir = err == nil && i.Mode.IsDir()
		} else {
			dir = x.isDir(file)
		}
		if dir && !inside { // it goes into the target, which is made if it is not there
			dest, inside = path.Join(cmp.Or(dest, "."), path.Base(file)), true
			_ = pick(up, x.c.MkdirAll, func(d string) error { return p.FS.MkdirAll(p.Path(d), 0o755) })(path.Dir(dest))
		}
		if o.has("v") {
			top := path.Dir(pick(up, p.Path(file), file)) + "/"
			if strings.HasSuffix(from, "/") {
				top += path.Base(file) + "/"
			}
			x.said = func(name string) { put(p, cmp.Or(strings.TrimPrefix(name, path.Clean(top)+"/"), "./")+"\n") }
		}
		if o.has("n") {
			x.said(pick(up, p.Path(file), file))
			continue
		}
		ok = x.copy(file, dest, up, deep, inside) && ok
	}
	if o.has("v") {
		sent := x.moved
		say(p, "\nsent %d bytes  received %d bytes  %d.00 bytes/sec\ntotal size is %d  speedup is 1.00\n", pick(up, sent+116, 43), pick(up, 35, sent+116), (sent+151)*2/3, sent)
	}
	return pick(ok, 0, 23)
}

// nvidiaTool answers for the driver's small helpers.
func nvidiaTool(ctx context.Context, p *shell.Proc) int {
	v := p.Deps.Machine.Versions.Driver
	switch name := self(p); name {
	case "nvidia-bug-report.sh":
		if !root(p) {
			put(p, "ERROR: Please run "+name+" as root.\n")
			return 1
		}
		put(p, "\nnvidia-bug-report.sh will now collect information about your\nsystem and create the file 'nvidia-bug-report.log.gz' in the current\ndirectory.  It may take several seconds to run.\n\nRunning nvidia-bug-report.sh...")
		if !pause(ctx, p, 6*time.Second) {
			return 130
		}
		put(p, " complete.\n\n")
	case "nvidia-debugdump":
		if slices.Contains(p.Args, "-l") || slices.Contains(p.Args, "--list") {
			say(p, "Found %d NVIDIA devices\n", len(p.Deps.Machine.GPUs))
			for _, g := range p.Deps.Machine.GPUs {
				say(p, "\tDevice ID:              %d\n\tDevice name:            %s\n\tGPU internal ID:        %s\n\n", g.Index, p.Deps.Machine.GPUName, g.UUID)
			}
		}
	default:
		if len(p.Args) > 0 && (p.Args[0] == "--version" || p.Args[0] == "-v" && name != "nvidia-cuda-mps-control") {
			say(p, "%s:  version %s\n", name, v)
		}
	}
	return 0
}
