// Package helptext holds what the real programs print for --help and --version, when the operator has recorded it on
// a machine of their own (deploy/capture-help.sh). Those texts belong to the programs' authors and are not part of
// this project, so without a recording the commands fall back to short texts of their own.
package helptext

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// Text is a program's answer to one flag.
type Text struct {
	Out, Err string
	Status   int
}

// Texts maps "ls --help" to its answer. Set it before the first session starts; nothing changes it later.
var Texts = map[string]Text{}

const (
	maxFiles = 8192
	maxFile  = 256 << 10
)

// Load reads a recording: ls.help and ls.version hold standard output, ls.help.err standard error when there was any,
// and ls.help.status the exit status when it was not 0. Other files are ignored.
func Load(dir fs.FS) (map[string]Text, error) {
	names, err := fs.ReadDir(dir, ".")
	if err != nil {
		return nil, err
	}
	if len(names) > maxFiles {
		return nil, fmt.Errorf("help texts: more than %d files", maxFiles)
	}
	texts := map[string]Text{}
	for _, e := range names {
		name, part := e.Name(), ""
		for _, x := range []string{".err", ".status"} {
			if n, ok := strings.CutSuffix(name, x); ok {
				name, part = n, x
			}
		}
		tool, flag, ok := cutLast(name)
		if !ok || !e.Type().IsRegular() {
			continue
		}
		b, err := read(dir, e.Name())
		if err != nil {
			return nil, err
		}
		key := tool + " " + flag
		t := texts[key]
		switch part {
		case "":
			t.Out = b
		case ".err":
			t.Err = b
		case ".status":
			if t.Status, err = strconv.Atoi(strings.TrimSpace(b)); err != nil {
				return nil, fmt.Errorf("help texts: %s: %w", e.Name(), err)
			}
		}
		texts[key] = t
	}
	return texts, nil
}

func cutLast(name string) (tool, flag string, ok bool) {
	if tool, ok = strings.CutSuffix(name, ".help"); ok {
		return tool, "--help", tool != ""
	}
	tool, ok = strings.CutSuffix(name, ".version")
	return tool, "--version", ok && tool != ""
}

func read(dir fs.FS, name string) (string, error) {
	f, err := dir.Open(name)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = errors.New("help texts: " + name + " is too big")
	}
	return string(b), err
}

// Show prints the recorded answer to a flag, naming the program as it was called. It reports false when there is none.
func Show(p *shell.Proc, flag string) (status int, ok bool) {
	t, ok := Get(p.Name, flag)
	if !ok {
		return 0, false
	}
	_, _ = io.WriteString(p.Stdout, t.Out)
	_, _ = io.WriteString(p.Stderr, t.Err)
	return t.Status, true
}

// Get is the recorded answer of the program called name to a flag.
func Get(name, flag string) (Text, bool) {
	n := path.Base(name)
	t, ok := Texts[n+" "+flag]
	if ok && name != n {
		r := strings.NewReplacer("Usage: "+n+" ", "Usage: "+name+" ", "or:  "+n+" ", "or:  "+name+" ")
		t.Out, t.Err = r.Replace(t.Out), r.Replace(t.Err)
	}
	return t, ok
}

// Wrap gives a command its recorded answers when --help or --version is all it was asked.
func Wrap(run shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		if len(p.Args) == 1 && len(Texts) > 0 && (p.Args[0] == "--help" || p.Args[0] == "--version") {
			if st, ok := Show(p, p.Args[0]); ok {
				return st
			}
		}
		return run(ctx, p)
	}
}
