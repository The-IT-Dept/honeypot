package helptext

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func TestLoadAndShow(t *testing.T) {
	texts, err := Load(fstest.MapFS{
		"ls.help":            {Data: []byte("Usage: ls [X]\n  or:  ls Y\n")},
		"ssh.version.err":    {Data: []byte("OpenSSH\n")},
		"ssh.version.status": {Data: []byte("255\n")},
		"README":             {Data: []byte("not one")},
		".help":              {Data: []byte("not one")},
	})
	if err != nil || len(texts) != 2 {
		t.Fatal(texts, err)
	}
	Texts = texts
	defer func() { Texts = map[string]Text{} }()
	var out, errb strings.Builder
	p := &shell.Proc{Name: "/bin/ls", Args: []string{"--help"}, Stdout: &out, Stderr: &errb}
	if st := Wrap(nil)(t.Context(), p); st != 0 || out.String() != "Usage: /bin/ls [X]\n  or:  /bin/ls Y\n" {
		t.Errorf("%d %q", st, out.String())
	}
	p.Name, p.Args = "ssh", []string{"--version"}
	if st := Wrap(nil)(t.Context(), p); st != 255 || errb.String() != "OpenSSH\n" {
		t.Errorf("%d %q", st, errb.String())
	}
	if _, err := Load(fstest.MapFS{"a.help.status": {Data: []byte("x")}}); err == nil {
		t.Error("a bad status was accepted")
	}
	if _, err := Load(fstest.MapFS{"a.help": {Data: make([]byte, maxFile+1)}}); err == nil {
		t.Error("a huge file was accepted")
	}
}
