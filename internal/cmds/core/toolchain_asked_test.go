package core_test

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/asked"
)

func TestTheToolchainAsksForMemory(t *testing.T) {
	const (
		ours    = "a constant of ours"
		message = "one message, with an argument of the command in it"
		number  = "numbers, in a field of a width that we chose"
		args    = "a list from the command line"
		charged = "a name of the file, which was charged as it was read"
	)
	asked.In(t, []string{"gcc.go", "binutils.go", "readelf.go", "built.go"}, map[string]string{
		"bytesOf make":            "after it was charged",
		"codeOf []byte":           "64 KB at a time",
		"compile slices.Clone":    args,
		"link slices.Clone":       args,
		"unresolved slices.Clone": args,
		"readObject slices.Clone": ours,
		"data []byte":             ours,
		"var strings.Fields":      ours,
		"options strings.Fields":  ours,
		"options fmt.Sprintf":     message,
		"say":                     message,
		"utf8Locale":              "a variable of the environment, which is no longer than an argument",
		"nm":                      number,
		"classOf strings.ToUpper": "one letter",
		"sizeCmd fmt.Sprintf":     ours,
		"objdump strings.Join":    "names of flags, of which there are eight",
		"outline strings.Join":    "names of flags, of which there are eight",
		"symbolTable fmt.Sprintf": charged,
		"table fmt.Sprintf":       charged,
		"packAr make":             "a name for each member, all of which are charged and larger",
		"packAr fmt.Sprint":       number,
		"packAr fmt.Sprintf":      number,
		"packAr strings.Repeat":   "32 letters",
		"readObject bytes.Clone":  "64 bytes",
		"header":                  number,
		"segments make":           "less than 4096 bytes",
		"linking fmt.Sprint":      number,
		"sectionIndex fmt.Sprint": number,
		"sourceIn io.ReadAll":     "a megabyte at most, which the program is charged for when it runs",
	})
}
