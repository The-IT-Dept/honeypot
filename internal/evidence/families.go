package evidence

import (
	"regexp"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
)

// Family is a name that others have for a kind of attack, and what shows it to be that one.
type Family struct {
	Name string `json:"name"`
	By   string `json:"by"`
}

// The places in which a sign is looked for.
const (
	inComment = "the key comment"
	inFile    = "the file"
	inCommand = "the command"
	inNote    = "the table"
	inAddress = "the address"
)

// families are attacks that have a name. To add one, give what only they leave, and where it is found: a sign that others
// have too would put a wrong name on somebody's work.
var families = []struct {
	name, where string
	re          *regexp.Regexp
}{
	{"Outlaw, also called Dota", inComment, regexp.MustCompile(`^mdrfckr$`)},
	{"Outlaw, also called Dota", inFile, regexp.MustCompile(`^dota\d?\.tar\.gz$`)},
	{"RedTail miner", inFile, regexp.MustCompile(`^\.?redtail(?:\.\w+)?$`)},
	{"RedTail miner", inComment, regexp.MustCompile(`^rsa-key-20230629$`)},
	{"Kinsing", inFile, regexp.MustCompile(`^(?:kinsing\d*|kdevtmpfsi\d*)$`)},
	{"Kinsing", inCommand, regexp.MustCompile(`/tmp/(?:kinsing|kdevtmpfsi)\b`)},
	{"Mozi", inAddress, regexp.MustCompile(`/Mozi\.[am]$`)},
	{"Mirai, or one made from it", inCommand, regexp.MustCompile(`^(?:/bin/)?busybox (?:MIRAI|ECCHI|OWARI|SORA|JOSHO|CORONA|SATORI)\b`)},
	{"Sysrv", inFile, regexp.MustCompile(`^sysrv\w*$`)},
	{"perfctl", inFile, regexp.MustCompile(`^(?:perfctl|perfcc)$`)},
	{"Database ransom", inNote, regexp.MustCompile(`(?i)RECOVER_YOUR_DATA|READ_?ME_TO_RECOVER|PLEASE_READ|(?:^|[./])WARNING$|HOW_TO_(?:RECOVER|RESTORE)`)},
	{"Meow", inNote, regexp.MustCompile(`-meow$`)},
}

// signs calls add for each family that an event has a sign of.
func signs(e *event.Event, add func(Family)) {
	where, what := "", ""
	switch e.Kind {
	case "persistence.key":
		where, what = inComment, text(e, "comment")
	case event.FileUpload, "malware.run", "persistence.file":
		where, what = inFile, e.File[strings.LastIndexByte(e.File, '/')+1:]
	case event.Command:
		where, what = inCommand, e.Command
	case event.RansomNote:
		where, what = inNote, text(e, "where")
	case event.Download, "http.attack":
		where, what = inAddress, e.URL
		for _, u := range event.Strings(e.Data["urls"]) {
			match(where, u, add)
		}
	}
	match(where, what, add)
}

func match(where, what string, add func(Family)) {
	if what == "" {
		return
	}
	what = what[:min(len(what), 1<<10)]
	for _, f := range families {
		if f.where != where {
			continue
		}
		if m := f.re.FindString(what); m != "" {
			if where != inCommand && where != inAddress {
				m = what
			}
			add(Family{f.name, where + " " + event.Cut(m, 80)})
		}
	}
}
