package store

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/taken"
)

var defang = strings.NewReplacer("http://", "hxxp://", "https://", "hxxps://", "HTTP://", "HXXP://", "HTTPS://", "HXXPS://", "ftp://", "fxp://")

// Show makes attacker text fit for a person's screen: nothing in it can drive a terminal, reorder the text around it,
// or be opened with a careless click.
func Show(s string) string { return defang.Replace(event.Safe(s)) }

// Line says what an event is about in one line of safe text.
func Line(e event.Event) string {
	str := func(k string) string {
		if v, ok := e.Data[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	var s string
	switch e.Kind {
	case event.ConnOpen:
		s = fmt.Sprintf("to port %d", e.DstPort)
	case event.ConnClose:
		s = fmt.Sprintf("after %.1f s", e.Duration)
		if in := str("bytes_in"); in != "" {
			s += fmt.Sprintf(", %s bytes in, %s out", in, str("bytes_out"))
		}
	case event.Login:
		s = e.User + " / " + e.Password
		if e.Key != "" {
			s = e.User + " with key " + e.Key
		}
		switch str("accepted") {
		case "true":
			s += "  accepted"
		case "false":
			s += "  refused"
			if why := str("outcome"); why != "" {
				s += ": " + why
			}
		}
	case event.Command, event.Prompt:
		s = e.Command
	case "ssh.kex":
		s = e.Client + "  hassh " + str("hassh")
	case "ssh.fault":
		s = "cut off before a login: " + strings.TrimSuffix(str("why")+", in "+str("method"), ", in ")
	case "http.attack":
		s = strings.TrimSpace(e.Method + " " + e.Path)
		for _, t := range e.Tags {
			s += "  #" + t
		}
	case event.HTTPRequest:
		s = strings.TrimSpace(e.Method + " " + e.Path)
		if e.Host != "" {
			s += "  host " + e.Host
		}
		if e.UserAgent != "" {
			s += "  agent " + e.UserAgent
		}
	case event.DNSQuery:
		s = e.Host + " " + str("qtype")
	case "persistence.key":
		s = strings.TrimSpace(e.Key + "  " + str("comment"))
		if e.File != "" {
			s += "  in " + e.File
		}
	case event.Forward:
		s = "to " + str("target")
	case event.Payload:
		s = str("raw")
	case event.Linked:
		s = "sees the machine of " + str("to") + ", by the " + str("how") + " of " + e.User
	case event.BaitTaken:
		s = "was shown the " + strings.Join(event.Strings(e.Data["baits"]), ", the ")
		if w := str("where"); w != "" {
			s += "  by " + w
		}
	case event.FileTaken:
		t, _ := taken.Of(&e)
		s = t.String()
	case event.BaitUsed:
		s = "came with the " + str("bait") + " in " + str("in")
		if by := str("taken_by"); by == "" && str("taken_where") != "" {
			s += ", from its file: " + str("taken_where")
		} else if by != "" {
			s += ", shown to " + by + " by " + str("taken_where") + " " + event.Span(time.Duration(event.Number(e.Data["after_s"]))*time.Second) + " before"
		}
	case event.AgentSaid:
		var l []string
		for _, k := range []string{"model", "tool", "task", "for"} {
			if v := str(k); v != "" {
				l = append(l, k+" "+v)
			}
		}
		if s = "said who it is"; len(l) > 0 {
			s += ": " + strings.Join(l, ", ")
		} else if e.Command != "" {
			s += ": " + e.Command
		}
		if p := str("place"); p != "" {
			s += "  after " + p
		}
	case event.LootSent:
		if s = str("place"); s == "" {
			s = e.Host
		}
		if c := str("chat"); c != "" {
			s += "  " + c
		}
		if e.File != "" {
			s += "  " + e.File
		}
		if e.Size > 0 {
			s += fmt.Sprintf("  %d bytes", e.Size)
		}
		if l := event.Strings(e.Data["baits"]); len(l) > 0 {
			s += "  with the " + strings.Join(l, ", the ")
		}
		if t := str("text"); t != "" {
			s += "  " + t
		}
	case event.CheckIn:
		if s = str("place"); s == "" {
			s = e.Host
		}
		if t := str("text"); t != "" {
			s += "  " + t
		}
	case event.RansomNote:
		s = "in " + str("where") + ": " + str("text")
	case event.Theft:
		s = str("amount") + " " + str("asset") + " to " + str("to") + "  by " + str("via")
	case event.Mining:
		if s = "for " + str("wallet"); str("pool") != "" {
			s += "  at " + str("pool")
		}
		for _, k := range []string{"worker", "coin", "algo", "agent"} {
			if v := str(k); v != "" {
				s += "  " + k + " " + v
			}
		}
		if str("accepted") == "false" {
			s += "  refused: " + str("outcome")
		}
	case event.Shares:
		s = strings.TrimSpace(str("pool") + "  " + str("accepted") + " shares taken, " + str("rejected") + " not")
	case event.Internal:
		s = str("panic")
		if s == "" {
			s = str("message")
		}
	default:
		for _, v := range []string{e.Command, e.User, e.Host, e.URL, e.File} {
			if v != "" && (v != e.Host || !strings.Contains(e.URL, v)) {
				s += v + "  "
			}
		}
		if e.SHA256 != "" {
			s += "sha256 " + e.SHA256 + "  "
		}
		if e.Size > 0 {
			s += fmt.Sprintf("%d bytes  ", e.Size)
		}
		if s == "" {
			s = Details(e)
		}
		s = strings.TrimRight(s, " ")
	}
	if e.Unverified {
		s += "  (the source may be forged)"
	}
	return Show(event.Cut(s, 1000))
}

// Details lists what an event carries in Data, in one line of safe text.
func Details(e event.Event) string {
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(e.Data)) {
		if b.Len() > 6<<10 {
			break
		}
		fmt.Fprintf(&b, "%s=%v ", k, e.Data[k])
	}
	return Show(strings.TrimSuffix(b.String(), " "))
}
