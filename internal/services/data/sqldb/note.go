package sqldb

import (
	"fmt"
	"strings"
)

// remark is one line of SHOW WARNINGS. MySQL keeps them until the next statement that is about something else.
type remark struct {
	level string
	code  int
	msg   string
}

const maxRemarks = 64

func (s *Session) remark(level string, code int, f string, a ...any) {
	if s.D != MySQL || s.dry || len(s.remarks) >= maxRemarks {
		return
	}
	msg := fmt.Sprintf(f, a...)
	s.remarks = append(s.remarks, remark{level, code, msg[:min(len(msg), 512)]})
}

// oldWords warns of the ways to write a column's type that are to go.
func (s *Session) oldWords(p *parser) {
	for i, t := range p.toks[:len(p.toks)-1] {
		next := p.toks[i+1]
		switch {
		case t.is("int", "integer", "tinyint", "smallint", "mediumint", "bigint") && next.op("("):
			s.remark("Warning", 1681, "Integer display width is deprecated and will be removed in a future release.")
		case t.is("float", "double") && next.op("(") && p.toks[min(i+3, len(p.toks)-1)].op(","):
			s.remark("Warning", 1681, "Specifying number of digits for floating point data types is deprecated and will be removed in a future release.")
		case (t.is("charset") || t.is("set") && i > 0 && p.toks[i-1].is("character")) && (next.is("utf8") || next.op("=") && p.toks[min(i+2, len(p.toks)-1)].is("utf8")):
			s.remark("Warning", 3719, "%s", oldUTF8)
		}
	}
}

const (
	oldUTF8  = "'utf8' is currently an alias for the character set UTF8MB3, but will be an alias for UTF8MB4 in a future release. Please consider using UTF8MB4 in order to be unambiguous."
	utf8Goes = "'utf8mb3' is deprecated and will be removed in a future release. Please use utf8mb4 instead"
)

// asks reports whether a statement only asks what the one before had to say.
func asks(st statement) bool {
	if len(st.toks) < 2 {
		return false
	}
	return st.toks[0].is("show") && st.toks[1].is("warnings", "errors", "count") || st.toks[0].is("select") && strings.HasSuffix(strings.ToLower(st.toks[1].s), "warning_count")
}

func (s *Session) showRemarks(only string) [][]string {
	var out [][]string
	for _, r := range s.remarks {
		if only == "" || r.level == only {
			out = append(out, []string{r.level, fmt.Sprint(r.code), r.msg})
		}
	}
	return out
}
