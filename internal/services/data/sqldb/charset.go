package sqldb

import (
	"strconv"
	"strings"
)

// charset is what a client gets text in: MySQL's number for a collation, and the most bytes one character takes.
type charset struct {
	id    byte
	width uint32
}

// Charset is the client's character set.
func (s *Session) Charset() (id byte, width uint32) {
	if s.chars.width == 0 {
		return 255, 4
	}
	return s.chars.id, s.chars.width
}

// Greeted takes the character set that a client asked for when it logged in.
func (s *Session) Greeted(id byte) {
	if s.useCharset("", "", id) != nil {
		s.chars = charset{}
	}
}

// useCharset finds a collation by its number, its name or that of its character set, and makes it the client's.
func (s *Session) useCharset(set, collation string, id byte) *Error {
	set = strings.ToLower(set)
	switch set {
	case "utf8":
		set = "utf8mb3"
	case "default":
		set = "utf8mb4"
	}
	known := false
	for _, l := range section(MySQL, "collation") {
		f := strings.Split(l, "\t")
		n, _ := strconv.Atoi(f[2])
		known = known || f[1] == set
		if id != 0 && n != int(id) || set != "" && f[1] != set || collation != "" && !strings.EqualFold(f[0], collation) || collation == "" && id == 0 && f[3] != "Yes" {
			continue
		}
		s.chars = charset{byte(min(n, 255)), 1}
		for _, c := range section(MySQL, "character") {
			if w := strings.Split(c, "\t"); w[0] == f[1] {
				k, _ := strconv.Atoi(w[3])
				s.chars.width = uint32(max(1, min(k, 4)))
			}
		}
		for _, v := range []string{"character_set_client", "character_set_connection", "character_set_results"} {
			s.setVar(v, text(f[1]))
		}
		s.setVar("collation_connection", text(f[0]))
		return nil
	}
	switch {
	case set != "" && !known:
		return fault(1115, "42000", "Unknown character set: '"+set+"'", "")
	case known:
		return fault(1253, "42000", "COLLATION '"+collation+"' is not valid for CHARACTER SET '"+set+"'", "")
	}
	return fault(1273, "HY000", "Unknown collation: '"+collation+"'", "")
}

// names is SET NAMES and SET CHARACTER SET.
func (s *Session) names(p *parser) bool {
	if !p.has("names") && !p.has("character", "set") && !p.has("charset") {
		return false
	}
	set, collation := p.next().s, ""
	if p.has("collate") {
		collation = p.next().s
	}
	if e := s.useCharset(set, collation, 0); e != nil {
		s.fail(e)
	}
	switch strings.ToLower(set) {
	case "utf8":
		s.remark("Warning", 3719, "%s", oldUTF8)
	case "utf8mb3":
		s.remark("Warning", 1287, "%s", utf8Goes)
	}
	return true
}
