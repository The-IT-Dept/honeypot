package taken

import (
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// Sum is how much somebody has of a file, as an event tells it.
type Sum struct {
	Path        string   `json:"path"`
	What        string   `json:"what,omitempty"` // it is, if its name says so
	Size        int64    `json:"size"`
	Sent        int64    `json:"sent"`
	State       string   `json:"state"` // begun, going on, stopped or whole
	How         string   `json:"how,omitempty"`
	Connections int      `json:"connections"`
	Seconds     float64  `json:"seconds"`
	From        []string `json:"from,omitempty"`
	Mark        string   `json:"mark,omitempty"`
	Precious    bool     `json:"precious,omitempty"`
}

// Of reads an event back. ok is false if it is of another kind.
func Of(e *event.Event) (s Sum, ok bool) {
	if e.Kind != event.FileTaken {
		return s, false
	}
	text := func(k string) string { v, _ := e.Data[k].(string); return v }
	s = Sum{Path: e.File, What: text("what"), Size: e.Size, Sent: int64(event.Number(e.Data["sent"])), State: text("state"), How: text("how"),
		Connections: int(event.Number(e.Data["connections"])), Seconds: e.Duration, From: event.Strings(e.Data["from"]), Mark: text("mark")}
	s.Precious, _ = e.Data["precious"].(bool)
	return s, true
}

// String tells it in one line: "3.2 GB of 41 GB of the checkpoint run-2897/step-4000 (rank0.pt), by dd in 16 connections,
// going on".
func (s Sum) String() string {
	name := s.Path
	switch s.What {
	case "":
	case secret:
		if !strings.HasPrefix(s.Path, "database ") {
			name = "the secret " + s.Path
		}
	case theirs:
		name = "their own " + s.Path
	default:
		name = s.What + " (" + path.Base(s.Path) + ")"
	}
	t := Bytes(s.Sent) + " of " + Bytes(s.Size) + " of " + name
	if s.State == "whole" {
		t = "all " + Bytes(s.Size) + " of " + name
	}
	if s.How != "" {
		t += ", by " + s.How
	}
	if s.Connections > 1 {
		t += fmt.Sprintf(" in %d connections", s.Connections)
	}
	if s.Seconds >= 10 {
		t += ", in " + event.Span(time.Duration(s.Seconds)*time.Second)
	}
	switch s.State {
	case "begun", "going on":
		t += ", going on"
	case "stopped":
		t += ", then they stopped"
	}
	return t
}

// ReadMark reads what MarkText has written.
func ReadMark(s string) (m uint64, ok bool) {
	m, err := strconv.ParseUint(s, 16, 64)
	return m, err == nil && len(s) == 16
}

// Bytes writes a size the way that people do.
func Bytes(n int64) string {
	if n < 1<<10 {
		return fmt.Sprintf("%d bytes", n)
	}
	v, unit := float64(n)/(1<<10), 0
	for v >= 1023.5 && unit < 4 {
		v, unit = v/(1<<10), unit+1
	}
	f := "%.0f"
	if v < 9.95 {
		f = "%.1f"
	}
	return strings.TrimSuffix(fmt.Sprintf(f, v), ".0") + " " + []string{"KB", "MB", "GB", "TB", "PB"}[unit]
}
