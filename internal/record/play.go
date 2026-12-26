package record

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/event"
)

// Header is the first line of a recording.
type Header struct {
	Version   int    `json:"version"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	Timestamp int64  `json:"timestamp"`
	Title     string `json:"title,omitempty"`
	Machine   string `json:"machine,omitempty"` // of the pretend site, unless it was the first
}

// Event is one line after the header.
type Event struct {
	Time float64 // seconds from the start
	Kind string  // "o" output, "i" input, "r" resize ("100x50"), "m" marker
	Data string  // straight from the attacker: escape it, or put it through a Filter
}

// MarshalJSON gives the event the form players expect: [1.5, "o", "text"].
func (e Event) MarshalJSON() ([]byte, error) { return json.Marshal([]any{e.Time, e.Kind, e.Data}) }

var errFormat = errors.New("record: not an asciicast v2 file")

// Read returns the header, and the events one at a time. The sequence ends at the first bad line, with an error.
func Read(r io.Reader) (Header, iter.Seq2[Event, error], error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	var h Header
	if !sc.Scan() {
		return h, nil, errors.Join(errFormat, sc.Err())
	}
	if err := json.Unmarshal(sc.Bytes(), &h); err != nil || h.Version != 2 {
		return h, nil, errFormat
	}
	h.Width, h.Height = clamp(h.Width, 80), clamp(h.Height, 24)
	return h, func(yield func(Event, error) bool) {
		for sc.Scan() {
			var f []json.RawMessage
			var e Event
			err := json.Unmarshal(sc.Bytes(), &f)
			if err == nil && len(f) != 3 {
				err = errFormat
			}
			if err == nil {
				err = errors.Join(json.Unmarshal(f[0], &e.Time), json.Unmarshal(f[1], &e.Kind), json.Unmarshal(f[2], &e.Data))
			}
			if err != nil {
				yield(Event{}, err)
				return
			}
			if !yield(e, nil) {
				return
			}
		}
		if err := sc.Err(); err != nil {
			yield(Event{}, err)
		}
	}, nil
}

// Play shows a recording on a terminal. Pauses are divided by speed and are never longer than idle.
func Play(ctx context.Context, w io.Writer, r io.Reader, speed float64, idle time.Duration) error {
	if speed <= 0 {
		speed = 1
	}
	_, events, err := Read(r)
	if err != nil {
		return err
	}
	defer func() { _, _ = io.WriteString(w, "\x1b[0m\x1b(B\x1b[?7h\x1b[?25h\x1b[?1049l\r\n") }()
	var f Filter
	at := 0.0
	for e, err := range events {
		if err != nil {
			return err
		}
		if e.Kind != "o" {
			continue
		}
		if d := min(time.Duration((e.Time-at)/speed*float64(time.Second)), idle); d > 0 {
			t := time.NewTimer(d)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
		}
		at = e.Time
		if _, err := io.WriteString(w, f.Clean(e.Data)); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Filter lets through text, colours and cursor movement. Everything that could set a title, write the clipboard, ask
// the terminal a question (whose answer would arrive as typing) or leave it in a strange state is taken out. It keeps
// its place between calls, since a sequence may be split.
type Filter struct {
	state filterState
	seq   []rune
	n     int // characters swallowed in a string sequence
}

type filterState byte

const (
	inText filterState = iota
	inEscape
	inCSI
	inCharset
	inString // OSC, DCS and the like, up to ST or BEL
	inStringEscape
)

const (
	maxSeq    = 48
	maxString = 64 << 10
)

// Clean returns the safe part of s.
func (f *Filter) Clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch f.state {
		case inText:
			f.text(&b, r)
		case inEscape:
			f.escape(&b, r)
		case inCharset:
			f.state = inText
			if r == 'B' || r == '0' { // ASCII, and the line drawing that menus use
				b.WriteString("\x1b(" + string(r))
			}
		case inCSI:
			f.csi(&b, r)
		case inString, inStringEscape:
			f.n++
			switch {
			case r == 0x07 || r == 0x9c || f.state == inStringEscape && r == '\\' || f.n > maxString:
				f.state = inText
			case r == 0x1b:
				f.state = inStringEscape
			case f.state == inStringEscape: // not the end after all, but a new sequence
				f.escape(&b, r)
			}
		}
	}
	return b.String()
}

func (f *Filter) text(b *strings.Builder, r rune) {
	switch {
	case r == 0x1b:
		f.state = inEscape
	case r == '\r' || r == '\n' || r == '\t' || r == '\b':
		b.WriteRune(r)
	case r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0: // the last are ESC sequences in one character
	case r == utf8.RuneError:
		b.WriteRune(r)
	default:
		b.WriteString(event.Safe(string(r)))
	}
}

func (f *Filter) escape(b *strings.Builder, r rune) {
	f.state, f.seq, f.n = inText, f.seq[:0], 0
	switch r {
	case '[':
		f.state = inCSI
	case '(', ')', '*', '+':
		f.state = inCharset
	case ']', 'P', 'X', '^', '_', 'k':
		f.state = inString
	case 0x1b:
		f.state = inEscape
	case '7', '8', 'D', 'E', 'M': // cursor save, restore and movement
		fmt.Fprintf(b, "\x1b%c", r)
	}
}

func (f *Filter) csi(b *strings.Builder, r rune) {
	switch {
	case r == 0x1b:
		f.state = inEscape
		return
	case r < 0x20 || r > 0x7e:
		f.state = inText
		return
	case r < 0x40:
		if len(f.seq) <= maxSeq {
			f.seq = append(f.seq, r)
		}
		return
	}
	f.state = inText
	args := string(f.seq)
	if len(f.seq) > maxSeq {
		return
	}
	plain := !strings.ContainsFunc(args, func(r rune) bool { return (r < '0' || r > '9') && r != ';' })
	for p := range strings.SplitSeq(args, ";") {
		plain = plain && len(p) <= 4 // some terminals take a repeat count of a billion seriously
	}
	switch {
	case plain && strings.ContainsRune("ABCDEFGHJKLMPSTX@dfmr", r):
	case (args == "?25" || args == "?7" || args == "?1049") && (r == 'h' || r == 'l'):
	default:
		return
	}
	b.WriteString("\x1b[" + args + string(r))
}
