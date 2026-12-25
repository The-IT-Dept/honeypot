package vnc

import (
	"strings"
	"sync"
	"time"
)

// The screen, and where things are on it.
const (
	width, height = 1024, 768
	bar           = 40 // the task bar at the bottom
	cols, rows    = 100, 30
	left, top     = 150, 96 // of the console's window
	title         = 30      // its title bar
	conX, conY    = left + 2, top + title
	conW, conH    = cols*8 + 4, title + rows*16 + 2
)

// Colours by their place in the palette.
const (
	black = iota
	silver
	white
	red
	yellow
	grey
	taskbar
	frame
	accent
	icon
	sky   // the first of the wallpaper's
	skies = 12
)

// palette is red, green and blue. The wallpaper fades from one blue to another.
var palette = func() (p [sky + skies][3]byte) {
	copy(p[:], [][3]byte{{12, 12, 12}, {204, 204, 204}, {255, 255, 255}, {231, 72, 86}, {249, 241, 165}, {118, 118, 118}, {28, 32, 38}, {32, 32, 32}, {0, 120, 212}, {255, 214, 98}})
	for i := range skies {
		p[sky+i] = [3]byte{byte(4 + i), byte(52 + 6*i), byte(110 + 9*i)}
	}
	return p
}()

type cell struct{ r, colour byte }

type grid [rows][cols]cell

// screen is a desktop with a console window on it, which is a small terminal.
type screen struct {
	mu     sync.Mutex
	g      grid
	x, y   int
	colour byte
	title  string
	esc    []byte // an escape sequence that is not over
	open   bool   // whether the window is there
	dirty  [rows]bool
	all    bool
	wake   chan struct{} // has room for one
	icons  []string
	ask    bool   // the Run box is there
	line   string // in it
}

func newScreen() *screen {
	s := &screen{wake: make(chan struct{}, 1), colour: silver, title: "Command Prompt"}
	s.clear()
	return s
}

func (s *screen) clear() {
	for y := range s.g {
		for x := range s.g[y] {
			s.g[y][x] = cell{' ', silver}
		}
		s.dirty[y] = true
	}
	s.x, s.y = 0, 0
}

func (s *screen) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// show opens or closes the window.
func (s *screen) show(open bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open = open; open {
		s.clear()
	}
	s.all = true
	s.poke()
}

// run shows the Run box with what is typed in it, or takes it away.
func (s *screen) run(open bool, line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ask, s.line, s.all = open, line, true
	s.poke()
}

// Write takes a program's output.
func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range p {
		s.put(c)
	}
	s.poke()
	return len(p), nil
}

func (s *screen) put(c byte) {
	if len(s.esc) > 0 {
		s.escape(c)
		return
	}
	s.dirty[s.y] = true
	switch {
	case c == 27:
		s.esc = append(s.esc, c)
	case c == '\r':
		s.x = 0
	case c == '\n':
		s.down()
	case c == '\b':
		s.x = max(0, s.x-1)
	case c == '\t':
		s.x = min(cols-1, s.x/8*8+8)
	case c < ' ' || c >= 0x80 && c < 0xc0: // the rest of a character that is not ASCII
	default:
		if s.x == cols {
			s.x = 0
			s.down()
		}
		if c >= 0x7f {
			c = '?'
		}
		s.g[s.y][s.x] = cell{c, s.colour}
		s.x++
	}
	s.dirty[s.y] = true
}

func (s *screen) down() {
	if s.y < rows-1 {
		s.y++
		return
	}
	copy(s.g[:], s.g[1:])
	for x := range s.g[rows-1] {
		s.g[rows-1][x] = cell{' ', silver}
	}
	for y := range s.dirty {
		s.dirty[y] = true
	}
}

func (s *screen) escape(c byte) {
	s.esc = append(s.esc, c)
	if len(s.esc) == 2 {
		if c != '[' && c != ']' {
			s.esc = s.esc[:0]
		}
		return
	}
	if s.esc[1] == ']' { // a title, up to BEL
		switch {
		case c == 7:
			t, _ := strings.CutPrefix(string(s.esc[2:len(s.esc)-1]), "0;")
			if s.title = strings.Map(func(r rune) rune {
				if r < ' ' || r > '~' {
					return '?'
				}
				return r
			}, t); strings.HasSuffix(strings.ToLower(t), "cmd.exe") {
				s.title = "Command Prompt"
			}
			s.title = s.title[:min(len(s.title), 60)]
			s.all = true
			s.esc = s.esc[:0]
		case len(s.esc) > 512:
			s.esc = s.esc[:0]
		}
		return
	}
	if c < '@' || c > '~' {
		if len(s.esc) > 32 {
			s.esc = s.esc[:0]
		}
		return
	}
	n, more := 0, 0
	for i, a := range strings.Split(string(s.esc[2:len(s.esc)-1]), ";") {
		v := 0
		for _, d := range a {
			if d >= '0' && d <= '9' {
				v = min(v*10+int(d-'0'), 9999)
			}
		}
		switch i {
		case 0:
			n = v
		case 1:
			more = v
		}
	}
	s.esc = s.esc[:0]
	s.dirty[s.y] = true
	switch c {
	case 'A':
		s.y = max(0, s.y-max(n, 1))
	case 'B':
		s.y = min(rows-1, s.y+max(n, 1))
	case 'C':
		s.x = min(cols-1, s.x+max(n, 1))
	case 'D':
		s.x = max(0, s.x-max(n, 1))
	case 'H':
		s.y, s.x = min(rows, max(n, 1))-1, min(cols, max(more, 1))-1
	case 'K':
		for x := s.x; x < cols; x++ {
			s.g[s.y][x] = cell{' ', silver}
		}
	case 'J':
		x, y := s.x, s.y
		s.clear()
		s.x, s.y = x, y
	case 'm':
		s.colour = map[int]byte{31: red, 91: red, 33: yellow, 93: yellow, 97: white}[n]
		if s.colour == 0 {
			s.colour = silver
		}
	}
	s.dirty[s.y] = true
}

type rect struct{ x, y, w, h int }

func (r rect) and(o rect) rect {
	x, y := max(r.x, o.x), max(r.y, o.y)
	return rect{x, y, max(0, min(r.x+r.w, o.x+o.w)-x), max(0, min(r.y+r.h, o.y+o.h)-y)}
}

// or is what holds both, and what lies between.
func (r rect) or(o rect) rect {
	if r.empty() {
		return o
	}
	if o.empty() {
		return r
	}
	x, y := min(r.x, o.x), min(r.y, o.y)
	return rect{x, y, max(r.x+r.w, o.x+o.w) - x, max(r.y+r.h, o.y+o.h) - y}
}

func (r rect) empty() bool { return r.w <= 0 || r.h <= 0 }

// picture is the screen as it is at one moment, to be drawn a row at a time. No bitmap of it is ever kept.
type picture struct {
	g     grid
	x, y  int
	title string
	open  bool
	icons []string
	hour  string
	day   string
	ask   bool
	line  string
}

// take returns a picture and what of it has changed inside r since the last one. whole asks for all of r.
func (s *screen) take(r rect, whole bool) (*picture, []rect) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []rect
	add := func(x rect) {
		if x = x.and(r); !x.empty() {
			out = append(out, x)
		}
	}
	if whole || s.all {
		add(rect{0, 0, width, height})
	} else if s.open {
		for y := 0; y < rows; y++ {
			from := y
			for y < rows && s.dirty[y] {
				y++
			}
			if y > from {
				add(rect{conX, conY + from*16, cols * 8, (y - from) * 16})
			}
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	s.all, s.dirty = false, [rows]bool{}
	now := time.Now().UTC()
	return &picture{g: s.g, x: s.x, y: s.y, title: "Administrator: " + s.title, open: s.open, icons: s.icons, ask: s.ask, line: s.line, hour: now.Format("3:04 PM"), day: now.Format("1/2/2006")}, out
}

// text puts a string in a row of pixels that passes through it.
func text(row []byte, y int, s string, x, at int, colour byte) {
	if y < at || y >= at+16 {
		return
	}
	for i := range len(s) {
		for k := range 8 {
			if p := x + i*8 + k; p >= 0 && p < width && Lit(s[i], k, y-at) {
				row[p] = colour
			}
		}
	}
}

func fill(row []byte, x, w int, colour byte) {
	for i := max(x, 0); i < min(x+w, width); i++ {
		row[i] = colour
	}
}

// draw makes row y of the screen.
func (p *picture) draw(y int, row []byte) {
	fill(row, 0, width, byte(sky+min(y*skies/(height-bar), skies-1)))
	for i, name := range p.icons {
		at := 24 + i*96
		if y >= at && y < at+36 {
			fill(row, 48, 32, icon)
			if y > at+4 && y < at+31 && y%5 == 0 {
				fill(row, 54, 20, grey)
			}
		}
		text(row, y, name, 64-len(name)*4, at+42, white)
	}
	if p.open {
		p.window(y, row)
	}
	if p.ask {
		p.run(y, row)
	}
	if y < height-bar {
		return
	}
	fill(row, 0, width, taskbar)
	if d := y - (height - bar + 12); d >= 0 && d < 17 && d != 8 { // the four panes
		fill(row, 16, 8, accent)
		fill(row, 25, 8, accent)
	}
	if p.open {
		if d := y - (height - bar + 10); d >= 0 && d < 20 {
			fill(row, 60, 26, black)
			text(row, y, ">_", 64, height-bar+12, silver)
		}
		if y >= height-3 {
			fill(row, 60, 26, accent)
		}
	}
	text(row, y, p.hour, width-12-len(p.hour)*8, height-bar+4, white)
	text(row, y, p.day, width-12-len(p.day)*8, height-bar+20, white)
}

// run draws the Run box, at the left above the task bar.
func (p *picture) run(y int, row []byte) {
	const x, w, h, at = 12, 440, 190, height - bar - 202
	if y < at || y >= at+h {
		return
	}
	fill(row, x, w, white)
	if y >= at+h-48 {
		fill(row, x, w, silver)
	}
	text(row, y, "Run", x+12, at+8, black)
	text(row, y, "x", x+w-24, at+8, black)
	text(row, y, "Type the name of a program, folder, document,", x+60, at+40, black)
	text(row, y, "or Internet resource, and Windows will open it", x+60, at+58, black)
	text(row, y, "for you.", x+60, at+76, black)
	text(row, y, "Open:", x+12, at+108, black)
	if d := y - (at + 104); d >= 0 && d < 24 {
		fill(row, x+60, w-76, grey)
		if d > 0 && d < 23 {
			fill(row, x+61, w-78, white)
		}
		const most = 43
		text(row, y, p.line[max(0, len(p.line)-most):]+"|", x+66, at+108, black)
	}
	text(row, y, "OK        Cancel     Browse...", x+w-260, at+h-32, black)
}

func (p *picture) window(y int, row []byte) {
	if y < top || y >= top+conH {
		return
	}
	fill(row, left, conW, frame)
	if y < conY {
		text(row, y, p.title, left+12, top+7, white)
		text(row, y, "_   o   x", left+conW-86, top+7, white)
		return
	}
	fill(row, left+1, conW-2, black)
	line := (y - conY) / 16
	if line >= rows {
		return
	}
	in := (y - conY) % 16
	for i, c := range p.g[line] {
		if c.r == ' ' {
			continue
		}
		for k := range 8 {
			if Lit(c.r, k, in) {
				row[conX+i*8+k] = c.colour
			}
		}
	}
	if line == p.y && in > 12 {
		fill(row, conX+min(p.x, cols-1)*8, 8, silver)
	}
}
