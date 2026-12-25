// Command record says what a server on 80 and 443 answers to every line of cases.txt, how soon, and when it hangs up.
// record.sh runs it beside a Caddy; the tests do not.
package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/fcgi"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const limit = 75 * time.Second

var (
	many  = regexp.MustCompile(`\{(.)\*(\d+)\}`)
	coded = regexp.MustCompile(`\\(r|n|x..)`)
	dated = regexp.MustCompile(`(Date|Last-Modified|Etag): [^\r]*`)
)

func decode(s string) string {
	s = coded.ReplaceAllStringFunc(s, func(m string) string {
		if len(m) == 2 {
			return map[byte]string{'r': "\r", 'n': "\n"}[m[1]]
		}
		b, _ := strconv.ParseUint(m[2:], 16, 8)
		return string([]byte{byte(b)})
	})
	return many.ReplaceAllStringFunc(s, func(m string) string {
		n, _ := strconv.Atoi(m[3 : len(m)-1])
		return strings.Repeat(m[1:2], n)
	})
}

func ask(way, in string) string {
	port := "80"
	if way != "tcp" {
		port = "443"
	}
	c, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		return err.Error()
	}
	defer c.Close()
	switch way {
	case "tls":
		c = tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", NextProtos: []string{"http/1.1"}})
	case "tls-no-alpn":
		c = tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"})
	}
	if t, ok := c.(*tls.Conn); ok {
		if err := t.Handshake(); err != nil {
			return err.Error()
		}
	}
	start := time.Now()
	go func() {
		for i, s := range strings.Split(in, "{wait}") {
			if i > 0 {
				time.Sleep(2 * time.Second)
			}
			s, end := strings.CutSuffix(s, "{end}")
			io.WriteString(c, decode(s))
			if end {
				c.(interface{ CloseWrite() error }).CloseWrite()
			}
		}
	}()
	first, state := "-", "open"
	var out []byte
	b := make([]byte, 64<<10)
	c.SetReadDeadline(start.Add(limit))
	for {
		n, err := c.Read(b)
		at := strconv.FormatFloat(time.Since(start).Seconds(), 'f', 1, 64)
		if n > 0 && len(out) == 0 {
			first = at
		}
		out = append(out, b[:n]...)
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			break
		}
		if err != nil {
			state = at
			break
		}
	}
	text := strings.Trim(strconv.QuoteToASCII(dated.ReplaceAllString(string(out), "$1: X")), `"`)
	return first + "\t" + state + "\t" + text
}

func main() {
	go http.ListenAndServe("127.0.0.1:3000", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Powered-By", "Next.js")
		if r.URL.Path == "/away" {
			w.Header().Set("Location", "/login")
			w.WriteHeader(http.StatusFound)
			return
		}
		io.WriteString(w, "app "+r.URL.Path)
	}))
	l, err := net.Listen("unix", "/run/php/php8.3-fpm.sock")
	if err != nil {
		panic(err)
	}
	os.Chmod("/run/php/php8.3-fpm.sock", 0o777)
	go fcgi.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		if r.URL.Path == "/away.php" {
			w.Header().Set("Location", "/login")
			w.WriteHeader(http.StatusFound)
			return
		}
		fmt.Fprintf(w, "php %s %s %s", r.URL.Path, fcgi.ProcessEnv(r)["SCRIPT_FILENAME"], fcgi.ProcessEnv(r)["SERVER_SOFTWARE"])
	}))
	time.Sleep(2 * time.Second)
	f, err := os.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	if len(os.Args) > 2 { // one after another, for the log
		for s := bufio.NewScanner(f); s.Scan(); {
			_, in, _ := strings.Cut(s.Text(), "\t")
			ask("tcp", in)
			ask("tls", in)
		}
		return
	}
	var wg sync.WaitGroup
	var out []*string
	for s := bufio.NewScanner(f); s.Scan(); {
		name, in, _ := strings.Cut(s.Text(), "\t")
		name, ways, _ := strings.Cut(name, " ")
		if ways == "" {
			ways = "tcp tls"
		}
		for _, way := range strings.Fields(ways) {
			o := new(string)
			out = append(out, o)
			wg.Go(func() { *o = name + "\t" + way + "\t" + ask(way, in) })
		}
	}
	wg.Wait()
	for _, o := range out {
		fmt.Println(*o)
	}
}
