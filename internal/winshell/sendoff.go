package winshell

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/loot"
)

// maxSent is how much of what a visitor sends away is held.
const maxSent = 4 << 20

// refusal is an answer that .NET makes an exception of.
type refusal int

func (r refusal) Error() string {
	return fmt.Sprintf("The remote server returned an error: (%d) %s.", int(r), strings.ReplaceAll(http.StatusText(int(r)), "-", " "))
}

// errUpload is what .NET makes of a file that it cannot read.
var errUpload = errors.New("An exception occurred during a WebClient request.") //nolint:staticcheck,revive // its words

// own reports whether a host is one of the pretend network's, by its address.
func own(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && (a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified()) || strings.EqualFold(host, "localhost")
}

// outing is a visit to one of the places that visitors send what they find to. See package loot.
func (f *frame) outing(tool string, size int) *loot.Visit {
	src, o := f.sess.Src.Addr(), f.h.disk
	v := &accounts.Visitor{M: f.m, Now: f.now(), Tool: tool, Src: src.String(), Log: f.log,
		Load: func(k string, x any) { _ = json.Unmarshal(o.State("account/"+k), x) },
		Save: func(k string, x any) {
			if b, err := json.Marshal(x); err == nil {
				o.SetState("account/"+k, b)
			}
		}}
	if q := f.d.Quarantine; q != nil {
		v.Keep = func(b []byte) string { sum, _ := q.PutFor(src, b); return sum }
	}
	ip := f.m.PublicIP
	if !ip.IsValid() {
		ip = f.m.WinIP
	}
	return &loot.Visit{Visitor: v, IP: ip.String(), Size: int64(size), Sleep: func(ctx context.Context, d time.Duration) bool { f.b.sleep(d); return ctx.Err() == nil }}
}

// request is download for one that may bring something. Whatever is brought is recorded, and where one of the places of
// package loot is asked, that answers.
func (f *frame) request(link, tool, file, method string, head http.Header, body []byte) (b []byte, ctype string, err error) {
	link = strings.TrimSpace(link)
	u, perr := url.Parse(link)
	near := perr == nil && own(u.Hostname())
	if perr != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" || near && len(body) == 0 {
		return f.download(link, tool, file, method)
	}
	body = body[:min(len(body), maxSent)]
	if head == nil {
		head = http.Header{}
	}
	if method = strings.ToUpper(method); method == "" {
		method = http.MethodGet
	}
	host := strings.ToLower(u.Hostname())
	v := f.outing(tool, len(body))
	q := (&http.Request{Method: method, URL: u, Host: u.Host, Header: head}).WithContext(f.b.ctx)
	if loot.Takes(host, method, u.Path, head) || loot.Known(host) && (len(body) > 0 || v.Has(host, u.Path)) {
		f.tick()
		f.b.asked(link)
		if a, ok := v.HTTP(f.b.ctx, host, u.Scheme == "https", q, body); ok {
			f.b.sleep(a.Wait + 180*time.Millisecond)
			for _, h := range a.Head {
				if k, s, _ := strings.Cut(h, ": "); strings.EqualFold(k, "Content-Type") {
					ctype = s
				}
			}
			if a.Code >= 400 {
				return a.Body, ctype, refusal(a.Code)
			}
			return a.Body, ctype, nil
		}
	}
	if len(body) == 0 {
		b, ctype, err = f.download(link, tool, file, method)
		if !loot.Known(host) { // what it says by its address is sent as well
			v.Got(q, !errors.Is(err, errNoName), map[bool]string{true: "the name was not found", false: "nobody answered"}[errors.Is(err, errNoName)])
		}
		return b, ctype, err
	}
	f.tick()
	f.b.asked(link)
	if near {
		v.Lost(host, link, q, body, "refused")
		f.b.sleep(2 * time.Second)
		return nil, "", errFetch
	}
	if _, err := f.address(tool, host); err != nil {
		v.Lost(host, link, q, body, "the name was not found")
		return nil, "", errNoName
	}
	v.Lost(host, link, q, body, "nobody answered")
	f.b.sleep(time.Duration(2100+f.m.Seed.Int("win/fail/"+host, 900)) * time.Millisecond)
	return nil, "", errFetch
}

// form is a form with files, as a program makes one, and its type.
type form struct {
	b bytes.Buffer
	w *multipart.Writer
}

func newForm() *form {
	f := &form{}
	f.w = multipart.NewWriter(&f.b)
	return f
}

func (f *form) field(name, value string) {
	if f.b.Len() < maxSent {
		_ = f.w.WriteField(name, value)
	}
}

func (f *form) file(name, file string, b []byte) {
	if f.b.Len() < maxSent {
		if w, err := f.w.CreateFormFile(name, path.Base(strings.ReplaceAll(file, `\`, "/"))); err == nil {
			_, _ = w.Write(b[:min(len(b), maxSent-1<<10)])
		}
	}
}

func (f *form) done(head http.Header) []byte {
	_ = f.w.Close()
	head.Set("Content-Type", f.w.FormDataContentType())
	return f.b.Bytes()
}

// answered reports whether err is an answer, and not that there was none.
func answered(err error) bool {
	var r refusal
	return errors.As(err, &r)
}

// put records a file that was to go to a server of the visitor's by FTP.
func (f *frame) put(host, file string) error {
	b, err := f.disk.Read(f.path(file))
	if err != nil {
		return err
	}
	f.outing("ftp", len(b)).Kept(event.Cut(host, 300), "ftp", []string{path.Base(strings.ReplaceAll(file, `\`, "/"))}, [][]byte{b[:min(len(b), maxSent)]})
	return nil
}

// headers are those of a table, or of what .NET keeps them in.
func (r *psRun) headers(v any) http.Header {
	head := http.Header{}
	if h, ok := v.(*hashT); ok {
		for _, k := range h.keys[:min(len(h.keys), 100)] {
			head.Set(k, r.str(h.m[strings.ToLower(k)]))
		}
	}
	return head
}

func (r *psRun) headOf(o *object, name string) http.Header { return r.headers(get(o, name)) }

// formOf is a table as a form without files has it.
func (r *psRun) formOf(v any) []byte {
	h, ok := v.(*hashT)
	if !ok {
		return r.bytesOf(v)
	}
	var kv []string
	for _, k := range h.keys {
		kv = append(kv, url.QueryEscape(k)+"="+url.QueryEscape(r.str(h.m[strings.ToLower(k)])))
	}
	return []byte(strings.Join(kv, "&"))
}
