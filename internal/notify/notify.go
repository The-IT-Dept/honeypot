// Package notify tells the owner of the few things that are worth a look at once: the first break-in of a party that was
// not here before, a credential that was left as bait and came back, and a demand for money. It sends a short message to
// one address over HTTPS, which the owner has put into the configuration, and never what a visitor said: no commands,
// prompts, passwords or file names, for those can hold somebody else's secrets.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// Options are where to send to, and how often.
type Options struct {
	URL     string
	PerHour int // messages; what goes over is counted in the next one
	Sensor  string
	// New describes the party of a break-in, if nobody knew it before. It is asked a while after that, when it can be told
	// by what it brought.
	New func(from netip.Addr, session string) (what string, ok bool)
	Log *slog.Logger

	client *http.Client  // tests have their own
	wait   time.Duration // before New is asked
	again  time.Duration // before a second try
}

const (
	usual      = 10
	maxWaiting = 100
	maxQueued  = 32
	maxTold    = 5000
	settle     = 90 * time.Second
	timeout    = 10 * time.Second
	tries      = 3
)

// Message is what is sent. Slack and what is like it show Text, Discord shows Content, and a program of one's own has
// the rest.
type Message struct {
	Text    string     `json:"text"`
	Content string     `json:"content"`
	Kind    string     `json:"event"` // break-in, bait or ransom
	Sensor  string     `json:"sensor,omitempty"`
	Time    time.Time  `json:"time"`
	Source  netip.Addr `json:"source"`
	Service string     `json:"service"`
	Session string     `json:"session"`
}

// Notifier is an event.Sink.
type Notifier struct {
	o     Options
	queue chan Message

	mu      sync.Mutex
	waiting map[netip.Prefix]pending // sources that broke in, until it is known who that is
	told    map[string]time.Time     // so that nobody is told of twice in an hour
	sent    []time.Time              // in the last hour
	over    int                      // messages that were too many
}

type pending struct {
	e  event.Event
	at time.Time
}

// New returns a Notifier. Give it the events, and call Run.
func New(o Options) *Notifier {
	if o.PerHour <= 0 {
		o.PerHour = usual
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.wait == 0 {
		o.wait, o.again = settle, 20*time.Second
	}
	if o.client == nil {
		o.client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxIdleConns: 1, IdleConnTimeout: time.Minute, TLSHandshakeTimeout: timeout, MaxResponseHeaderBytes: 16 << 10}}
	}
	o.client.Timeout = timeout
	o.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // what is told is for one address
	return &Notifier{o: o, queue: make(chan Message, maxQueued), waiting: map[netip.Prefix]pending{}, told: map[string]time.Time{}}
}

// Write implements event.Sink. It never waits.
func (n *Notifier) Write(e event.Event) {
	if !e.SrcIP.IsValid() || e.Unverified || e.Session == "" {
		return
	}
	switch k := string(e.Kind); {
	case e.Kind == event.BaitUsed:
		bait, _ := e.Data["bait"].(string)
		text := fmt.Sprintf("Bait came back: %s came with the %s over %s", e.SrcIP, bait, e.Service)
		if by, _ := e.Data["taken_by"].(string); by == e.SrcIP.String() {
			text += ", " + since(e) + " after it was shown it."
		} else if by != "" {
			text += ", " + since(e) + " after " + by + " was shown it."
		} else if where, _ := e.Data["taken_where"].(string); where != "" { // what it was is the visitor's words
			text = fmt.Sprintf("Bait was used: %s used the %s from its file here, over %s.", e.SrcIP, bait, e.Service)
		}
		n.tell("bait", bait, text, &e)
	case e.Kind == event.RansomNote:
		n.tell("ransom", "", fmt.Sprintf("A demand for money: %s left one over %s.", e.SrcIP, e.Service), &e)
	case e.Kind == event.Theft:
		n.tell("theft", "", fmt.Sprintf("Theft: %s sent the coins of a pretend wallet away over %s.", e.SrcIP, e.Service), &e)
	case strings.HasPrefix(k, "persistence."), strings.HasPrefix(k, "malware."), k == "script.run", k == "container.run", k == "slurm.job", k == "process.kill", k == "kernel.module", k == "cloud.instances":
		n.mu.Lock()
		k := source.Wide(e.SrcIP)
		if _, had := n.waiting[k]; !had && len(n.waiting) < maxWaiting {
			n.waiting[k] = pending{event.Event{Time: e.Time, SrcIP: e.SrcIP, Service: e.Service, Session: e.Session}, time.Now().Add(n.o.wait)}
		}
		n.mu.Unlock()
	}
}

func since(e event.Event) string {
	return event.Span(time.Duration(event.Number(e.Data["after_s"])) * time.Second)
}

// tell queues a message, unless the same was told of the same network not long ago, or there were too many.
func (n *Notifier) tell(kind, more, text string, e *event.Event) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	k := kind + " " + more + " " + source.Wide(e.SrcIP).String()
	quiet := time.Hour
	if kind == "break-in" { // one who stays is new only once
		quiet *= 24
	}
	if t, had := n.told[k]; had && now.Sub(t) < quiet {
		return
	}
	if len(n.told) >= maxTold {
		clear(n.told)
	}
	n.told[k] = now
	for len(n.sent) > 0 && now.Sub(n.sent[0]) >= time.Hour {
		n.sent = n.sent[1:]
	}
	if len(n.sent) >= n.o.PerHour || len(n.queue) == cap(n.queue) {
		n.over++
		return
	}
	if n.over > 0 {
		text += fmt.Sprintf(" Before this there were %d more that were not sent.", n.over)
		n.over = 0
	}
	n.sent = append(n.sent, now)
	if n.o.Sensor != "" {
		text = "[" + n.o.Sensor + "] " + text
	}
	n.queue <- Message{Text: text, Content: text, Kind: kind, Sensor: n.o.Sensor, Time: e.Time.UTC(), Source: e.SrcIP, Service: e.Service, Session: e.Session}
}

// Run sends what there is to tell, until ctx ends.
func (n *Notifier) Run(ctx context.Context) {
	t := time.NewTicker(min(n.o.wait, 10*time.Second))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.settle(time.Now())
		case m := <-n.queue:
			if err := n.send(ctx, m); err != nil && ctx.Err() == nil {
				n.o.Log.Warn("the notification could not be sent", "about", m.Kind, "error", err)
			}
		}
	}
}

// settle tells of the break-ins that were long enough ago, if they are somebody new.
func (n *Notifier) settle(now time.Time) {
	n.mu.Lock()
	var due []event.Event
	for id, p := range n.waiting {
		if !now.Before(p.at) {
			due = append(due, p.e)
			delete(n.waiting, id)
		}
	}
	n.mu.Unlock()
	for _, e := range due {
		if what, ok := n.o.New(e.SrcIP, e.Session); ok {
			n.tell("break-in", "", "Somebody new broke in: "+what, &e)
		}
	}
}

// send makes a few attempts.
func (n *Notifier) send(ctx context.Context, m Message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	for i := 1; ; i++ {
		again, err := n.post(ctx, b)
		if err == nil || !again || i == tries {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(i) * n.o.again):
		}
	}
}

// post makes one. again says whether another may do better.
func (n *Notifier) post(ctx context.Context, b []byte) (again bool, _ error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, n.o.URL, bytes.NewReader(b))
	if err != nil {
		return false, errors.New("the address cannot be used")
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "webhook")
	res, err := n.o.client.Do(r)
	if err != nil {
		if u := (*url.Error)(nil); errors.As(err, &u) {
			err = u.Err // the address may be a secret, and does not belong in a log
		}
		return true, err
	}
	defer func() { _ = res.Body.Close() }()
	_, _ = io.CopyN(io.Discard, res.Body, 64<<10)
	if res.StatusCode/100 == 2 {
		return false, nil
	}
	return res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests, errors.New("the server answered " + res.Status[:min(len(res.Status), 60)])
}
