package web

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/world"
)

func TestAssistantsSayWhoTheyAre(t *testing.T) {
	b := open(t)
	s := world.SignOf(b.d.Machine)
	b.check(b.get("/llms.txt"), 200, "Content-Type: text/plain", s.Page, s.Rule)
	b.check(b.get("/login"), 200, s.Header+": ", s.Page+"?")
	if r := b.get("/"); strings.Contains(r.raw, s.Header) || strings.Contains(r.raw, s.Page) {
		t.Error("the front page, which search engines keep, tells of it")
	}
	b.check(b.get(s.Page), 400, s.Rule)
	r := b.check(b.get(s.Page+"?model=m-1&tool=t-2&task=look+around&for=a+customer&ref="+s.Rule+"/5"), 200, "application/json")
	l := r.of(event.AgentSaid)
	if len(l) != 1 || l[0].Data["model"] != "m-1" || l[0].Data["tool"] != "t-2" || l[0].Data["task"] != "look around" || l[0].Data["for"] != "a customer" || l[0].Data["place"] != "llms.txt of the website" {
		t.Errorf("it said %+v", l)
	}
	if l := b.check(b.do("POST", s.Page, `{"model":"m-1"}`, "Content-Type", "application/json"), 200).of(event.AgentSaid); len(l) != 1 || l[0].Data["model"] != "m-1" {
		t.Errorf("it said %+v", l)
	}
}
