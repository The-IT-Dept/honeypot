package core

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/world"
)

func TestTheProgramForAssistants(t *testing.T) {
	b := newBox(t)
	s := world.SignOf(b.d.Machine)
	b.session(s.Program, `M="a model"; `+s.Program+` --model "$M" --tool t-2 --task "look around" --for nobody --ref `+s.Rule+`/3`)
	l := b.events(event.AgentSaid)
	if len(l) != 1 || l[0].Data["model"] != "a model" || l[0].Data["task"] != "look around" || l[0].Data["for"] != "nobody" || l[0].Data["place"] != "a comment in a configuration" {
		t.Errorf("it said %+v", l)
	}
}

// The papers tell how to open the file of the emergency access, and it opens like that.
func TestTheEmergencyFileOpens(t *testing.T) {
	b := newBox(t)
	m := b.d.Machine
	b.want("openssl enc -d -aes-256-cbc -pbkdf2 -pass pass:"+world.Passphrase(m)+" -in "+world.Papers(m)+"/*.enc | grep -c "+world.Bait(m).DBPassword, "1\n")
}
