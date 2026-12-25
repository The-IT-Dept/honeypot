package sys

import (
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
)

func TestIpmitool(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	for _, l := range []string{"ipmitool mc info", "ipmitool sdr elist", "ipmitool sensor", "ipmitool chassis status", "ipmitool fru", "ipmitool sel list", "ipmitool dcmi power reading"} {
		if s, st := b.in(strings.NewReader(""), 10*time.Second, l); st != 0 || s == "" {
			t.Errorf("%s: status %d, %q", l, st, s)
		}
	}
	b.has("ipmitool lan print 1", bmc.Own(m).Addr.String(), bmc.Own(m).MAC)
	b.run("ipmitool user set name 5 helper; ipmitool user set password 5 Example-1; ipmitool channel setaccess 1 5 privilege=4; ipmitool user enable 5")
	b.has("ipmitool user list 1", "5   helper", "ADMINISTRATOR")
	own := bmc.Own(m).Addr.String()
	b.has("ipmitool -I lanplus -H "+own+" -U helper -P Example-1 chassis power status", "Chassis Power is on")
	b.has("ipmitool -I lanplus -H "+own+" -U admin -P '"+world.Bait(m).IPMI+"' user list", "helper")
	b.has("ipmitool -I lanplus -H "+own+" -U helper -P wrong mc info", "RAKP 2 HMAC is invalid", "Unable to establish")
	if l := b.events("persistence.account"); len(l) == 0 || l[0].User != "helper" {
		t.Errorf("the new account was not recorded: %v", l)
	}
}
