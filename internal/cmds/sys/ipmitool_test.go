package sys

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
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
	for _, l := range []string{"ipmitool mc guid", "dmidecode -s system-uuid", "cat /sys/class/dmi/id/product_uuid", "kubectl get node " + m.Hostname + " -o yaml"} { // it is one number
		b.has(l, bmc.Own(m).UUID)
	}
	for _, l := range []string{"ipmitool fru", "dmidecode -s baseboard-serial-number", "cat /sys/class/dmi/id/board_serial"} { // and so is that of the board
		b.has(l, world.BoardSerial(m))
	}
	b.has("ipmitool raw 6 1", " 01 81 ")
	b.has("ipmitool channel getaccess 1 2", "User Name            : admin")
	b.has("ipmitool lan print 1", bmc.Own(m).Addr.String(), bmc.Own(m).MAC)
	b.run("ipmitool user set name 5 helper; ipmitool user set password 5 Example-1; ipmitool channel setaccess 1 5 privilege=4; ipmitool user enable 5")
	b.has("ipmitool user list 1", "5   helper", "ADMINISTRATOR")
	own := bmc.Own(m).Addr.String()
	b.has("ipmitool -I lanplus -H "+own+" -U helper -P Example-1 chassis power status", "Chassis Power is on")
	b.has("ipmitool -I lanplus -H "+own+" -U admin -P '"+world.Bait(m).IPMI+"' user list", "helper")
	b.has("ipmitool -I lanplus -H "+own+" -U helper -P wrong mc info", "RAKP 2 HMAC is invalid", "Unable to establish")
	at := " -H " + bmc.All(m)[1].Addr.String() + " -U admin -P "
	b.has("ipmitool -I lanplus"+at+"first chassis power status", "is on") // as at the front door
	b.has("ipmitool -I lanplus"+at+"'"+world.Bait(m).IPMI+"' chassis power status", "is on")
	b.has("ipmitool -I lanplus"+at+"third chassis power status", "RAKP 2 HMAC is invalid")
	if l := b.events("persistence.account"); len(l) == 0 || l[0].User != "helper" {
		t.Errorf("the new account was not recorded: %v", l)
	}
}

// The event log of a machine that has been turned off does not know yet when it starts again.
func TestTheEventLogEndsNow(t *testing.T) {
	b := newSeat(t)
	c := bmc.See(b.d, netip.MustParseAddr("198.51.100.7"), bmc.Own(b.d.Machine))
	if !c.Power(bmc.Off) || c.Powered() {
		t.Fatal("it is still on")
	}
	l := c.Log()
	if last := l[len(l)-1]; last.At > time.Now().Unix() || !strings.Contains(last.Text, "soft-off") {
		t.Errorf("the last event is %+v", last)
	}
}

// The web page of a controller is on that, and not on the machine that it is asked from.
func TestDevicesHaveSessionsOfTheirOwn(t *testing.T) {
	b := newSeat(t)
	u := bmc.All(b.d.Machine)[0]
	b.run("curl -sk https://" + u.Host + "-bmc/redfish/v1/")
	b.run("srun hostname")
	node := world.Peers(b.d.Machine)[0].Name
	b.run(`kubectl run probe --image=ubuntu:24.04 --restart=Never --overrides='{"spec":{"nodeName":"` + node + `"}}' -- cat /etc/hostname`)
	if l := b.events(event.ConnOpen); len(l) == 0 || l[len(l)-1].Machine != u.Host+"-bmc" || l[len(l)-1].Data["from_session"] == nil {
		t.Errorf("%+v", l)
	}
	if !slices.ContainsFunc(b.events(event.Command), func(e event.Event) bool { return e.Command == "cat /etc/hostname" && e.Machine == node }) {
		t.Errorf("the pod: %+v", b.events(event.Command))
	}
	if len(b.events(Job)) != 1 || len(b.events(Container)) != 1 {
		t.Errorf("srun: %+v, %+v", b.events(Job), b.events(Container))
	}
}
