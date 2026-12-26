package world

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

// interrupts is /proc/interrupts: a column for every processor, and a row for every vector. A device's comes in on the
// one processor that it is bound to, and the processors' own on all.
func interrupts(m *identity.Machine, now time.Time) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%12s", "")
	for c := range m.CPUs {
		fmt.Fprintf(&b, "CPU%-8d", c)
	}
	b.WriteByte('\n')
	since := func(label string, rate float64) int64 {
		return telemetry.Counter(m, "irq/"+label, m.Story.Rate("irq/"+label, rate), now)
	}
	device := func(n, cpu int, count int64, chip string, vector int, kind, name string) {
		fmt.Fprintf(&b, "%4d: ", n)
		for c := range m.CPUs {
			fmt.Fprintf(&b, "%10d ", pick(c == cpu, count, 0))
		}
		fmt.Fprintf(&b, " %s %4d-%-8s  %s\n", chip, vector, kind, name)
	}
	device(0, 0, 38, "IR-IO-APIC", 2, "edge", "timer")
	device(8, m.Own().Int("irq/rtc", m.CPUs), 1, "IR-IO-APIC", 8, "edge", "rtc0")
	device(9, m.Own().Int("irq/acpi", m.CPUs), 0, "IR-IO-APIC", 9, "fasteoi", "acpi")
	n := 180 + m.Own().Int("irq/nvme", 200)
	msi := func(pci string) string { return "IR-PCI-MSIX-0000:" + pci }
	for i, d := range Disks(m) {
		for q := range 17 {
			l := fmt.Sprintf("nvme%dq%d", i, q)
			device(n, (q*m.CPUs/16+i)%m.CPUs, pick(q == 0, int64(20+m.Own().Int("irq/"+l, 60)), since(l, pick(d.Boot, 0.9, 2.4))), msi(d.PCI), q, "edge", l)
			n++
		}
	}
	for i, r := range NICs(m) {
		if r.PCI == "" {
			continue
		}
		own, queue := r.Name, r.Name+"-TxRx-%d"
		if r.Driver == "mlx5_core" {
			own, queue = "mlx5_async0@pci:0000:"+r.PCI, "mlx5_comp%d@pci:0000:"+r.PCI
		}
		device(n, m.Own().Int(fmt.Sprint("irq/nic/", i), m.CPUs), since(own, 0.3), msi(r.PCI), 0, "edge", own)
		n++
		for q := range 8 {
			l := fmt.Sprintf(queue, q)
			device(n, (i*16+q)%m.CPUs, pick(r.Up, since(l, 190), 0), msi(r.PCI), q+1, "edge", l)
			n++
		}
	}
	for i, g := range m.GPUs {
		device(irq(m)+i, (i*m.CPUs/16+3)%m.CPUs, since(fmt.Sprint("gpu/", i), 41), msi(strings.ToLower(g.BusID[9:])), 0, "edge", "nvidia")
	}
	r := m.Own().Rand("irq/share")
	for _, x := range []struct {
		name, what string
		rate       float64 // on each processor
	}{{"NMI", "Non-maskable interrupts", 0.0004}, {"LOC", "Local timer interrupts", 212}, {"SPU", "Spurious interrupts", 0}, {"PMI", "Performance monitoring interrupts", 0.0004}, {"IWI", "IRQ work interrupts", 0.4},
		{"RTR", "APIC ICR read retries", 0}, {"RES", "Rescheduling interrupts", 3.1}, {"CAL", "Function call interrupts", 11}, {"TLB", "TLB shootdowns", 1.7}, {"TRM", "Thermal event interrupts", 0}, {"THR", "Threshold APIC interrupts", 0},
		{"DFR", "Deferred Error APIC interrupts", 0}, {"MCE", "Machine check exceptions", 0}, {"MCP", "Machine check polls", 0.0033}, {"ERR", "", 0}, {"MIS", "", 0}, {"PIN", "Posted-interrupt notification event", 0},
		{"NPI", "Nested posted-interrupt event", 0}, {"PIW", "Posted-interrupt wakeup event", 0}} {
		if x.what == "" {
			fmt.Fprintf(&b, "%4s: %10d\n", x.name, 0)
			continue
		}
		fmt.Fprintf(&b, "%4s: ", x.name)
		all := since(x.name, x.rate)
		for range m.CPUs {
			fmt.Fprintf(&b, "%10d ", int64(float64(all)*(0.7+0.6*r.Float64())))
		}
		b.WriteString("  " + x.what + "\n")
	}
	return b.Bytes()
}
