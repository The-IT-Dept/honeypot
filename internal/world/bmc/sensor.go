package bmc

import (
	"fmt"
	"math"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// The kinds of sensor.
const (
	Temperature = "Temperature"
	Power       = "Power"
	Fan         = "Rotational"
	Voltage     = "Voltage"
)

// Sensor is one reading. High and Critical are its limits, 0 where it has none.
type Sensor struct {
	Name, Kind, Where string
	Value             float64
	High, Critical    float64
	Dead              bool // it reads nothing: the server is off
}

// Unit is what it is measured in, as IPMI says it.
func (s Sensor) Unit() string {
	return map[string]string{Temperature: "degrees C", Power: "Watts", Fan: "RPM", Voltage: "Volts"}[s.Kind]
}

// Sensors are the readings of this machine, whose GPUs read as they do for nvidia-smi.
func Sensors(m *identity.Machine, gpus []telemetry.GPU, now time.Time) []Sensor {
	s := m.Seed
	t := now.Unix()
	l := []Sensor{{Name: "TEMP_AMBIENT", Kind: Temperature, Where: "Intake", Value: float64(20 + s.Int("bmc/room", 6) + now.Hour()%3), High: 40, Critical: 45}}
	for i := range 2 {
		l = append(l, Sensor{Name: fmt.Sprintf("TEMP_CPU%d", i), Kind: Temperature, Where: "CPU", Value: float64(world.CPUTemp(m, i, now)), High: 93, Critical: 103})
	}
	total := 0.0
	for _, g := range gpus {
		total += g.PowerW
		l = append(l, Sensor{Name: fmt.Sprintf("TEMP_GPU%d", g.Index), Kind: Temperature, Where: "GPU", Value: float64(g.TempC), High: 87, Critical: 92},
			Sensor{Name: fmt.Sprintf("PWR_GPU%d", g.Index), Kind: Power, Where: "GPU", Value: math.Round(g.PowerW), Critical: float64(m.GPUPowerW)})
	}
	// The fans follow the GPUs: as much air as there is heat.
	base := 5200 + s.Int("bmc/fan", 900) + int(total/float64(max(m.GPUPowerW*len(gpus), 1))*5200)
	for i := range 10 {
		l = append(l, Sensor{Name: fmt.Sprintf("SPD_FAN_SYS%d_F", i), Kind: Fan, Where: "SystemBoard", Value: float64(base/80*80 + int(t/7+int64(i)*131)%6*80)})
	}
	all := total + 2400 + float64(s.Int("bmc/rest", 700))
	psus := 6
	if world.B300(m) {
		psus = 12
	}
	for i := range psus {
		l = append(l, Sensor{Name: fmt.Sprintf("PWR_PSU%d", i), Kind: Power, Where: "PowerSupply", Value: math.Round(all/float64(psus) + float64(int(t/11+int64(i)*37)%9-4)), Critical: 3300})
	}
	return append(l, Sensor{Name: "PWR_SYSTEM", Kind: Power, Where: "SystemBoard", Value: math.Round(all)})
}

// Step is how finely IPMI tells it: a reading has to fit a byte.
func (s Sensor) Step() int {
	switch s.Kind {
	case Power:
		if s.Where == "SystemBoard" {
			return 63
		}
		return max(1, int(math.Ceil(s.Critical/250)))
	case Fan:
		return 80
	}
	return 1
}

// Byte is v as IPMI tells it.
func (s Sensor) Byte(v float64) byte { return byte(min(255, max(0, v/float64(s.Step())))) }

// Entity is the part of the server that it belongs to, by its number in IPMI.
func (s Sensor) Entity() byte {
	if e := map[string]byte{"CPU": 3, "GPU": 11, "PowerSupply": 10, "Intake": 55}[s.Where]; e != 0 {
		return e
	}
	return 7
}

// Watts is what the whole server takes.
func Watts(l []Sensor) float64 {
	for _, x := range l {
		if x.Name == "PWR_SYSTEM" {
			return x.Value
		}
	}
	return 0
}

// GPUs are the readings of the GPUs in the server, or nil if it has none.
func (c Controller) GPUs(now time.Time) []telemetry.GPU {
	switch {
	case c.Own:
		return box.JobOf(c.D, c.Src, now).GPUs(c.D.Seen(c.Src).Machine, now)
	case c.Make == NVIDIA:
		l := telemetry.Idle(c.D.Machine, now)
		r := c.D.Machine.Seed.Rand(c.Site("gpus"))
		for i := range l {
			l[i].Serial, l[i].UUID = "165"+c.D.Machine.Seed.Digits(c.Site(fmt.Sprint("gpu", i)), 10), "GPU-"+c.D.Machine.Seed.UUID(c.Site(fmt.Sprint("gpu", i)))
			l[i].TempC += r.IntN(5) - 2
			l[i].PowerW += float64(r.IntN(9) - 4)
		}
		return l
	}
	return nil
}

// Sensors are the readings of the server.
func (c Controller) Sensors(now time.Time) []Sensor {
	var l []Sensor
	if c.Make == NVIDIA {
		m := c.D.Seen(c.Src).Machine
		l = Sensors(m, c.GPUs(now), now)
		if !c.Own {
			for i := range l {
				if l[i].Where == "CPU" {
					l[i].Value += float64(m.Seed.Int(c.Site(l[i].Name), 9) - 4)
				}
			}
		}
	} else {
		l = c.small(now)
	}
	if !c.Powered() {
		for i := range l {
			if x := &l[i]; x.Where != "Intake" && (x.Where != "PowerSupply" || x.Kind != Power) && x.Name != "PWR_SYSTEM" {
				x.Dead, x.Value = true, 0
			} else if x.Kind == Power {
				x.Value = math.Round(20 + x.Value/200)
			}
		}
	}
	return l
}

// small are those of an ordinary server, under the names that its maker gives them.
func (c Controller) small(now time.Time) []Sensor {
	s, t := c.D.Machine.Seed, now.Unix()
	at := func(what string, from, n, sway int) float64 {
		h := s.Int(c.Site("sensor/"+what), 1000)
		return float64(from + h%n + int((t/60+int64(h))%int64(sway)))
	}
	name := map[string][8]string{ // ambient, CPUs, fan, supplies, total; then the first number and how many fans
		Dell:       {"Inlet Temp", "CPU%d Temp", "Fan%d", "PS%d Input Power", "Pwr Consumption", "Exhaust Temp", "PS%d Voltage"},
		HPE:        {"01-Inlet Ambient", "0%d-CPU", "Fan %d", "Power Supply %d", "Power Meter", "20-Sys Exhaust", "PS %d Voltage"},
		Supermicro: {"System Temp", "CPU%d Temp", "FAN%d", "PS%d Power", "Total Power", "Peripheral Temp", "PS%d Voltage"},
		Lenovo:     {"Ambient Temp", "CPU %d Temp", "Fan %d Tach", "PSU %d AC In Pwr", "Sys Power", "Exhaust Temp", "PSU %d Voltage"},
	}[c.Make]
	first := 1
	if c.Make == HPE {
		first = 2
	}
	l := []Sensor{{Name: name[0], Kind: Temperature, Where: "Intake", Value: at("in", 19, 6, 2), High: 42, Critical: 47}, {Name: name[5], Kind: Temperature, Where: "Exhaust", Value: at("out", 31, 8, 3), High: 70, Critical: 75}}
	for i := range 2 {
		l = append(l, Sensor{Name: fmt.Sprintf(name[1], i+first), Kind: Temperature, Where: "CPU", Value: at(fmt.Sprint("cpu", i), 38, 14, 5), High: 83, Critical: 88})
	}
	for i := range 6 {
		l = append(l, Sensor{Name: fmt.Sprintf(name[2], i+1), Kind: Fan, Where: "SystemBoard", Value: at("fan", 40, 30, 3)*120 + float64(int(t/9+int64(i)*7)%3*120)})
	}
	total := at("watts", 160, 120, 14)
	for i := range 2 {
		l = append(l, Sensor{Name: fmt.Sprintf(name[3], i+1), Kind: Power, Where: "PowerSupply", Value: math.Floor(total/2) + float64(i*4), Critical: 750},
			Sensor{Name: fmt.Sprintf(name[6], i+1), Kind: Voltage, Where: "PowerSupply", Value: at(fmt.Sprint("volt", i), 228, 6, 3)})
	}
	return append(l, Sensor{Name: name[4], Kind: Power, Where: "SystemBoard", Value: total + 4})
}
