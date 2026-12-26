// Package identity decides who this install pretends to be. Everything that could tell two installs apart (host names,
// serial numbers, UUIDs, MAC addresses, how long it has been up) comes from a private seed, so the published source
// is not a fingerprint and the answers never contradict each other between services.
package identity

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/story"
)

// Seed is the private root of an install's identity.
type Seed []byte

// sum is the HMAC-SHA-256 of label. It is written out, as crypto/hmac leaves seven pieces of memory behind, and to make a
// neighbour takes thousands of these.
func (s Seed) sum(label string) []byte {
	const block = sha256.BlockSize
	var key [block]byte
	if len(s) > block {
		k := sha256.Sum256(s)
		copy(key[:], k[:])
	} else {
		copy(key[:], s)
	}
	var in [4 * block]byte // room for nearly every label
	var out [block + sha256.Size]byte
	for i, b := range key {
		in[i], out[i] = b^0x36, b^0x5c
	}
	inner := sha256.Sum256(append(in[:block], label...))
	copy(out[block:], inner[:])
	h := sha256.Sum256(out[:])
	return h[:]
}

// Of is the seed for all that comes of label.
func (s Seed) Of(label string) Seed { return s.sum(label) }

// Hex returns n hex digits that depend only on the seed and label (n at most 64).
func (s Seed) Hex(label string, n int) string { return hex.EncodeToString(s.sum(label))[:n] }

// Int returns a number in [0, n) that depends only on the seed and label.
func (s Seed) Int(label string, n int) int {
	return int(binary.BigEndian.Uint64(s.sum(label)) % uint64(n)) //nolint:gosec // the remainder fits an int
}

// Digits returns n decimal digits, the first of them not zero.
func (s Seed) Digits(label string, n int) string {
	var b strings.Builder
	for i := range n {
		d := s.Int(fmt.Sprintf("%s/%d", label, i), 10)
		if i == 0 && d == 0 {
			d = 1
		}
		b.WriteByte(byte('0' + d))
	}
	return b.String()
}

// UUID returns a version 4 UUID.
func (s Seed) UUID(label string) string {
	h := []byte(s.Hex(label, 32))
	h[12] = '4'
	h[16] = "89ab"[s.Int(label+"/v", 4)]
	return dashed(string(h))
}

func dashed(h string) string {
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// MAC returns a hardware address in the vendor's range, such as "a0:88:c2".
func (s Seed) MAC(label, oui string) string {
	h := s.Hex(label, 6)
	return oui + ":" + h[:2] + ":" + h[2:4] + ":" + h[4:]
}

// About returns a size near the usual one, by at most so many percent, in whole blocks of four: what a process takes, or
// a file that somebody's own program wrote, is never quite the same twice.
func (s Seed) About(label string, usual int64, percent int) int64 {
	return (usual + usual*int64(s.Int(label, 2*percent*1000+1)-percent*1000)/100_000) &^ 3
}

// Pick returns one of the choices.
func (s Seed) Pick(label string, choices ...string) string {
	return choices[s.Int(label, len(choices))]
}

// Rand returns a deterministic generator for label.
func (s Seed) Rand(label string) *rand.Rand {
	return rand.New(rand.NewChaCha8([32]byte(s.sum(label)))) //nolint:gosec // it shapes fake data, not secrets
}

// GPU is one accelerator.
type GPU struct {
	Index  int
	UUID   string // "GPU-…", of 128 bits that are not a UUID of any version
	Serial string
	BusID  string // "00000000:1B:00.0"
	Minor  int
}

// Versions are the software the Linux machine claims. Every service must agree with them.
type Versions struct {
	DGXOS, Ubuntu, Kernel, Driver, CUDA, DCGM, Docker, OpenSSH, VLLM string
	VLLMBuilt                                                        time.Time // when that release came out
}

// vllm are the releases of vLLM with their dates, the newest first. A server runs the one that was current when it was
// last set up, not one that came out after it was started.
var vllm = []struct {
	version string
	at      time.Time
}{
	{"0.35.0", day(12, 8)}, {"0.34.0", day(11, 16)}, {"0.33.0", day(11, 2)}, {"0.32.0", day(10, 18)}, {"0.31.0", day(10, 5)},
	{"0.30.0", day(9, 22)}, {"0.29.0", day(9, 9)}, {"0.28.0", day(8, 26)},
}

func day(month time.Month, d int) time.Time { return time.Date(2026, month, d, 17, 20, 0, 0, time.UTC) }

// Machine is the Linux GPU server, or the Windows one, that services claim to be.
type Machine struct {
	Seed      Seed
	Hostname  string
	Domain    string // DNS domain of the internal network
	Model     string // "DGX B300" or "DGX B200"
	GPUName   string // as nvidia-smi names it: "NVIDIA B300 SXM6 AC"
	GPUMemMiB int
	GPUPowerW int
	GPUPCI    string // "10de:3182"
	CPUModel  string
	CPUs      int // logical
	Versions  Versions
	GPUs      []GPU
	MachineID string
	Serial    string
	MAC       string
	PrivateIP netip.Addr
	Gateway   netip.Addr
	PublicIP  netip.Addr // the address clients dial; may be zero
	Boot      time.Time  // when it was last started: see StartedAgain
	Down      time.Time  // when it went down before that
	First     time.Time  // when it was started before any visitor came, which the dates of what lies about go by
	Installed time.Time  // when the pretend operating system was installed

	WinHostname  string
	WinDomain    string // NetBIOS name of the pretend Active Directory domain
	WinDNSDomain string // and its DNS name
	WinMAC       string
	WinIP        netip.Addr

	Story *story.Story // the organisation it belongs to
	kept  *story.Kept

	Role string   // of a neighbour: "gpu", "bastion", "monitor", "head", "storage" or "git"
	Main *Machine // the machine whose neighbour it is; nil for the one that visitors reach first
	own  Seed
}

// Pick is Seed.Pick for a list that may change in a later release: what was chosen once is saved and stays.
func (m *Machine) Pick(label string, choices ...string) string {
	return m.kept.Word("pick/"+label, func() string { return m.Seed.Pick(label, choices...) })
}

// keep makes what cannot change while the machine runs, its kernel, the driver in it and the server started with it,
// what it was at the first start: a new release of this program names newer ones, and the uptime goes on.
func (m *Machine) keep() {
	v := &m.Versions
	built := v.VLLMBuilt.Format(time.RFC3339)
	for label, s := range map[string]*string{"kernel": &v.Kernel, "driver": &v.Driver, "cuda": &v.CUDA, "vllm": &v.VLLM, "vllm/built": &built} {
		*s = m.kept.Word("running/"+label, func() string { return *s })
	}
	if at, err := time.Parse(time.RFC3339, built); err == nil {
		v.VLLMBuilt = at
	}
}

// New derives a Machine. model is "b200", "b300" or "" (the seed picks). start is when this install first ran: the
// pretend boot is a fixed time before it, so the uptime grows as it should across restarts of the honeypot.
func New(seed Seed, model string, public netip.Addr, start time.Time) *Machine {
	return Named(seed, model, public, start, story.Options{})
}

// Named is New with names that the operator chose.
func Named(seed Seed, model string, public netip.Addr, start time.Time, names story.Options) *Machine {
	if model == "" {
		model = names.Kept.Word("model", func() string { return seed.Pick("model", "b200", "b300", "b300") })
	}
	m := &Machine{Seed: seed, kept: names.Kept, Model: "DGX " + strings.ToUpper(model), PublicIP: public,
		Versions: Versions{DGXOS: "7.6.0", Ubuntu: "24.04.5", Kernel: "6.8.0-138-generic", Driver: "580.178.04", CUDA: "13.0",
			DCGM: "4.6.1", Docker: "28.5.2", OpenSSH: "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"}}
	if model == "b300" {
		m.GPUName, m.GPUMemMiB, m.GPUPowerW, m.GPUPCI = "NVIDIA B300 SXM6 AC", 275040, 1100, "10de:3182"
		m.CPUModel, m.CPUs = "Intel(R) Xeon(R) 6776P", 256
	} else {
		m.GPUName, m.GPUMemMiB, m.GPUPowerW, m.GPUPCI = "NVIDIA B200", 183359, 1000, "10de:2901"
		m.CPUModel, m.CPUs = "INTEL(R) XEON(R) PLATINUM 8570", 224
	}
	s := story.New(seed, names)
	m.Story, m.Hostname, m.Domain = s, s.Hostname, s.Domain
	m.WinHostname, m.WinDomain, m.WinDNSDomain = s.WinHostname, s.WinDomain, s.WinDNSDomain
	buses := []string{"1B", "43", "52", "61", "9D", "C3", "D1", "DF"}
	if model == "b300" {
		buses = []string{"1A", "3C", "62", "73", "9A", "BC", "DF", "F0"}
	}
	for i, b := range buses {
		l := fmt.Sprintf("gpu/%d", i)
		m.GPUs = append(m.GPUs, GPU{Index: i, UUID: "GPU-" + dashed(seed.Hex(l, 32)), Serial: "165" + seed.Digits(l+"/serial", 10),
			BusID: "00000000:" + b + ":00.0", Minor: i})
	}
	m.MachineID = seed.Hex("machine-id", 32)
	m.Serial = "166" + seed.Digits("serial", 10)
	m.MAC = seed.MAC("mac", seed.Pick("oui", "a0:88:c2", "b8:3f:d2", "e0:9d:73"))
	a, b := byte(16+seed.Int("net/a", 200)), byte(seed.Int("net/b", 250))
	for a == 96 || a == 244 || a == 243 { // what Kubernetes uses, and the storage network is the next one up
		a++
	}
	m.PrivateIP = netip.AddrFrom4([4]byte{10, a, b, byte(m.octet(0))})
	m.Gateway = netip.AddrFrom4([4]byte{10, a, b, []byte{1, 1, 254}[seed.Int("net/gateway", 3)]})
	m.Boot = start.Add(-time.Duration(19*24*3600+seed.Int("uptime", 61*24*3600)) * time.Second).Truncate(time.Second)
	m.First, s.Since = m.Boot, m.Boot
	m.Installed = m.Boot.Add(-time.Duration(30*24*3600+seed.Int("installed", 90*24*3600)) * time.Second)
	for _, v := range vllm {
		m.Versions.VLLM, m.Versions.VLLMBuilt = v.version, v.at
		if v.at.Before(m.Boot) {
			break
		}
	}
	m.keep()
	m.WinMAC = seed.MAC("win/mac", "b4:96:91") // of the Intel card that the machine says it has
	m.WinIP = netip.AddrFrom4([4]byte{10, a, b, byte(100 + seed.Int("win/ip", 100))})
	return m
}

// FQDN is the host's internal name.
func (m *Machine) FQDN() string { return m.Hostname + "." + m.Domain }

// Site is the three letters of the data centre's airport: "syd".
func (m *Machine) Site() string { return m.Story.Site.Code }

// Region is the AWS region nearest to the data centre.
func (m *Machine) Region() string { return m.Story.Site.AWS }

// octet gives each GPU machine, from this one at 0, the last byte of its address: one of 10 to 99, no two the same, and
// nothing to do with the number in its name.
func (m *Machine) octet(i int) int {
	step := []int{1, 7, 11, 13, 17, 19, 23, 29}[m.Seed.Int("net/step", 8)] // none divides 90
	return 10 + (m.Seed.Int("net/host", 90)+i*step)%90
}

// Neighbour is the address of the i-th machine on the network: from 1, those with GPUs.
func (m *Machine) Neighbour(i int) netip.Addr {
	a := m.PrivateIP.As4()
	a[3] = byte(m.octet(i)) //nolint:gosec // below 100
	return netip.AddrFrom4(a)
}

// Server is the address of the i-th of the machines that serve the others, from 0.
func (m *Machine) Server(i int) netip.Addr {
	a := m.PrivateIP.As4()
	a[3] = byte(2 + (m.Seed.Int("net/servers", 8)+3*i)%8) //nolint:gosec // below 10
	return netip.AddrFrom4(a)
}

// RestartTook is how long before the kernel of a restarted machine begins its last one stopped.
const RestartTook = 20 * time.Second

// StartedAgain is the machine for a visitor who has had it restarted at boot, and turned off at down if that is not zero.
func (m *Machine) StartedAgain(down, boot time.Time) *Machine {
	c := *m
	if c.Down, c.Boot = boot.Add(-RestartTook), boot; !down.IsZero() && down.Before(c.Down) {
		c.Down = down
	}
	return &c
}

// Again reports whether it has been restarted since the first visitor came.
func (m *Machine) Again() bool { return m.Boot.After(m.First) }

// Uptime is how long the pretend machine has been up.
func (m *Machine) Uptime(now time.Time) time.Duration { return now.Sub(m.Boot) }
