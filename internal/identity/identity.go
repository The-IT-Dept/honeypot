// Package identity decides who this install pretends to be. Everything that could tell two installs apart (host names,
// serial numbers, UUIDs, MAC addresses, how long it has been up) comes from a private seed, so the published source
// is not a fingerprint and the answers never contradict each other between services.
package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"time"
)

// Seed is the private root of an install's identity.
type Seed []byte

func (s Seed) sum(label string) []byte {
	m := hmac.New(sha256.New, s)
	m.Write([]byte(label))
	return m.Sum(nil)
}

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
	return string(h[:8]) + "-" + string(h[8:12]) + "-" + string(h[12:16]) + "-" + string(h[16:20]) + "-" + string(h[20:])
}

// MAC returns a hardware address in the vendor's range, such as "a0:88:c2".
func (s Seed) MAC(label, oui string) string {
	h := s.Hex(label, 6)
	return oui + ":" + h[:2] + ":" + h[2:4] + ":" + h[4:]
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
	UUID   string // "GPU-…"
	Serial string
	BusID  string // "00000000:1B:00.0"
	Minor  int
}

// Versions are the software the Linux machine claims. Every service must agree with them.
type Versions struct {
	DGXOS, Ubuntu, Kernel, Driver, CUDA, DCGM, Docker, OpenSSH, VLLM string
}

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
	Boot      time.Time
	Installed time.Time // when the pretend operating system was installed

	WinHostname string
	WinDomain   string // NetBIOS name of the pretend Active Directory domain
	WinMAC      string
	WinIP       netip.Addr
}

// New derives a Machine. model is "b200", "b300" or "" (the seed picks). start is when this install first ran: the
// pretend boot is a fixed time before it, so the uptime grows as it should across restarts of the honeypot.
func New(seed Seed, model string, public netip.Addr, start time.Time) *Machine {
	if model == "" {
		model = seed.Pick("model", "b200", "b300", "b300")
	}
	m := &Machine{Seed: seed, Model: "DGX " + strings.ToUpper(model), PublicIP: public,
		Versions: Versions{DGXOS: "7.6.0", Ubuntu: "24.04.5", Kernel: "6.8.0-138-generic", Driver: "580.178.04", CUDA: "13.0",
			DCGM: "4.6.1", Docker: "28.5.2", OpenSSH: "OpenSSH_9.6p1 Ubuntu-3ubuntu13", VLLM: "0.35.0"}}
	if model == "b300" {
		m.GPUName, m.GPUMemMiB, m.GPUPowerW, m.GPUPCI = "NVIDIA B300 SXM6 AC", 275040, 1100, "10de:3182"
		m.CPUModel, m.CPUs = "Intel(R) Xeon(R) 6776P", 256
	} else {
		m.GPUName, m.GPUMemMiB, m.GPUPowerW, m.GPUPCI = "NVIDIA B200", 183359, 1000, "10de:2901"
		m.CPUModel, m.CPUs = "INTEL(R) XEON(R) PLATINUM 8570", 224
	}
	site := seed.Pick("site", "syd1", "syd2", "mel1", "sin1", "hnd2", "sjc3", "ams2", "fra1", "iad2")
	team := seed.Pick("team", "train", "gpu", "ml", "infer", "research", "llm", "dgx")
	num := 1 + seed.Int("num", 48)
	m.Hostname = fmt.Sprintf("%s-%s-%02d", team, site, num)
	m.Domain = site + "." + seed.Pick("zone", "corp.internal", "cluster.internal", "ai.internal", "hpc.internal", "prod.internal")
	buses := []string{"1B", "43", "52", "61", "9D", "C3", "D1", "DF"}
	if model == "b300" {
		buses = []string{"1A", "3C", "62", "73", "9A", "BC", "DF", "F0"}
	}
	for i, b := range buses {
		l := fmt.Sprintf("gpu/%d", i)
		m.GPUs = append(m.GPUs, GPU{Index: i, UUID: "GPU-" + seed.UUID(l), Serial: "165" + seed.Digits(l+"/serial", 10),
			BusID: "00000000:" + b + ":00.0", Minor: i})
	}
	m.MachineID = seed.Hex("machine-id", 32)
	m.Serial = "166" + seed.Digits("serial", 10)
	m.MAC = seed.MAC("mac", seed.Pick("oui", "a0:88:c2", "b8:3f:d2", "e0:9d:73"))
	a, b := byte(16+seed.Int("net/a", 200)), byte(seed.Int("net/b", 250))
	m.PrivateIP = netip.AddrFrom4([4]byte{10, a, b, byte(10 + num)})
	m.Gateway = netip.AddrFrom4([4]byte{10, a, b, 1})
	m.Boot = start.Add(-time.Duration(19*24*3600+seed.Int("uptime", 61*24*3600)) * time.Second).Truncate(time.Second)
	m.Installed = m.Boot.Add(-time.Duration(30*24*3600+seed.Int("installed", 90*24*3600)) * time.Second)
	m.WinHostname = strings.ToUpper(seed.Pick("win/role", "RENDER", "WS", "GPUWS", "SIM", "VDI")) + "-" + strings.ToUpper(seed.Hex("win/name", 7))
	m.WinDomain = strings.ToUpper(seed.Pick("win/domain", "CORP", "AILAB", "HQ", "STUDIO", "RESEARCH"))
	m.WinMAC = seed.MAC("win/mac", "00:15:5d")
	m.WinIP = netip.AddrFrom4([4]byte{10, a, b, byte(100 + seed.Int("win/ip", 100))})
	return m
}

// FQDN is the host's internal name.
func (m *Machine) FQDN() string { return m.Hostname + "." + m.Domain }

// Uptime is how long the pretend machine has been up.
func (m *Machine) Uptime(now time.Time) time.Duration { return now.Sub(m.Boot) }
