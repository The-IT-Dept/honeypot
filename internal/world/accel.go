package world

import (
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// Accelerator is what does not change about the GPUs of a machine. The speeds are those that programs measure, which are
// some way below what the data sheet promises.
type Accelerator struct {
	Subsystem           string // as the PCI ID has it
	Minor               int    // of the compute capability, whose first number is 10
	Units               int    // streaming multiprocessors
	MaxMHz, MemMHz      int
	Kept                int // MiB that the driver keeps for itself
	BusBits, CacheMiB   int
	PCIe                int     // its generation
	FP64, FP32, FP16    float64 // operations a second, in the product of large matrices
	Memory, Host, Links float64 // bytes a second: of its memory, over PCIe one way, and over NVLink one way
}

// Bus is the number of the bus that a GPU is on, out of the whole of its address.
func Bus(id string) int64 {
	f := strings.Split(id+"::", ":")
	n, _ := strconv.ParseInt(f[1], 16, 32)
	return n
}

// UUIDBytes are the 16 bytes that the driver has for the UUID of a GPU.
func UUIDBytes(id string) []byte {
	b, _ := hex.DecodeString(strings.ReplaceAll(strings.TrimPrefix(id, "GPU-"), "-", ""))
	return b
}

// AcceleratorOf describes the GPUs.
func AcceleratorOf(m *identity.Machine) Accelerator {
	a := Accelerator{Subsystem: "1999", Units: 160, MaxMHz: 1965, MemMHz: 3996, Kept: 735, BusBits: 8192, CacheMiB: 126, PCIe: 5, FP64: 3.36e13, FP32: 6.9e13, FP16: 1.62e15, Memory: 7.21e12, Host: 5.53e10, Links: 7.87e11}
	if B300(m) {
		a.Subsystem, a.Minor, a.MaxMHz, a.PCIe, a.FP64, a.FP32, a.Host = "20E6", 3, 2032, 6, 1.21e12, 7.3e13, 1.09e11
	}
	return a
}
