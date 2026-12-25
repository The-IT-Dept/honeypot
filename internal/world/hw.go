package world

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

// B300 reports which of the two models the machine is.
func B300(m *identity.Machine) bool { return m.GPUPCI == "10de:3182" }

func pick[T any](b bool, x, y T) T {
	if b {
		return x
	}
	return y
}

// Firmware is what the board and its parts report.
type Firmware struct{ Vendor, Product, BIOS, BIOSDate, BMC, VBIOS, NIC, DPU, BoardPart, GPUPart, InfoROM string }

// OldBMC reports whether nobody has updated the management controller here, so that it still lets in whoever says to
// come from the machine itself (CVE-2024-54085).
func OldBMC(m *identity.Machine) bool { return m.Seed.Int("bmc/old", 5) > 1 }

// FirmwareOf returns the machine's firmware set.
func FirmwareOf(m *identity.Machine) Firmware {
	if m.Part == identity.Control {
		return Firmware{Vendor: "Dell Inc.", Product: "PowerEdge R660", BIOS: "2.7.5", BIOSDate: "07/31/2025", BMC: "7.20.30.00"}
	}
	if B300(m) {
		return Firmware{"NVIDIA", "DGXB300", "01.01.03", "09/18/2026", pick(OldBMC(m), "01.00.05", "01.02.08"), "97.10.86.00.0D", "40.49.1118", "32.49.1118",
			"692-2G530-0200-501", "3182-886-A1", "G530.0200.00.04"}
	}
	return Firmware{"NVIDIA", "DGXB200", "1.8.2", "09/11/2026", pick(OldBMC(m), "24.09.17", "26.11.10"), "97.00.02.80.2D", "28.49.1118", "32.49.1118",
		"692-2G525-0220-501", "2901-886-A1", "G525.0220.00.03"}
}

// CPUInfo is what lscpu, /proc/cpuinfo and dmidecode say about the processors.
type CPUInfo struct {
	Family, Model, Stepping, CoresPerSocket, CacheKB, CPUIDLevel int
	Microcode, BogoMIPS, Flags, MaxMHz, L1d, L1i, L2, L3         string
	SpectreV2                                                    string
}

const cpuFlags = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe syscall nx pdpe1gb rdtscp lm constant_tsc art arch_perfmon pebs bts rep_good nopl xtopology nonstop_tsc cpuid aperfmperf tsc_known_freq pni pclmulqdq dtes64 monitor ds_cpl vmx smx est tm2 ssse3 sdbg fma cx16 xtpr pdcm pcid dca sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand lahf_lm abm 3dnowprefetch cpuid_fault epb cat_l3 cat_l2 cdp_l3 intel_ppin cdp_l2 ssbd mba ibrs ibpb stibp ibrs_enhanced tpr_shadow flexpriority ept vpid ept_ad fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a avx512f avx512dq rdseed adx smap avx512ifma clflushopt clwb intel_pt avx512cd sha_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves cqm_llc cqm_occup_llc cqm_mbm_total cqm_mbm_local split_lock_detect user_shstk avx_vnni avx512_bf16 wbnoinvd dtherm ida arat pln pts hwp hwp_act_window hwp_epp hwp_pkg_req hfi vnmi avx512vbmi umip pku ospke waitpkg avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg tme avx512_vpopcntdq la57 rdpid bus_lock_detect cldemote movdiri movdir64b enqcmd fsrm md_clear serialize tsxldtrk pconfig arch_lbr ibt amx_bf16 avx512_fp16 amx_tile amx_int8 flush_l1d arch_capabilities ibpb_exit_to_user"

// CPUOf describes the processors.
func CPUOf(m *identity.Machine) CPUInfo {
	if m.Part == identity.Control {
		return CPUInfo{Family: 6, Model: 207, Stepping: 2, CoresPerSocket: 16, CacheKB: 46080, CPUIDLevel: 32, Microcode: "0x210002b3",
			BogoMIPS: "7200.00", Flags: strings.Replace(cpuFlags, " hfi", "", 1), MaxMHz: "4100.0000", L1d: "1.5 MiB (32 instances)", L1i: "1 MiB (32 instances)", L2: "64 MiB (32 instances)", L3: "90 MiB (2 instances)",
			SpectreV2: "Mitigation; Enhanced / Automatic IBRS; IBPB conditional; RSB filling; PBRSB-eIBRS SW sequence; BHI BHI_DIS_S"}
	}
	if B300(m) {
		return CPUInfo{Family: 6, Model: 173, Stepping: 1, CoresPerSocket: 64, CacheKB: 344064, CPUIDLevel: 36, Microcode: "0x10003f3",
			BogoMIPS: "4600.00", Flags: cpuFlags, MaxMHz: "4600.0000", L1d: "6 MiB (128 instances)", L1i: "8 MiB (128 instances)",
			L2: "256 MiB (128 instances)", L3: "672 MiB (2 instances)",
			SpectreV2: "Mitigation; Enhanced / Automatic IBRS; IBPB conditional; PBRSB-eIBRS Not affected; BHI BHI_DIS_S"}
	}
	return CPUInfo{Family: 6, Model: 207, Stepping: 2, CoresPerSocket: 56, CacheKB: 307200, CPUIDLevel: 32, Microcode: "0x210002b3",
		BogoMIPS: "4200.00", Flags: strings.Replace(cpuFlags, " hfi", "", 1), MaxMHz: "4000.0000", L1d: "5.3 MiB (112 instances)", L1i: "3.5 MiB (112 instances)",
		L2: "224 MiB (112 instances)", L3: "600 MiB (2 instances)",
		SpectreV2: "Mitigation; Enhanced / Automatic IBRS; IBPB conditional; RSB filling; PBRSB-eIBRS SW sequence; BHI BHI_DIS_S"}
}

// Vulnerabilities lists /sys/devices/system/cpu/vulnerabilities in order: file name and state.
func Vulnerabilities(m *identity.Machine) [][2]string {
	const no = "Not affected"
	return [][2]string{{"gather_data_sampling", no}, {"indirect_target_selection", no}, {"itlb_multihit", no}, {"l1tf", no},
		{"mds", no}, {"meltdown", no}, {"mmio_stale_data", no}, {"reg_file_data_sampling", no}, {"retbleed", no},
		{"spec_rstack_overflow", no}, {"spec_store_bypass", "Mitigation; Speculative Store Bypass disabled via prctl"},
		{"spectre_v1", "Mitigation; usercopy/swapgs barriers and __user pointer sanitization"}, {"spectre_v2", CPUOf(m).SpectreV2},
		{"srbds", no}, {"tsa", no}, {"tsx_async_abort", no}, {"vmscape", "Mitigation; IBPB before exit to userspace"}}
}

// Topology places a logical processor.
func Topology(m *identity.Machine, n int) (socket, core, thread int) {
	c := m.CPUs / 4
	return n / c % 2, n % c, n / (2 * c)
}

// NodeCPUs is the processor list of a NUMA node: "0-63,128-191".
func NodeCPUs(m *identity.Machine, node int) string {
	c := m.CPUs / 4
	return fmt.Sprintf("%d-%d,%d-%d", node*c, node*c+c-1, (2+node)*c, (2+node)*c+c-1)
}

// NIC is a network interface.
type NIC struct {
	Name, Alt, MAC, Driver, PCI string
	MTU, Speed                  int // Speed in Mb/s, 0 when down or virtual
	Addr                        netip.Prefix
	Up                          bool
	Master                      string // the bridge a veth belongs to
	Rx, Tx                      float64
}

// LinkLocal is the interface's fe80 address, from its MAC.
func (n NIC) LinkLocal() string {
	b, err := hex.DecodeString(strings.ReplaceAll(n.MAC, ":", ""))
	if err != nil || len(b) != 6 {
		return ""
	}
	a := [16]byte{0: 0xfe, 1: 0x80, 8: b[0] ^ 2, 9: b[1], 10: b[2], 11: 0xff, 12: 0xfe, 13: b[3], 14: b[4], 15: b[5]}
	return netip.AddrFrom16(a).String()
}

// Broadcast is the last address of the interface's network.
func (n NIC) Broadcast() string {
	a := n.Addr.Addr().As4()
	for i := n.Addr.Bits(); i < 32; i++ {
		a[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom4(a).String()
}

// Uplink is the name of the interface that holds the machine's private address.
func Uplink(m *identity.Machine) string { return pick(B300(m), "eno1", "eno3") }

// StorageNet is the machine's address on the storage network, and the file server's.
func StorageNet(m *identity.Machine) (self netip.Prefix, server netip.Addr) {
	p, block := m.PrivateIP.As4(), byte(4*m.Seed.Int("storage/net", 60))
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, p[1] + 1, block, p[3]}), 22), netip.AddrFrom4([4]byte{10, p[1] + 1, block + 3, byte(200 + m.Seed.Int("storage/server", 40))})
}

// NICs lists the interfaces after lo, in index order from 2. The cluster ports have no network interfaces because IP
// over InfiniBand is not set up; they are RDMA devices only.
func NICs(m *identity.Machine) []NIC {
	st, _ := StorageNet(m)
	oui := m.MAC[:8]
	docker := func(l string) string { return m.Body.MAC("mac/"+l, "02:42:"+m.Body.Hex("mac/docker", 2)) }
	// The kernel makes up the address of a veth: any that is unicast and local.
	veth := func(n int) string {
		return fmt.Sprintf("%02x:%02x:%02x", m.Body.Int(fmt.Sprint("mac/veth/a", n), 64)<<2|2, m.Body.Int(fmt.Sprint("mac/veth/b", n), 256), m.Body.Int(fmt.Sprint("mac/veth/c", n), 256))
	}
	up := NIC{Name: Uplink(m), Alt: pick(B300(m), "enp42s0", "enp11s0"), MAC: m.MAC, Driver: pick(B300(m), "igb", "ixgbe"),
		PCI: pick(B300(m), "2a:00.0", "0b:00.0"), MTU: 1500, Speed: pick(B300(m), 1000, 10000), Addr: netip.PrefixFrom(m.PrivateIP, 24), Up: true, Rx: 48213, Tx: 130771}
	if m.Part == identity.Control { // it has no storage network, and no Docker
		return append([]NIC{up}, overlayNICs(m)...)
	}
	l := []NIC{up,
		{Name: pick(B300(m), "enp83s0f1np1", "enp41s0f1np1"), MAC: m.Body.MAC("mac/stor2", oui), Driver: "mlx5_core", PCI: pick(B300(m), "53:00.1", "29:00.1"), MTU: 1500},
		{Name: pick(B300(m), "enp204s0f1np1", "enp170s0f1np1"), MAC: m.Body.MAC("mac/stor", oui), Driver: "mlx5_core", PCI: pick(B300(m), "cc:00.1", "aa:00.1"),
			MTU: 9000, Speed: 200000, Addr: st, Up: true, Rx: 41.2e6, Tx: 9.7e6}}
	l = append(l, NIC{Name: "docker0", MAC: docker("0"), Driver: "bridge", MTU: 1500, Addr: netip.MustParsePrefix("172.17.0.1/16"), Up: true, Rx: 3121, Tx: 9114},
		NIC{Name: "veth" + m.Body.Hex("veth/0", 7), MAC: m.Body.MAC("mac/veth0", veth(0)), Driver: "veth", MTU: 1500, Speed: 10000, Up: true, Master: "docker0", Rx: 2204, Tx: 611},
		NIC{Name: "veth" + m.Body.Hex("veth/1", 7), MAC: m.Body.MAC("mac/veth1", veth(1)), Driver: "veth", MTU: 1500, Speed: 10000, Up: true, Master: "docker0", Rx: 917, Tx: 8503})
	return append(l, overlayNICs(m)...)
}

// ContainerMAC is the hardware address of container n on docker0.
func ContainerMAC(n int) string { return fmt.Sprintf("02:42:ac:11:00:%02x", n+2) }

// RDMA is an mlx5 device.
type RDMA struct {
	Name, PCI, Type, FW, GUID, Net string
	Rate, Lid, Width               int
	Ethernet, Up                   bool
	GPU                            int // the GPU it is paired with, or -1
}

// RDMAs lists the mlx5 devices in order.
func RDMAs(m *identity.Machine) []RDMA {
	fw := FirmwareOf(m)
	var out []RDMA
	if m.Part == identity.Control {
		return nil
	}
	oui := strings.ReplaceAll(m.MAC[:8], ":", "")
	add := func(pci, typ, ver, net string, rate, gpu int, eth, up bool) {
		n := len(out)
		out = append(out, RDMA{Name: fmt.Sprintf("mlx5_%d", n), PCI: pci, Type: typ, FW: ver, Net: net, Rate: rate, GPU: gpu, Ethernet: eth, Up: up,
			GUID: "0x" + oui + "0300" + m.Body.Hex("guid/"+pci, 6), Lid: 20 + 7*n + m.Body.Int("lid", 200)})
	}
	bridge := func(bus string) {
		for f := range 4 {
			add(fmt.Sprintf("%s:00.%d", bus, f), "MT4129", "28.49.1118", "", 400, -1, false, true)
		}
	}
	nic := func(bus string, gpu int) {
		add(bus+":00.0", pick(B300(m), "MT4131", "MT4129"), fw.NIC, "", pick(B300(m), 800, 400), gpu, false, true)
	}
	dpu := func(bus, name string, up bool) {
		add(bus+":00.0", "MT41692", fw.DPU, "", 200, -1, false, false)
		add(bus+":00.1", "MT41692", fw.DPU, name, 200, -1, true, up)
	}
	n := NICs(m)
	if B300(m) {
		nic("17", 0)
		bridge("23")
		nic("39", 1)
		dpu("53", n[1].Name, n[1].Up)
		nic("5f", 2)
		nic("70", 3)
		nic("97", 4)
		nic("b9", 5)
		dpu("cc", n[2].Name, n[2].Up)
		nic("dc", 6)
		nic("ed", 7)
		return out
	}
	bridge("05")
	nic("18", 0)
	dpu("29", n[1].Name, n[1].Up)
	nic("40", 1)
	nic("4f", 2)
	nic("5e", 3)
	nic("9a", 4)
	dpu("aa", n[2].Name, n[2].Up)
	nic("c0", 5)
	nic("ce", 6)
	nic("dc", 7)
	return out
}

// Disk is an NVMe drive.
type Disk struct {
	Name, Model, Serial, FW, PCI string
	Bytes                        int64
	Boot                         bool
}

// Disks lists the drives: two for the system, eight for /raid.
func Disks(m *identity.Machine) []Disk {
	var out []Disk
	slots := pick(B300(m), []string{"04", "05", "4f", "50", "51", "52", "ab", "ac", "ad", "ae"}, []string{"01", "02", "49", "4a", "4b", "4c", "b2", "b3", "b4", "b5"})
	for i, s := range slots {
		d := Disk{Name: fmt.Sprintf("nvme%dn1", i), PCI: s + ":00.0", Serial: m.Body.Digits(fmt.Sprintf("disk/%d/a", i), 4) + strings.ToUpper(m.Body.Hex(fmt.Sprintf("disk/%d", i), 8))}
		if d.Boot = i < 2; d.Boot {
			d.Model, d.FW, d.Bytes = "Micron_7450_MTFDKBG1T9TFR", "E2MU200", 1920383410176
		} else {
			d.Model, d.FW, d.Bytes = "Micron_9550_MTFDLAL3T8TGA", "E3MQ005", 3840755982336
		}
		if out = append(out, d); d.Boot && i == 1 && m.Part == identity.Control {
			break
		}
	}
	return out
}

// Mount is a mounted file system. Sizes are KiB; those with none are left out of df.
type Mount struct {
	Source, Target, FS, Opts string
	Size, Used, Avail        int64
	Inodes, IUsed            int64
	Dev                      string // major:minor
}

// FSUUID is the UUID of one of the machine's file systems.
func FSUUID(m *identity.Machine, what string) string { return m.Body.UUID("fs/" + what) }

// Mounts lists what is mounted, in mount order.
func Mounts(m *identity.Machine) []Mount {
	pl := placesOf(m)
	st, nfs := StorageNet(m)
	ram := telemetry.MemoryAt(m, m.Boot).Total
	sys := "rw,nosuid,nodev,noexec,relatime"
	used := RaidUsed(m) / 1024
	root := int64(1<<20+m.Body.Int("df/root", 150<<10)) + (unlistedBytes(m)+libraryBytes(m))/1024
	share := int64(120+20*m.Body.Int("df/nfs/size", 20)) << 30 // KiB: the file server's, of which most is full
	held := share/100*int64(55+m.Body.Int("df/nfs/full", 36)) + int64(m.Body.Int("df/nfs", 1<<29))&^1023
	l := []Mount{
		{Source: "sysfs", Target: "/sys", FS: "sysfs", Opts: sys, Dev: "0:23"},
		{Source: "proc", Target: "/proc", FS: "proc", Opts: sys, Dev: "0:24"},
		{Source: "udev", Target: "/dev", FS: "devtmpfs", Opts: fmt.Sprintf("rw,nosuid,relatime,size=%dk,nr_inodes=%d,mode=755,inode64", ram/2-48716, ram/8-12179), Dev: "0:5"},
		{Source: "devpts", Target: "/dev/pts", FS: "devpts", Opts: "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000", Dev: "0:25"},
		{Source: "tmpfs", Target: "/run", FS: "tmpfs", Opts: fmt.Sprintf("rw,nosuid,nodev,noexec,relatime,size=%dk,mode=755,inode64", ram/10), Size: ram / 10, Used: 6532, Avail: ram/10 - 6532, Inodes: 264162709, IUsed: 2871, Dev: "0:26"},
		{Source: "/dev/md0", Target: "/", FS: "ext4", Opts: "rw,relatime,errors=remount-ro", Size: 1844504292, Used: root, Avail: 1750739292 - root, Inodes: 117178368, IUsed: 1284417, Dev: "9:0"},
		{Source: "securityfs", Target: "/sys/kernel/security", FS: "securityfs", Opts: sys, Dev: "0:6"},
		{Source: "tmpfs", Target: "/dev/shm", FS: "tmpfs", Opts: "rw,nosuid,nodev,inode64", Size: ram / 2, Avail: ram / 2, Inodes: 264162709, IUsed: 1, Dev: "0:27"},
		{Source: "tmpfs", Target: "/run/lock", FS: "tmpfs", Opts: "rw,nosuid,nodev,noexec,relatime,size=5120k,inode64", Size: 5120, Avail: 5120, Inodes: 264162709, IUsed: 4, Dev: "0:28"},
		{Source: "cgroup2", Target: "/sys/fs/cgroup", FS: "cgroup2", Opts: sys + ",nsdelegate,memory_recursiveprot", Dev: "0:29"},
		{Source: "pstore", Target: "/sys/fs/pstore", FS: "pstore", Opts: sys, Dev: "0:30"},
		{Source: "efivarfs", Target: "/sys/firmware/efi/efivars", FS: "efivarfs", Opts: sys, Size: 512, Used: 176, Avail: 332, Dev: "0:31"},
		{Source: "bpf", Target: "/sys/fs/bpf", FS: "bpf", Opts: "rw,nosuid,nodev,noexec,relatime,mode=700", Dev: "0:32"},
		{Source: "systemd-1", Target: "/proc/sys/fs/binfmt_misc", FS: "autofs", Opts: "rw,relatime,fd=32,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=41233", Dev: "0:33"},
		{Source: "hugetlbfs", Target: "/dev/hugepages", FS: "hugetlbfs", Opts: "rw,nosuid,nodev,relatime,pagesize=2M", Dev: "0:34"},
		{Source: "mqueue", Target: "/dev/mqueue", FS: "mqueue", Opts: sys, Dev: "0:35"},
		{Source: "debugfs", Target: "/sys/kernel/debug", FS: "debugfs", Opts: sys, Dev: "0:7"},
		{Source: "tracefs", Target: "/sys/kernel/tracing", FS: "tracefs", Opts: sys, Dev: "0:12"},
		{Source: "/dev/nvme0n1p1", Target: "/boot/efi", FS: "vfat", Opts: "rw,relatime,fmask=0022,dmask=0022,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro", Size: 523248, Used: 6220, Avail: 517028, Dev: "259:1"},
		{Source: "/dev/md1", Target: "/raid", FS: "ext4", Opts: "rw,relatime,stripe=1024", Size: 29770210304, Used: used, Avail: 29770210304 - 300<<20 - used, Inodes: 937652224, IUsed: 81240, Dev: "9:1"},
		{Source: nfs.String() + ":/export/models", Target: pl.Share, FS: "nfs4", Opts: "rw,relatime,vers=4.2,rsize=1048576,wsize=1048576,namlen=255,hard,proto=tcp,nconnect=16,timeo=600,retrans=2,sec=sys,clientaddr=" + st.Addr().String() + ",local_lock=none,addr=" + nfs.String(),
			Size: share, Used: held, Avail: share - held, Inodes: share / 32, IUsed: 900_000 + int64(m.Body.Int("df/nfs/files", 4_000_000)), Dev: "0:52"},
		{Source: "tmpfs", Target: "/run/user/0", FS: "tmpfs", Opts: fmt.Sprintf("rw,nosuid,nodev,relatime,size=%dk,nr_inodes=%d,mode=700,inode64", ram/10, ram/40), Size: ram / 10, Used: 4, Avail: ram/10 - 4, Inodes: 52832541, IUsed: 27, Dev: "0:58"},
	}
	if m.Part == identity.Control {
		l = slices.DeleteFunc(l, func(x Mount) bool { return x.Target == "/raid" || x.Target == pl.Share })
	}
	return l
}

// ProcMounts is /proc/mounts.
func ProcMounts(m *identity.Machine) string {
	var b strings.Builder
	for _, x := range Mounts(m) {
		fmt.Fprintf(&b, "%s %s %s %s 0 0\n", x.Source, x.Target, x.FS, x.Opts)
	}
	return b.String()
}

// PCI is one function of a PCI device.
type PCI struct {
	Slot, Class, Vendor, Device, ID, Sub, Rev, Driver, Modules string
	NUMA                                                       int
}

// ClassName is lspci's name for a class code.
func (p PCI) ClassName() string {
	return map[string]string{"0880": "System peripheral", "0807": "Generic system peripheral [0807]", "0604": "PCI bridge", "0c03": "USB controller",
		"0601": "ISA bridge", "0c05": "SMBus", "0c80": "Serial bus controller", "0300": "VGA compatible controller", "0302": "3D controller",
		"0108": "Non-Volatile memory controller", "0207": "Infiniband controller", "0200": "Ethernet controller", "0801": "DMA controller"}[p.Class]
}

// PCIs lists the machine's PCI functions in address order.
func PCIs(m *identity.Machine) []PCI {
	const intel, mlx, nv, micron = "Intel Corporation", "Mellanox Technologies", "NVIDIA Corporation", "Micron Technology Inc"
	var out []PCI
	add := func(slot, class, vendor, dev, id, sub, rev, driver, mods string) {
		bus, _ := strconv.ParseUint(slot[:2], 16, 8)
		out = append(out, PCI{slot, class, vendor, dev, id, sub, rev, driver, mods, int(bus / 0x80)})
	}
	b3 := B300(m)
	uncore := func(bus string) {
		if b3 {
			const x = "Xeon 6900 6700 6500 Series with P-Cores Processors "
			add(bus+":00.0", "0880", intel, x+"VT-d", "8086:3240", "8086:0000", "20", "", "")
			add(bus+":00.1", "0880", intel, x+"MSM", "8086:3241", "8086:0000", "20", "", "")
			add(bus+":00.2", "0880", intel, x+"RAS", "8086:3242", "8086:0000", "20", "", "")
			add(bus+":00.4", "0807", intel, x+"IEH", "8086:0b23", "8086:0000", "", "pcieport", "")
			return
		}
		add(bus+":00.0", "0880", intel, "Ice Lake Memory Map/VT-d", "8086:09a2", "8086:0000", "20", "", "")
		add(bus+":00.1", "0880", intel, "Ice Lake Mesh 2 PCIe", "8086:09a4", "8086:0000", "20", "", "")
		add(bus+":00.2", "0880", intel, "Ice Lake RAS", "8086:09a3", "8086:0000", "20", "", "")
		add(bus+":00.4", "0807", intel, "Device 0b23", "8086:0b23", "8086:0000", "", "pcieport", "")
	}
	port := func(slot string) {
		name, id := "Xeon 6900 6700 6500 Series with P-Cores Processors PCIe and CXL.io Root Port #0", "8086:0db0"
		if !b3 {
			name, id = "Device 352a", "8086:352a"
		}
		add(slot, "0604", intel, name, id, "8086:0000", "10", "pcieport", "")
	}
	hexbus := func(n int) string { return fmt.Sprintf("%02x", n) }
	nvme := func() {
		for _, d := range Disks(m) {
			name, id := "9550 PRO NVMe SSD", "1344:51bb"
			if d.Boot {
				name, id = "7450 PRO NVMe SSD", "1344:51c3"
			}
			add(d.PCI, "0108", micron, name, id, "1344:2100", "01", "nvme", "nvme")
		}
	}
	dpu := func(bus string) {
		const bf = "MT43244 BlueField-3 "
		port(hexbus(int(mustHex(bus))-1) + ":01.0")
		add(bus+":00.0", "0207", mlx, bf+"integrated ConnectX-7 network controller", "15b3:a2dc", "15b3:0008", "01", "mlx5_core", "mlx5_core")
		add(bus+":00.1", "0200", mlx, bf+"integrated ConnectX-7 network controller", "15b3:a2dc", "15b3:0008", "01", "mlx5_core", "mlx5_core")
		add(bus+":00.2", "0801", mlx, bf+"SoC Management Interface", "15b3:c2d5", "15b3:0008", "01", "", "")
	}
	bridges := func(bus string) {
		for f := range 4 {
			add(fmt.Sprintf("%s:00.%d", bus, f), "0207", mlx, "MT2910 Family [ConnectX-7]", "15b3:1021", "15b3:0087", "", "mlx5_core", "mlx5_core")
		}
	}
	gpu := func(bus string) {
		add(bus+":00.0", "0302", nv, pick(b3, "GB110 [B300 SXM6 AC]", "GB100 [B200]"), m.GPUPCI, pick(b3, "10de:20e6", "10de:1999"), "a1", "nvidia", "nvidiafb, nouveau, nvidia_drm, nvidia")
	}
	uncore("00")
	port("00:0c.0")
	add("00:14.0", "0c03", intel, "C740 Series (Emmitsburg) Chipsets USB 3.2 Gen 1 xHCI Controller", "8086:1bcd", "10de:20e6", "11", "xhci_hcd", "xhci_pci")
	add("00:1f.0", "0601", intel, "C740 Series (Emmitsburg) Chipsets eSPI Controller", "8086:1b81", "10de:20e6", "11", "", "")
	add("00:1f.4", "0c05", intel, "C740 Series (Emmitsburg) Chipsets SMBus", "8086:1bc9", "10de:20e6", "11", "i801_smbus", "i2c_i801")
	add("00:1f.5", "0c80", intel, "C740 Series SPI Controller [Emmitsburg]", "8086:1bca", "10de:20e6", "11", "intel-spi", "spi_intel_pci")
	for _, b := range []string{pick(b3, "01", "71"), pick(b3, "81", "f1")} {
		add(b+":00.0", "0880", intel, "Data Streaming Accelerator (DSA)", "8086:0b25", "8086:0000", "", "idxd", "idxd")
		add(b+":02.0", "0880", intel, "In-Memory Analytics Accelerator (IAA)", "8086:0cfe", "8086:0000", "", "idxd", "idxd")
	}
	vga := pick(b3, "02", "03")
	add(vga+":00.0", "0604", "ASPEED Technology, Inc.", "AST1150 PCI-to-PCI Bridge", "1a03:1150", "1a03:1150", "06", "", "")
	add(hexbus(int(mustHex(vga))+1)+":00.0", "0300", "ASPEED Technology, Inc.", "ASPEED Graphics Family", "1a03:2000", "1a03:2000", "52", "ast", "ast")
	nvme()
	uncore("80")
	if m.Part == identity.Control {
		up := NICs(m)[0]
		add(up.PCI, "0200", intel, pick(b3, "I210 Gigabit Network Connection", "Ethernet Controller X550"), pick(b3, "8086:1533", "8086:1563"), "1028:0a65", "01", up.Driver, up.Driver)
		sort.SliceStable(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
		return out
	}
	if b3 {
		for _, g := range m.GPUs {
			n := int(mustHex(g.BusID[9:11])) - 3 // the ConnectX-8 this GPU hangs off
			const br = "CX8 Family [ConnectX-8 PCIe Bridge]"
			port(hexbus(n-3) + ":01.0")
			for _, s := range []string{hexbus(n-2) + ":00.0", hexbus(n-1) + ":00.0", hexbus(n-1) + ":01.0", hexbus(n+1) + ":00.0", hexbus(n+2) + ":00.0"} {
				add(s, "0604", mlx, br, "15b3:197d", "15b3:197d", "", "pcieport", "")
			}
			add(hexbus(n)+":00.0", "0207", mlx, "CX8 Family [ConnectX-8]", "15b3:1023", "15b3:0088", "", "mlx5_core", "mlx5_core")
			gpu(hexbus(n + 3))
		}
		bridges("23")
		add("2a:00.0", "0200", intel, "I210 Gigabit Network Connection", "8086:1533", "10de:20e6", "03", "igb", "igb")
		dpu("53")
		dpu("cc")
		for _, s := range []string{"4e:00.0", "aa:00.0"} {
			add(s, "0604", "Broadcom / LSI", "PEX890xx PCIe Gen 5 Switch", "1000:c030", "1000:100b", "b0", "pcieport", "")
		}
		add("fe:00.0", "0880", intel, "Xeon 6900 6700 6500 Series with P-Cores Processors Ubox Register Access Control Unit", "8086:3250", "8086:0000", "", "", "")
	} else {
		bridges("05")
		add("0b:00.0", "0200", intel, "Ethernet Controller X550", "8086:1563", "10de:1999", "01", "ixgbe", "ixgbe")
		add("82:00.0", "0200", intel, "Ethernet Controller E810-C for QSFP", "8086:1592", "8086:0002", "02", "ice", "ice")
		add("82:00.1", "0200", intel, "Ethernet Controller E810-C for QSFP", "8086:1592", "8086:0002", "02", "ice", "ice")
		dpu("29")
		dpu("aa")
		for _, r := range RDMAs(m) {
			if r.GPU < 0 {
				continue
			}
			n, g := int(mustHex(r.PCI[:2])), m.GPUs[r.GPU].BusID[9:11]
			port(hexbus(n-2) + ":01.0")
			add(hexbus(n-1)+":00.0", "0604", "Broadcom / LSI", "PEX890xx PCIe Gen 5 Switch", "1000:c030", "1000:100b", "b0", "pcieport", "")
			add(r.PCI, "0207", mlx, "MT2910 Family [ConnectX-7]", "15b3:1021", "15b3:0050", "", "mlx5_core", "mlx5_core")
			gpu(strings.ToLower(g))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

func mustHex(s string) uint64 {
	v, err := strconv.ParseUint(s, 16, 16)
	if err != nil {
		panic(err)
	}
	return v
}

// Host is another machine on the private network.
type Host struct {
	Name string
	IP   netip.Addr
	MAC  string
}

// Peers lists the machine's neighbours: five GPU nodes like it, then the ones that serve them, in the order bastion,
// monitor, head, storage.
func Peers(m *identity.Machine) []Host {
	if m.Beside != nil { // the one that visitors came to is where this one is for it
		l := Peers(m.Beside)
		if i := slices.IndexFunc(l, func(h Host) bool { return h.Name == m.Hostname }); i >= 0 && i < 5 {
			l[i] = Host{m.Beside.Hostname, m.Beside.PrivateIP, m.Beside.MAC}
		}
		return l
	}
	var out []Host
	add := func(name string, ip netip.Addr) {
		out = append(out, Host{name, ip, m.Seed.MAC("peer/"+name, m.MAC[:8])})
	}
	for i := range 5 {
		add(m.Story.Node(i+1), m.Neighbour(i+1))
	}
	for i, job := range []string{"bastion", "monitor", "head", "storage"} {
		add(m.Story.Host(job), m.Server(i))
	}
	return out
}

// Open reports whether the machine's neighbour at a listens on a port: every one takes SSH, and those that serve the
// others have what the others need from them.
func Open(m *identity.Machine, a netip.Addr, port int) bool {
	peers := Peers(m)
	i := slices.IndexFunc(peers, func(h Host) bool { return h.IP == a })
	_, nfs := StorageNet(m)
	switch {
	case a == nfs || i == 8:
		return port == 22 || port == 111 || port == 2049
	case i == 5:
		return port == 22 || port == ProxyPort
	case i == 7: // the name server and the control plane
		return slices.Contains([]int{22, 53, 2379, 5432, 6443, 6817, 9100, 10250}, port)
	}
	return i >= 0 && i < 5 && (port == 6818 || port == 9100 || port == 10250) || i >= 0 && port == 22
}

// ProxyPort is where the bastion has the proxy that packages come through. Nothing else gets out from the machine,
// which is why pip, apt and git work where curl does not.
const ProxyPort = 3128

// Proxy is its address as the configuration of the programs that use it has it.
func Proxy(m *identity.Machine) string {
	return fmt.Sprintf("http://%s:%d", Peers(m)[5].IP, ProxyPort)
}

// InstalledOTA is when the current system software was put on: the reboot that follows is the last one.
func InstalledOTA(m *identity.Machine) time.Time { return m.Boot.Add(-11 * time.Minute) }

// BMC is the address of the machine's management controller, on its own network.
func BMC(m *identity.Machine) netip.Addr {
	a := m.PrivateIP.As4()
	return netip.AddrFrom4([4]byte{10, a[1], a[2] + 1, a[3]})
}
