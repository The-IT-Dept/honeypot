package world

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/big"
	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/xcrypto/hostkey"
)

// roles are what the neighbours after the five GPU nodes do, in the order of Peers.
var roles = []string{"bastion", "monitor", "head", "storage", "git"}

// Where Peers has them.
const (
	Bastion = 5 + iota
	Monitor
	Head
	Storage
	Git
)

// Peers lists the machine's neighbours: five GPU nodes like it, then the ones that serve them, in the order bastion,
// monitor, head, storage, git. For another of the GPU nodes, the first machine stands in its own place.
func Peers(m *identity.Machine) []Host {
	f := m.Front()
	k := placed{seed: string(f.Seed), hostname: f.Hostname, mac: f.MAC, ip: f.PrivateIP, story: f.Story}
	if m.Role == "gpu" {
		k.at = m.Hostname
	}
	return slices.Clone(peersKept.of(k, func() []Host { return peers(m, f) }))
}

// placed is what Peers depends on. Each answer about the cluster asks for it a hundred times.
type placed struct {
	seed, hostname, mac, at string
	ip                      netip.Addr
	story                   *story.Story
}

var peersKept kept[placed, []Host]

func peers(m, f *identity.Machine) []Host {
	var out []Host
	add := func(name string, ip netip.Addr, oui string) {
		if name == m.Hostname && m.Role == "gpu" {
			out = append(out, Host{f.Hostname, f.PrivateIP, f.MAC})
			return
		}
		out = append(out, Host{name, ip, f.Seed.MAC("peer/"+name, oui)})
	}
	for i := range 5 {
		add(f.Story.Node(i+1), f.Neighbour(i+1), f.MAC[:8])
	}
	for i, job := range roles {
		add(f.Story.Host(job), f.Server(i), f.Seed.Pick("oui/servers", "6c:3c:8c", "c4:cb:e1", "b0:7b:25")) // Dell's
	}
	return out
}

// Hosts are all the machines of the site, the first machine before its neighbours, whichever of them m is.
func Hosts(m *identity.Machine) []Host {
	f := m.Front()
	return append([]Host{{f.Hostname, f.PrivateIP, f.MAC}}, Peers(f)...)
}

// Aliases are the names that services go by in the domain, beside those of the machines that they run on.
func Aliases(m *identity.Machine) map[string]netip.Addr {
	p := Peers(m.Front())
	_, nfs := StorageNet(m.Front())
	return map[string]netip.Addr{"git": p[Git].IP, "gitlab": p[Git].IP, "registry": p[Git].IP, "mlflow": p[Head].IP, "s3": p[Storage].IP, "minio": p[Storage].IP,
		"grafana": p[Monitor].IP, "prometheus": p[Monitor].IP, "proxy": p[Bastion].IP, "ntp": p[Head].IP, p[Storage].Name + "-stor": nfs}
}

// Neighbour is the machine at an address of the site, or nil: one of the neighbours of the first machine, or that
// machine itself. The file server has an address on the storage network too, as the others do.
func Neighbour(m *identity.Machine, a netip.Addr) *identity.Machine {
	f := m.Front()
	p := Peers(f)
	st, nfs := StorageNet(f)
	i := slices.IndexFunc(p, func(h Host) bool {
		if h.IP == a || !a.Is4() {
			return h.IP == a
		}
		b, on := a.As4(), h.IP.As4()
		return h.Name != p[Storage].Name && a != nfs && st.Contains(a) && a.As4()[2] == st.Addr().As4()[2] && b[3] == on[3]
	})
	switch {
	case a == f.PrivateIP || a == st.Addr():
		return f
	case a == nfs:
		i = Storage
	case i < 0:
		return nil
	}
	if i < Bastion {
		return f.Another("gpu", p[i].Name, p[i].IP, p[i].MAC, true)
	}
	return f.Another(roles[i-Bastion], p[i].Name, p[i].IP, p[i].MAC, false)
}

// Prepare finds the keys of the site before anybody asks for them, each of which takes a second or more that the first
// to do so would wait: those of the cluster, which a visitor finds in one directory, then those that the servers of its
// machines show. more are labels of others that certs.RSA makes of the seed. It takes a fifth of the processor at most:
// there may be one core, and visitors at the door.
func Prepare(ctx context.Context, m *identity.Machine, more ...string) {
	rest := rests(ctx)
	certs.PKIOf(m).Prepare(rest)
	siteAuthority(m).Prepare(rest)
	near := []*identity.Machine{m.Front()}
	for _, h := range Peers(m) {
		near = append(near, Neighbour(m, h.IP))
	}
	for _, n := range near {
		if Clustered(n) {
			certs.Of(n, certs.Kubelet).Prepare(rest)
		}
		if n.Role == "head" { // its PostgreSQL
			certs.Of(n, certs.Snakeoil).Prepare(rest)
		}
		hostkey.Prepare(n, rest)
	}
	for _, l := range more {
		certs.Search(m.Seed.Rand(l).Uint64, rest)
	}
}

// maxRest is for whoever comes for a key while the search for it rests. It would be four times as long as somebody has
// waited for the last one, during which there was no rest.
const maxRest = 500 * time.Millisecond

// rests waits four times as long as it was since it did so last, and says whether to go on.
func rests(ctx context.Context) func() bool {
	last := time.Now()
	return func() bool {
		if d := time.Since(last); d > time.Millisecond {
			select {
			case <-time.After(min(4*d, maxRest)):
			case <-ctx.Done():
			}
			last = time.Now()
		}
		return ctx.Err() == nil
	}
}

// Open reports whether the neighbour at a listens on a port where the others can reach it.
func Open(m *identity.Machine, a netip.Addr, port int) bool {
	n := Neighbour(m, a)
	return n != nil && slices.ContainsFunc(Listens(n), func(s Socket) bool {
		return !s.UDP && int(s.Local.Port()) == port && !s.Local.Addr().IsLoopback()
	})
}

var listensKept kept[which, []Socket]

// Listens is Sockets for a neighbour that no visitor has changed. It is kept, as a scan asks for each port, and to be read
// only.
func Listens(n *identity.Machine) []Socket {
	return listensKept.of(whichOf(n), func() []Socket { return Sockets(n, nil) })
}

// rolePorts are the services of a neighbour that are not among every machine's own.
func rolePorts(m *identity.Machine) Ports {
	tcp := map[uint16]string{}
	switch m.Role {
	case "bastion":
		tcp[ProxyPort] = "http-proxy"
	case "monitor":
		tcp = map[uint16]string{3000: "grafana", 9090: "prometheus", 9093: "alertmanager"}
	case "head":
		return Ports{map[uint16]string{53: "dns", 5000: "mlflow", 5432: "postgres", 6817: "slurmctld", 6819: "slurmdbd"}, map[uint16]string{53: "dns", 123: "ntp"}}
	case "storage":
		tcp = map[uint16]string{873: "rsync", 2049: "nfs", 9000: "minio", 9001: "minio"}
	case "git":
		tcp = map[uint16]string{80: "gitlab", 443: "gitlab", 5000: "registry"}
	}
	return Ports{TCP: tcp}
}

// Behind is the name of the service on a port of one of the neighbours, or "".
func Behind(m *identity.Machine, port uint16) string {
	if m.Role == "head" && port == 2379 || port == 6443 { // of the control plane's pods
		return pick(port == 2379, "etcd", "kube-apiserver")
	}
	return rolePorts(m).TCP[port]
}

// spared are the units that a server of a role does not have, although a GPU node does.
func spared(role, unit string) bool {
	switch unit {
	case "rshim", "docker", "mosquitto", "slurmd", "nvidia-persistenced", "nvidia-fabricmanager", "nvidia-dcgm", "nvsm-core", "nvsm-api-gateway": //nolint:misspell // the broker
		return true
	case "rpcbind":
		return role != "storage"
	case "systemd-timesyncd": // ntpsec takes its place
		return role == "head"
	case "containerd", "kubelet", "munge":
		return role != "head"
	}
	return false
}

// Training is the job that the scheduler has on another GPU node at now, which is all that its GPUs do.
func Training(m *identity.Machine, now time.Time) (Queued, bool) {
	if m.Role != "gpu" {
		return Queued{}, false
	}
	for _, q := range Jobs(m.Front(), now) {
		if q.State == "RUNNING" && slices.Contains(q.Nodes, m.Hostname) {
			return q, true
		}
	}
	return Queued{}, false
}

// TrainWorker is how each of a job's eight workers was started.
func TrainWorker(m *identity.Machine, q Queued) string {
	return fmt.Sprintf("/usr/bin/python3 -u train.py --config configs/8b.yaml --save %s/run-%d", placesOf(m).Ckpt, q.ID)
}

// training8 is what runs on a GPU node because of a job: the step of the scheduler, the launcher and the eight workers.
func training8(m *identity.Machine, q Queued) (l []shell.Process) {
	pid := telemetry.PIDAt(m, q.Start)
	add := func(after, up int, d time.Duration, x shell.Process) {
		x.PID, x.PPID, x.Start = pid+after, pid+up, q.Start.Add(d)
		if up == after {
			x.PPID = 1
		}
		l = append(l, x)
	}
	add(0, 0, 0, shell.Process{Stat: "Sl", VSZ: 304120, RSS: 8704, CPU: 0.01, Args: fmt.Sprintf("slurmstepd: [%d.0]", q.ID)})
	args := strings.TrimPrefix(TrainWorker(m, q), "/usr/bin/python3 -u ")
	add(9, 0, time.Second, shell.Process{User: q.User, Stat: "Sl", VSZ: 9812044, RSS: 412876, CPU: 0.2, Args: fmt.Sprintf("/usr/bin/python3 /usr/local/bin/torchrun --nnodes=%d --nproc_per_node=8 --rdzv_backend=c10d --rdzv_endpoint=%s:29500 %s", len(q.Nodes), q.Nodes[0], args)})
	for i := range m.GPUs {
		k := fmt.Sprintf("job/worker/%d", i)
		add(76+i, 9, 9*time.Second, shell.Process{User: q.User, Stat: "Rl", VSZ: 96201440 + int64(m.Own().Int(k, 900))*4, RSS: 6190212 + int64(m.Own().Int(k+"/rss", 9000))*4, CPU: 104.1 + float64(m.Own().Int(k+"/cpu", 20000))/1e4, Args: TrainWorker(m, q)})
	}
	return l
}

// ofGPUs reports whether a package, a program or a file is only on machines with GPUs.
func ofGPUs(name string) bool {
	return slices.ContainsFunc([]string{"nvidia", "dgx", "cuda", "datacenter-gpu", "dcgm", "gdrcopy", "nvlsm", "doca", "infiniband", "rdma", "rshim", "docker", "mosquitto", "nvsm", "fabricmanager", "nccl", "nvtop", "mlnx", "opensm", "nvcc", "nvswitch", "mlx5", "nvme-of"}, //nolint:misspell // the broker
		func(s string) bool { return strings.Contains(name, s) })
}

// unnamed takes out of a path what the people of the site have named, for ofGPUs: an administrator may be called dgxadmin
// and an organisation Barracuda Peak, and what is theirs is on every machine.
func unnamed(m *identity.Machine) *strings.Replacer {
	l := []string{"/" + m.Story.Slug, "/"}
	for _, u := range Staff(m) {
		l = append(l, "/home/"+u, "/home/")
	}
	return strings.NewReplacer(l...)
}

// Export is a directory that the file server gives to others.
type Export struct {
	Path, Options string
	To            []netip.Prefix // the storage network, and the one that all are on
}

// Exports are those of the file server, as /etc/exports has them.
func Exports(m *identity.Machine) []Export {
	st, _ := StorageNet(m.Front())
	net := []netip.Prefix{st.Masked(), netip.PrefixFrom(m.Front().PrivateIP, 24).Masked()}
	const usual = "sync,wdelay,hide,no_subtree_check,sec=sys"
	return []Export{{"/export/models", "rw,secure,no_root_squash,no_all_squash," + usual, net}, {"/export/home", "rw,secure,no_root_squash,no_all_squash," + usual, net}, {"/export/backup", "ro,secure,no_root_squash,no_all_squash," + usual, net}}
}

// SiteCA is the certificate of the organisation's own authority, which every machine trusts, and SiteCAFile where it lies.
func SiteCA(m *identity.Machine) string { return siteAuthority(m).Authority() }

func siteAuthority(m *identity.Machine) *certs.SelfSigned {
	return certs.Of(Neighbour(m, Peers(m.Front())[Git].IP), certs.Site)
}

// SiteCAFile is where the machines have SiteCA.
func SiteCAFile(m *identity.Machine) string {
	return "/usr/local/share/ca-certificates/" + m.Story.Slug + "-ca.crt"
}

// serverBoard is what Dell calls the board of a PowerEdge R660.
const serverBoard = "0PJTGK"

// DellSKU is what they have in the place of the model's number.
const DellSKU = "SKU=0A6B;ModelName=PowerEdge R660"

// serverFirmware, serverCPU and serverDisks are the hardware of the machines that serve the others.
var serverFirmware = Firmware{Vendor: "Dell Inc.", Product: "PowerEdge R660", BIOS: "2.7.5", BIOSDate: "07/31/2025", BMC: "7.20.30.00"}

var serverCPU = CPUInfo{Family: 6, Model: 207, Stepping: 2, CoresPerSocket: 16, CacheKB: 38400, CPUIDLevel: 32, Microcode: "0x210002b3",
	BogoMIPS: "5600.00", Flags: strings.Replace(cpuFlags, " hfi", "", 1), MaxMHz: "3900.0000", L1d: "1.5 MiB (32 instances)", L1i: "1 MiB (32 instances)",
	L2: "64 MiB (32 instances)", L3: "75 MiB (2 instances)",
	SpectreV2: "Mitigation; Enhanced / Automatic IBRS; IBPB conditional; RSB filling; PBRSB-eIBRS SW sequence; BHI BHI_DIS_S"}

// serverDisks are two for the system and, on the file server, twelve for the pool.
func serverDisks(m *identity.Machine) (l []Disk) {
	n, size := 2, int64(30724955856896)
	if m.Role == "storage" { // two more than the pool needs
		n = 4 + int((RaidBlocks(m)<<10+size-1)/size)
	}
	for i := range n {
		d := Disk{Name: fmt.Sprintf("nvme%dn1", i), PCI: fmt.Sprintf("%02x:00.0", 0x63+i), Serial: "S" + m.Own().Digits(fmt.Sprintf("disk/%d/a", i), 3) + "NE0" + strings.ToUpper(m.Own().Hex(fmt.Sprintf("disk/%d", i), 7)),
			Model: "SAMSUNG MZQL21T9HCJR-00A07", FW: "GDC5A02Q", Bytes: 1920383410176, Boot: true}
		if i > 1 {
			d.Boot, d.Model, d.FW, d.Bytes = false, "SAMSUNG MZWLO30THBLA-00A07", "OPPA4B5Q", size
		}
		l = append(l, d)
	}
	return l
}

// serverNICs are one of the board, to the switch that all hang from, and two of 25 gigabits, one of them on the storage
// network.
func serverNICs(m *identity.Machine) []NIC {
	st, nfs := StorageNet(m)
	if m.Role == "storage" {
		st = netip.PrefixFrom(nfs, st.Bits())
	}
	busy := pick(m.Role == "storage", 340.0, 1)
	oui := m.MAC[:8]
	l := []NIC{{Name: Uplink(m), Alt: "enp4s0f0", MAC: m.MAC, Driver: "tg3", PCI: "04:00.0", MTU: 1500, Speed: 1000, Addr: netip.PrefixFrom(m.PrivateIP, 24), Up: true, Rx: 91240, Tx: 204118},
		{Name: "eno12399np0", Alt: "enp49s0f0np0", MAC: m.Own().MAC("mac/board", oui), Driver: "bnxt_en", PCI: "31:00.0", MTU: 1500},
		{Name: "eno12409np1", Alt: "enp49s0f1np1", MAC: m.Own().MAC("mac/stor", oui), Driver: "bnxt_en", PCI: "31:00.1", MTU: 9000, Speed: 25000, Addr: st, Up: true, Rx: 61e3 * busy, Tx: 204e3 * busy},
		{Name: "eno8403", Alt: "enp4s0f1", MAC: m.Own().MAC("mac/board2", oui), Driver: "tg3", PCI: "04:00.1", MTU: 1500}}
	if Clustered(m) {
		l = append(l, overlayNICs(m)...)
	}
	return l
}

// serverPCIs are the functions that lspci shows on such a machine.
func serverPCIs(m *identity.Machine) (out []PCI) {
	add := func(slot, class, vendor, dev, id, sub, rev, driver, mods string) {
		out = append(out, PCI{slot, class, vendor, dev, id, sub, rev, driver, mods, int(mustHex(slot[:2]) / 0x80)})
	}
	const intel, broadcom, dell = "Intel Corporation", "Broadcom Inc. and subsidiaries", "1028:0b77"
	add("00:00.0", "0880", intel, "Ice Lake Memory Map/VT-d", "8086:09a2", "8086:0000", "20", "", "")
	add("00:14.0", "0c03", intel, "C740 Series (Emmitsburg) Chipsets USB 3.2 Gen 1 xHCI Controller", "8086:1bcd", dell, "11", "xhci_hcd", "xhci_pci")
	add("00:1f.0", "0601", intel, "C740 Series (Emmitsburg) Chipsets eSPI Controller", "8086:1b81", dell, "11", "", "")
	add("00:1f.4", "0c05", intel, "C740 Series (Emmitsburg) Chipsets SMBus", "8086:1bc9", dell, "11", "i801_smbus", "i2c_i801")
	add("03:00.0", "0300", "Matrox Electronics Systems Ltd.", "Integrated Matrox G200eW3 Graphics Controller", "102b:0536", dell, "04", "mgag200", "mgag200")
	for f := range 2 {
		add(fmt.Sprintf("04:00.%d", f), "0200", broadcom, "NetXtreme BCM5720 Gigabit Ethernet PCIe", "14e4:165f", "1028:0a6b", "", "tg3", "tg3")
	}
	for f := range 2 {
		add(fmt.Sprintf("31:00.%d", f), "0200", broadcom, "BCM57414 NetXtreme-E 10Gb/25Gb RDMA Ethernet Controller", "14e4:16d7", "14e4:4143", "01", "bnxt_en", "bnxt_en")
	}
	for _, d := range Disks(m) {
		add(d.PCI, "0108", "Samsung Electronics Co Ltd", pick(d.Boot, "NVMe SSD Controller PM9A1/PM9A3/980PRO", "NVMe SSD Controller PM174X"), pick(d.Boot, "144d:a80a", "144d:a826"), "144d:aa8b", "", "nvme", "nvme")
	}
	slices.SortStableFunc(out, func(a, b PCI) int { return strings.Compare(a.Slot, b.Slot) })
	return out
}

// serverMounts are what df shows there: the mirrored system disks and, on the file server, the pool.
func serverMounts(m *identity.Machine, l []Mount) []Mount {
	size, held := shareSize(m)
	for i := range l {
		if x := &l[i]; x.Target == "/raid" {
			x.Target, x.FS, x.Opts, x.Size, x.Used, x.Avail = "/export", "xfs", "rw,noatime,attr2,inode64,logbufs=8,logbsize=32k,noquota", size, held, size-held
			x.Inodes, x.IUsed = size/32, 2_900+int64(m.Seed.Int("df/nfs/files", 900)) // about what there is
		}
	}
	return slices.DeleteFunc(l, func(x Mount) bool { return x.FS == "nfs4" || x.Target == "/export" && m.Role != "storage" })
}

// serverDmesg is the kernel's log of a machine without GPUs: the lines that every machine has, and its own devices.
func serverDmesg(m *identity.Machine) (out []KernelLine) {
	at := 0.0
	add := func(step float64, f string, a ...any) {
		at += step * (0.8 + float64(m.Own().Int(fmt.Sprint("dmesg/", len(out)), 400))/1000)
		out = append(out, KernelLine{At: at, Text: fmt.Sprintf(f, a...)})
	}
	fw, c, n := FirmwareOf(m), CPUOf(m), NICs(m)
	mem := telemetry.MemoryAt(m, m.Boot).Total
	add(0, "%s", ProcVersion(m)+" (Ubuntu 6.8.0-138.138-generic 6.8.12)")
	add(0, "Command line: %s", CmdLine(m))
	add(0, "BIOS-provided physical RAM map:")
	add(0, "efi: EFI v2.7 by Dell Inc.")
	add(0, "DMI: Dell Inc. %s/%s, BIOS %s %s", fw.Product, BoardName(m), fw.BIOS, fw.BIOSDate)
	add(0, "tsc: Detected 2800.000 MHz processor")
	add(0.05, "Memory: %dK/%dK available (22528K kernel code, 4443K rwdata, 14384K rodata, 4984K init, 4732K bss, 4711820K reserved, 0K cma-reserved)", mem-904418, mem+4511820)
	add(0.9, "smpboot: CPU0: %s (family: 0x6, model: 0x%x, stepping: 0x%d)", m.CPUModel, c.Model, c.Stepping)
	add(0.3, "smp: Brought up 2 nodes, %d CPUs", m.CPUs)
	for i, d := range Disks(m) {
		add(0.02, "nvme nvme%d: pci function 0000:%s", i, d.PCI)
	}
	add(0.4, "md/raid1:md0: active with 2 out of 2 mirrors")
	for _, x := range n {
		add(0.2, "%s 0000:%s %s: renamed from eth0", x.Driver, x.PCI, x.Name)
	}
	add(0.6, "EXT4-fs (md0): mounted filesystem %s ro with ordered data mode. Quota mode: none.", FSUUID(m, "root"))
	add(0.9, "systemd[1]: systemd 255.4-1ubuntu8.11 running in system mode (+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL)")
	add(0.1, "systemd[1]: Hostname set to <%s>.", m.Hostname)
	add(1.4, "EXT4-fs (md0): re-mounted %s r/w. Quota mode: none.", FSUUID(m, "root"))
	if size := RaidBlocks(m); size > 0 {
		add(0.7, "md/raid:md1: raid level 6 active with %d out of %[1]d devices, algorithm 2", len(Disks(m))-2)
		add(0.1, "md1: detected capacity change from 0 to %d", 2*size)
		add(0.9, "XFS (md1): Mounting V5 Filesystem %s", FSUUID(m, "raid"))
		add(0.6, "XFS (md1): Ending clean mount")
	}
	add(1.2, "%s 0000:%s %s: Link is up at %d Mbps, full duplex", n[0].Driver, n[0].PCI, n[0].Name, n[0].Speed)
	add(0.0001, "%s 0000:%s %s: Flow control is off for TX and off for RX", n[0].Driver, n[0].PCI, n[0].Name)
	add(0.3, "%s 0000:%s %s: NIC Link is Up, 25000 Mbps (NRZ) full duplex, Flow control: none", n[2].Driver, n[2].PCI, n[2].Name)
	if m.Role == "storage" {
		add(3.1, "NFSD: Using nfsdcld client tracking operations.")
	}
	return out
}

// server turns what every machine of the site is furnished with into a machine that serves the others: without what is
// there for GPUs, containers and the people who train, and with what its role needs.
func (b *builder) server() {
	t, m, at := b.t, b.m, b.m.Installed
	pl, s := placesOf(m), Staff(m)
	var gone []string
	theirs := unnamed(m)
	t.Each(func(p string, _ *vfs.Node) {
		if (ofGPUs(strings.ToLower(theirs.Replace(p))) || strings.HasPrefix(p, "/root/serve-")) && !strings.HasPrefix(p, "/proc/sys") && !strings.HasPrefix(p, "/usr/share/man") {
			gone = append(gone, p)
		}
	})
	gone = append(gone, "/etc/slurm/gres.conf", "/etc/cron.d/"+pl.Check, "/etc/cron.d/"+pl.Sync, pl.Health, "/var/log/"+pl.Check+".log", pl.Registry, pl.Share, "/vllm-workspace", "/etc/modules-load.d", "/var/log/slurm",
		"/root/"+pl.Token, "/root/.cache", "/root/.aws", "/home/"+s[0]+"/notes.txt", "/home/"+s[0]+"/inventory.csv", "/home/"+s[1]+"/pretrain", "/home/"+s[1]+"/.cache", "/home/"+s[1]+"/.netrc", "/home/"+s[1]+"/.git-credentials",
		"/home/"+s[1]+"/.bash_history", "/home/"+s[2]+"/deploy.sh", "/usr/local/bin/hf", "/usr/bin/ollama", "/var/spool/cron/crontabs/root")
	script, env := NotifyFiles(m)
	gone = append(gone, script, env, "/home/"+s[2]+"/"+billing(m))
	if m.Role != "head" {
		gone = append(gone, "/opt/cni", "/opt/containerd", "/etc/slurm", "/etc/munge", "/run/munge", "/etc/kubernetes", "/var/lib/kubelet", "/etc/containerd", "/var/lib/containerd", "/root/.kube", "/usr/bin/kubelet", "/usr/bin/kubeadm", "/usr/bin/crictl", "/usr/bin/ctr", "/usr/bin/sbatch", "/usr/bin/srun",
			"/usr/bin/squeue", "/usr/bin/sinfo", "/usr/bin/scontrol", "/usr/bin/sacct", "/usr/bin/scancel", "/usr/bin/salloc", "/run/containerd")
		if m.Role != "bastion" {
			gone = append(gone, "/home/"+s[0]+"/.kube", "/usr/bin/kubectl", "/usr/bin/helm")
		}
	}
	if m.Role != "git" {
		gone = append(gone, "/usr/bin/gitlab-ctl")
	}
	if top := "/" + strings.SplitN(pl.Share, "/", 3)[1]; !slices.Contains([]string{"/mnt", "/srv", "/opt"}, top) { // made for it
		gone = append(gone, top)
	}
	t.Drop(gone...)
	if m.Role != "storage" {
		t.Drop("/usr/sbin/exportfs") //nolint:misspell // the program
	}
	t.File("/etc/fstab", 0o644, at, fmt.Sprintf("# /etc/fstab: static file system information.\n#\n# <file system> <mount point>   <type>  <options>       <dump>  <pass>\nUUID=%s /               ext4    errors=remount-ro 0       1\nUUID=%s  /boot/efi       vfat    umask=0077      0       1\n", FSUUID(m, "root"), EFIID(m))+
		pick(m.Role == "storage", "UUID="+FSUUID(m, "raid")+" /export         xfs     noatime,nofail  0       2\n", ""))
	if m.Role == "head" {
		t.Drop("/etc/systemd/timesyncd.conf")
		b.control()
	}
	n := NICs(m)
	t.File("/etc/netplan/01-netcfg.yaml", 0o600, at, fmt.Sprintf("network:\n  version: 2\n  renderer: networkd\n  ethernets:\n    %s:\n      emit-lldp: true\n      addresses: [%s]\n      routes:\n        - to: default\n          via: %s\n      nameservers:\n        search: [%s]\n        addresses: [%s]\n    %s:\n      mtu: 9000\n      addresses: [%s]\n",
		n[0].Name, n[0].Addr, m.Gateway, m.Domain, Peers(m)[Head].IP, n[2].Name, n[2].Addr))
	history := func(home string, id int, l ...string) {
		t.Add(home+"/.bash_history", &vfs.Node{Mode: 0o600, UID: id, GID: id, MTime: b.atWork(m.Boot, 3600+m.Own().Int("history", 9000)), Data: []byte(habit(m, home, l...))})
	}
	p := Peers(m)
	if m.Role != "bastion" {
		history("/home/"+s[0], 1000, append(append([]string{"sudo -i", "‹uptime|w›", "sudo apt update", "‹df -h|df -h /|free -g›"}, map[string][]string{
			"monitor": {"systemctl status ‹prometheus|grafana-server›", "sudo vim /etc/prometheus/prometheus.yml", "curl -s localhost:9090/api/v1/targets | grep -c '\"up\"'"},
			"head":    {"‹sinfo|squeue|sinfo -R›", "kubectl get nodes", "sudo journalctl -u ‹slurmctld|slurmdbd|mlflow› -n 50"},
			"storage": {"cat /proc/mdstat", "‹ls /export|df -h /export›", "sudo systemctl status ‹minio|nfs-server›"},
			"git":     {"sudo gitlab-ctl status", "sudo du -sh /var/opt/gitlab", "sudo tail /var/log/gitlab/nginx/gitlab_error.log"}}[m.Role]...), "‹last|systemctl --failed|dmesg -T›", "exit")...)
	}
	switch m.Role {
	case "bastion":
		t.Add("/var/log/squid", &vfs.Node{Mode: fs.ModeDir | 0o750, UID: 13, GID: 13, MTime: m.Boot})
		t.Add("/var/log/squid/access.log", &vfs.Node{Mode: 0o640, UID: 13, GID: 13, MTime: m.Boot, Size: vfs.Measured, Gen: func(now time.Time) []byte { return Fetched(m, midnight(now), now) }})
		t.Add("/var/log/squid/cache.log", &vfs.Node{Mode: 0o640, UID: 13, GID: 13, MTime: m.Boot})
		private, public := SSHKey(m, "user/"+s[0], s[0]+"@"+m.Hostname)
		home := "/home/" + s[0]
		t.Add(home+"/.ssh/id_ed25519", &vfs.Node{Mode: 0o600, UID: 1000, GID: 1000, MTime: at, Data: []byte(private)})
		t.Add(home+"/.ssh/id_ed25519.pub", &vfs.Node{Mode: 0o644, UID: 1000, GID: 1000, MTime: at, Data: []byte(public)})
		t.Add(home+"/inventory.csv", &vfs.Node{Mode: 0o644, UID: 1000, GID: 1000, MTime: at, Data: []byte(inventory(m))})
		history(home, 1000, "ssh root@"+p[Head].Name, "ssh "+p[0].Name, "for h in $(cut -d, -f1 inventory.csv | tail -n +2); do ssh root@$h ‹uptime|uname -r|date›; done", "kubectl get nodes ‹-o wide|›", "ssh root@"+p[Storage].Name+" ‹df -h /export|cat /proc/mdstat›", "‹last|w|who›", "exit")
		history("/root", 0, "apt update && apt -y upgrade", "tail -f /var/log/squid/access.log", "systemctl restart squid", "‹last|lastb | head›", "exit")
	case "head":
		history("/root", 0, "‹sinfo|sinfo -N -l›", "‹squeue|squeue -l›", "scontrol update nodename="+p[2].Name+" state=resume", "kubectl get nodes", "kubectl get pods -A | grep -v Running", "sudo -u postgres psql -l", "sudo -u postgres pg_dump mlflow | gzip > /var/backups/mlflow.sql.gz", "journalctl -u slurmctld ‹-n 50|-f|-e›", "systemctl restart mlflow", "exit")
	case "storage":
		history("/root", 0, "cat /proc/mdstat", "df -h /export", "‹exportfs -v|showmount -a|exportfs -ra›", "du -sh /export/models/*", "systemctl status minio", "‹nfsstat -s|iostat -x 5›", "smartctl -a /dev/nvme4", "exit") //nolint:misspell // the program
	case "monitor":
		history("/root", 0, "systemctl restart prometheus", "vim /etc/prometheus/prometheus.yml", "promtool check config /etc/prometheus/prometheus.yml", "curl -s localhost:9090/-/healthy", "journalctl -u grafana-server -e", "exit")
	case "git":
		history("/root", 0, "gitlab-ctl status", "gitlab-ctl tail puma", "vim /etc/gitlab/gitlab.rb", "gitlab-ctl ‹restart|hup› nginx", "ls -lh /var/opt/gitlab/backups", "du -sh /var/lib/registry", "exit")
	}
}

// Fetched is the proxy's log: the machines fetch their packages through it.
func Fetched(m *identity.Machine, from, to time.Time) []byte {
	var b bytes.Buffer
	all := Hosts(m)
	r := m.Own().Rand("squid/" + from.Format(time.DateOnly))
	for at := from; ; {
		at = at.Add(time.Duration(40_000+r.IntN(900_000)) * time.Millisecond)
		if at.After(to) {
			return b.Bytes()
		}
		x := [][3]string{{"archive.ubuntu.com:443", "185.125.190.81", "TCP_TUNNEL/200"}, {"security.ubuntu.com:443", "91.189.91.81", "TCP_TUNNEL/200"}, {"pypi.org:443", "151.101.0.223", "TCP_TUNNEL/200"}, {"files.pythonhosted.org:443", "151.101.64.223", "TCP_TUNNEL/200"},
			{"http://archive.ubuntu.com/ubuntu/dists/noble-updates/InRelease", "185.125.190.81", "TCP_MISS/200"}, {"http://archive.ubuntu.com/ubuntu/dists/noble-security/InRelease", "185.125.190.82", "TCP_REFRESH_UNMODIFIED/304"}}[r.IntN(6)]
		method := pick(strings.HasPrefix(x[0], "http"), "GET", "CONNECT")
		fmt.Fprintf(&b, "%d.%03d %6d %s %s %d %s %s - HIER_DIRECT/%s -\n", at.Unix(), at.UnixMilli()%1000, 30+r.IntN(4000), all[r.IntN(len(all))].IP, x[2], pick(strings.HasSuffix(x[2], "304"), 310, 3000+r.IntN(900_000)), method, x[0], x[1])
	}
}

// omnibus is what GitLab's package has besides what the table of daemons does: the secrets that it made for itself, the
// certificate of its nginx and the programs that people call.
func (b *builder) omnibus() {
	b.repositories()
	t, m, at := b.t, b.m, b.m.Installed.Add(30*time.Minute)
	key := func(what string, n int) string { return Token(m.Seed, "gitlab/"+what, "0123456789abcdef", n) }
	t.File("/etc/gitlab/gitlab-secrets.json", 0o600, at, fmt.Sprintf(`{
  "gitlab_workhorse": {
    "secret_token": "%s"
  },
  "gitlab_shell": {
    "secret_token": "%s"
  },
  "gitlab_rails": {
    "secret_key_base": "%s",
    "db_key_base": "%s",
    "otp_key_base": "%s",
    "encrypted_settings_key_base": "%s"
  },
  "gitlab_kas": {
    "api_secret_key": "%s"
  }
}
`, key("workhorse", 64), key("shell", 128), key("base", 128), key("db", 128), key("otp", 128), key("settings", 128), key("kas", 64)))
	crt := certs.Of(m, certs.Site)
	for name, second := range map[string]bool{".crt": false, ".key": true} {
		b.keyed("/etc/gitlab/ssl/git."+m.Domain+name, pick(second, fs.FileMode(0o600), 0o644), at, crt.Has, func() string {
			c, k := crt.Files()
			return pick(second, k, c)
		})
	}
	for _, x := range []string{"nginx/gitlab_error.log", "nginx/gitlab_access.log", "puma/current", "sidekiq/current", "gitaly/current"} {
		t.File("/var/log/gitlab/"+x, 0o644, m.Boot, "")
	}
	t.File("/opt/gitlab/version-manifest.txt", 0o644, at, "gitlab-ce "+GitLabVersion(m)+"\n\nComponent        Installed Version   Source\n")
	t.File("/opt/gitlab/embedded/service/gitlab-rails/VERSION", 0o644, at, GitLabVersion(m)+"\n")
	t.Link("/opt/gitlab/bin/gitlab-ctl", "/usr/bin/gitlab-ctl", at)
}

// exports fills what the file server gives to the others.
func (b *builder) exports(now time.Time) {
	t, m, f := b.t, b.m, b.m.Front()
	var o strings.Builder
	o.WriteString("# /etc/exports: the access control list for filesystems which may be exported\n#\t\tto NFS clients.  See exports(5).\n#\n")
	for _, e := range Exports(m) {
		t.Dir(e.Path, 0o755, m.Installed)
		o.WriteString(e.Path)
		for _, n := range e.To {
			fmt.Fprintf(&o, " %s(%s,sync,no_root_squash,no_subtree_check)", n, e.Options[:2])
		}
		o.WriteString("\n")
	}
	t.File("/etc/exports", 0o644, m.Installed, o.String())
	b.share(f, "/export/models")
	for i, u := range Staff(m) {
		t.Add("/export/home/"+u, &vfs.Node{Mode: fs.ModeDir | 0o750, UID: 1000 + i, GID: 1000 + i, MTime: m.Installed})
	}
	b.store(now)
	projects := Projects(f, nil)
	for d := range 7 { // the last of them was last night's
		at := midnight(now.Add(-4*time.Hour).AddDate(0, 0, -d)).Add(3*time.Hour + time.Duration(m.Own().Int(fmt.Sprint("backup/", d), 900))*time.Second)
		for _, x := range [][2]string{{"mlflow", ".sql.gz"}, {"gitlab", "_gitlab_backup.tar"}, {"etcd", ".db"}} {
			name := fmt.Sprintf("%s/%s-%s%s", x[0], x[0], at.Format("20060102"), x[1])
			if x[0] == "mlflow" {
				g := nightly(f, at)
				t.Add("/export/backup/"+name, &vfs.Node{Mode: 0o600, MTime: at, Size: g.Size(), Body: vfs.NewBody("/export/backup/"+name, g, g.Size())})
				continue
			}
			if x[0] == "etcd" {
				if Etcd.Backup != nil {
					t.Add("/export/backup/"+name, &vfs.Node{Mode: 0o600, MTime: at, Size: Etcd.BackupSize(f), Gen: func(time.Time) []byte { return Etcd.Backup(f, at) }})
				}
				continue
			}
			x := gitlabBackup(m, projects, at, m.Own().About("backup/"+name, 9<<30, 2))
			t.Add("/export/backup/"+name, &vfs.Node{Mode: 0o600, MTime: at, Size: x.Size(), Body: vfs.NewBody("/export/backup/"+name, x, x.Size())})
		}
	}
	b.archive(now)
}

// gitlabBackup is what gitlab-backup leaves: an archive of archives, about as big as size, and what they are of.
func gitlabBackup(m *identity.Machine, projects []*Project, at time.Time, size int64) *big.Tar {
	label := "gitlab/backup/" + at.Format("20060102")
	var l []big.Member
	add := func(name string, n int64, data string) {
		h := tar.Header{Name: name, Size: n, Mode: 0o600, Uid: 998, Gid: 998, Uname: "git", Gname: "git", ModTime: at.Add(-time.Duration(120-len(l)) * time.Second)}
		if strings.HasSuffix(name, "/") {
			h.Typeflag, h.Mode = tar.TypeDir, 0o700
		}
		l = append(l, big.Member{Header: h, Data: []byte(data)})
	}
	about := fmt.Sprintf("---\n:backup_created_at: %s\n:backup_id: '%s'\n:db_version: '%s'\n:full_backup_id: '%[2]s'\n:gitlab_version: %[4]s\n:installation_type: omnibus-gitlab\n:skipped: ''\n:tar_version: tar (GNU tar) 1.35\n",
		at.UTC().Format("2006-01-02 15:04:05.000000000 Z"), at.Format("20060102"), at.AddDate(0, -2, 0).Format("20060102")+"150405", GitLabVersion(m))
	add("backup_information.yml", int64(len(about)), about)
	add("db/", 0, "")
	made := func(name string, g *big.Gzipped) {
		add(name, g.Size(), "")
		l[len(l)-1].Body = g
	}
	made("db/database.sql.gz", gitlabDump(m, projects, at, m.Own().About(label+"/db", 9<<20, 2)))
	add("repositories/", 0, "")
	for _, p := range projects {
		h := fmt.Sprintf("%x", sha256.Sum256(fmt.Append(nil, p.ID)))
		add("repositories/@hashed/"+h[:2]+"/"+h[2:4]+"/"+h+"/"+at.Format("20060102")+"/001.bundle", m.Own().About(label+"/"+p.Path, 210<<10, 40), "# v3 git bundle\n@object-format=sha1\n")
	}
	rest := size
	for _, x := range l {
		rest -= x.Size
	}
	for _, x := range []struct {
		name string
		part int64 // of a thousand
	}{{"uploads", 9}, {"builds", 21}, {"artifacts", 302}, {"pages", 0}, {"lfs", 344}, {"terraform_state", 0}, {"registry", 0}, {"packages", 324}, {"ci_secure_files", 0}} {
		if x.part == 0 {
			none := noFiles(m.Installed)
			add(x.name+".tar.gz", int64(len(none)), string(none))
			continue
		}
		made(x.name+".tar.gz", packedFiles(m, x.name, at, rest*x.part/1000))
	}
	return big.NewTar(m.Own().Rand(label).Uint64(), l)
}

// HostKey is the Ed25519 key that the SSH server at an address of the site has, as known_hosts has it.
func HostKey(m *identity.Machine, a netip.Addr) string {
	n := Neighbour(m, a)
	if n == nil {
		return ""
	}
	return hostkey.Ed25519(n)
}
