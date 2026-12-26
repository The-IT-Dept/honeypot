package sys

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(df, "df")
	bin(fallocate, "fallocate")
	bin(lsblk, "lsblk")
	bin(mount, "mount", "umount", "findmnt")
	sbin(blkid, "blkid")
	sbin(fdisk, "fdisk", "parted")
	sbin(swap, "swapon", "swapoff")
	sbin(mdadm, "mdadm")
	sbin(nvmeCLI, "nvme")
	sbin(smartctl, "smartctl")
}

// mountState is what the attacker changed: kept between commands.
type mountState struct {
	Added []world.Mount
	Gone  []string
}

// mounts is the mount table with the attacker's changes.
func mounts(p *shell.Proc) []world.Mount {
	var st mountState
	load(p, "mounts", &st)
	all := world.Mounts(p.Deps.Machine)
	if b := box.Of(p.Deps); b != nil {
		all = b.Mounts()
	}
	l := slices.DeleteFunc(slices.Clone(all), func(m world.Mount) bool { return slices.Contains(st.Gone, m.Target) })
	o := p.FS.Overlay()
	files := map[string]int64{}
	for _, i := range o.Own() {
		if o.Original(i.Path) == nil {
			files[vfs.Mount(i.Path)]++
		}
	}
	for i := range l {
		if m := &l[i]; m.Size > 0 { // what the attacker wrote and removed
			k := min(m.Avail, max(-m.Used, o.Used(m.Target)/1024))
			m.Used, m.Avail, m.IUsed = m.Used+k, m.Avail-k, m.IUsed+files[m.Target]
		}
	}
	return append(l, st.Added...)
}

// table lays out rows in columns as wide as their widest cell. A column marked "l" is left aligned, "r" right.
func table(rows [][]string, align string, sep string) string {
	var width []int
	for _, r := range rows {
		for i, c := range r {
			if i == len(width) {
				width = append(width, 0)
			}
			width[i] = max(width[i], utf8.RuneCountInString(c))
		}
	}
	b := budget.NewText(context.Background(), 8<<20, nil) // one long name makes every row as long
	for _, r := range rows {
		if b.Err() != nil {
			break
		}
		for i, c := range r {
			pad := strings.Repeat(" ", width[i]-utf8.RuneCountInString(c))
			switch {
			case i < len(align) && align[i] == 'r':
				_, _ = b.WriteString(pad + c)
			case i == len(r)-1:
				_, _ = b.WriteString(c)
			default:
				_, _ = b.WriteString(c + pad)
			}
			if i < len(r)-1 {
				_, _ = b.WriteString(sep)
			}
		}
		_ = b.WriteByte('\n')
	}
	return b.String()
}

func df(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("a,all B:,block-size h,human-readable H,si i,inodes k l,local m P,portability T,print-type t:,type x:,exclude-type total sync no-sync v output help version", slices.DeleteFunc(slices.Clone(p.Args), func(a string) bool { return strings.HasPrefix(a, "--output=") }))
	if bad != "" {
		if strings.HasPrefix(bad, "--") {
			return fail(p, 1, "unrecognized option '%s'\nTry 'df --help' for more information.", bad)
		}
		return fail(p, 1, "invalid option -- '%s'\nTry 'df --help' for more information.", bad[1:])
	}
	if o.has("version") {
		put(p, "df (GNU coreutils) 9.4\n")
		return 0
	}
	if o.has("help") {
		put(p, "Usage: df [OPTION]... [FILE]...\nShow information about the file system on which each FILE resides,\nor all file systems by default.\n\nMandatory arguments to long options are mandatory for short options too.\n  -a, --all             include pseudo, duplicate, inaccessible file systems\n  -B, --block-size=SIZE  scale sizes by SIZE before printing them; e.g.,\n                           '-BM' prints sizes in units of 1,048,576 bytes;\n                           see SIZE format below\n  -h, --human-readable  print sizes in powers of 1024 (e.g., 1023M)\n  -H, --si              print sizes in powers of 1000 (e.g., 1.1G)\n  -i, --inodes          list inode information instead of block usage\n  -k                    like --block-size=1K\n  -l, --local           limit listing to local file systems\n  -P, --portability     use the POSIX output format\n  -t, --type=TYPE       limit listing to file systems of type TYPE\n  -T, --print-type      print file system type\n  -x, --exclude-type=TYPE   limit listing to file systems not of type TYPE\n      --help        display this help and exit\n      --version     output version information and exit\n")
		return 0
	}
	block, unit, head := int64(1024), "", "1K-blocks"
	if o.has("m") {
		block, head = 1<<20, "1M-blocks"
	}
	if v := o.get("B", ""); v != "" {
		n, suffix, ok := blockSize(v)
		if !ok {
			return fail(p, 1, "invalid --block-size argument '%s'", clip(v, 200))
		}
		block, unit, head = n, suffix, strings.TrimSuffix(v, "B")+"-blocks"
		if suffix != "" {
			head = "1" + suffix + "-blocks"
		}
	}
	if o.has("P") && block == 1024 {
		head = "1024-blocks"
	}
	hum := o.has("h", "H")
	show := func(kib int64) string {
		switch {
		case o.has("H"):
			return human1000(kib * 1024)
		case hum:
			return human(kib * 1024)
		}
		return strconv.FormatInt((kib*1024+block-1)/block, 10) + unit
	}
	all := mounts(p)
	var list []world.Mount
	status := 0
	if len(o.args) > 0 {
		for _, a := range o.args {
			r, err := p.FS.Resolve(p.Path(a))
			if err != nil {
				warn(p, "df: %s: %s", clip(a, 4096), vfs.Errno(err))
				status = 1
				continue
			}
			best := -1
			for i, m := range all {
				if (r == m.Target || m.Target == "/" || strings.HasPrefix(r, m.Target+"/")) && (best < 0 || len(m.Target) >= len(all[best].Target)) {
					best = i
				}
				if r == m.Source {
					best = i
					break
				}
			}
			if best >= 0 {
				list = append(list, all[best])
			}
		}
		if len(list) == 0 {
			return 1
		}
	} else {
		for _, m := range all {
			if m.Size > 0 || o.has("a") {
				list = append(list, m)
			}
		}
	}
	if columns, ok := dfColumns(p.Args); ok {
		return dfOutput(p, columns, list, pick(hum, "Size", head), show, status)
	}
	rows := [][]string{{"Filesystem"}}
	align := "l"
	if o.has("T") {
		rows[0], align = append(rows[0], "Type"), "ll"
	}
	align += "rrrr"
	switch {
	case o.has("i"):
		rows[0] = append(rows[0], "Inodes", "IUsed", "IFree", "IUse%")
	case hum:
		rows[0] = append(rows[0], "Size", "Used", "Avail", "Use%")
	default:
		rows[0] = append(rows[0], head, "Used", "Available", pick(o.has("P"), "Capacity", "Use%"))
	}
	rows[0] = append(rows[0], "Mounted on")
	var sum world.Mount
	add := func(m world.Mount, at string) {
		r := []string{m.Source}
		if o.has("T") {
			r = append(r, m.FS)
		}
		if o.has("i") {
			in := func(n int64) string { return pick(hum, human(n), strconv.FormatInt(n, 10)) }
			r = append(r, in(m.Inodes), in(m.IUsed), in(m.Inodes-m.IUsed), percent(m.IUsed, m.Inodes-m.IUsed))
		} else {
			r = append(r, show(m.Size), show(m.Used), show(m.Avail), percent(m.Used, m.Avail))
		}
		rows = append(rows, append(r, at))
	}
	for _, m := range list {
		if t := o.all("t"); len(t) > 0 && !slices.Contains(t, m.FS) || slices.Contains(o.all("x"), m.FS) || o.has("l") && m.FS == "nfs4" {
			continue
		}
		add(m, m.Target)
		sum.Size, sum.Used, sum.Avail, sum.Inodes, sum.IUsed = sum.Size+m.Size, sum.Used+m.Used, sum.Avail+m.Avail, sum.Inodes+m.Inodes, sum.IUsed+m.IUsed
	}
	if len(rows) == 1 {
		return fail(p, 1, "no file systems processed")
	}
	if o.has("total") {
		sum.Source, sum.FS = "total", "-"
		add(sum, "-")
	}
	// GNU's least widths: 14 for the name and 5, 5, 5, 4 for the numbers, 4 for the type.
	least := []int{14, 5, 5, 5, 4}
	if o.has("T") {
		least = []int{14, 4, 5, 5, 5, 4}
	}
	for i, n := range least {
		c := rows[0][i]
		pad := strings.Repeat(" ", max(0, n-len(c)))
		rows[0][i] = pick(align[i] == 'r', pad+c, c+pad)
	}
	put(p, table(rows, align, " "))
	return status
}

type dfField struct {
	name, head string
	least      int
}

// dfFields are what df --output can print, with their heads and least widths.
var dfFields = []dfField{{"source", "Filesystem", 14}, {"fstype", "Type", 4}, {"itotal", "Inodes", 5}, {"iused", "IUsed", 5}, {"iavail", "IFree", 5}, {"ipcent", "IUse%", 5}, {"size", "", 5}, {"used", "Used", 5}, {"avail", "Avail", 5}, {"pcent", "Use%", 4}, {"file", "File", 0}, {"target", "Mounted on", 0}}

// dfColumns are the fields that --output asks for: all, if it names none.
func dfColumns(args []string) (l []string, ok bool) {
	for _, a := range args {
		if a == "--output" {
			for _, f := range dfFields {
				l = append(l, f.name)
			}
			return l, true
		}
		if v, is := strings.CutPrefix(a, "--output="); is {
			l, ok = append(l, strings.Split(v, ",")...), true
		}
	}
	return l, ok
}

func dfOutput(p *shell.Proc, columns []string, list []world.Mount, size string, show func(int64) string, status int) int {
	rows, align := make([][]string, len(list)+1), ""
	for _, c := range columns {
		i := slices.IndexFunc(dfFields, func(f dfField) bool { return f.name == c })
		if i < 0 {
			return fail(p, 1, "option --output: field '%s' unknown\nTry 'df --help' for more information.", clip(c, 200))
		}
		f := dfFields[i]
		left := slices.Contains([]string{"source", "fstype", "file", "target"}, c)
		align += pick(left, "l", "r")
		head := cmp.Or(f.head, size)
		pad := strings.Repeat(" ", max(0, f.least-len(head)))
		rows[0] = append(rows[0], pick(left, head+pad, pad+head))
		for k, m := range list {
			rows[k+1] = append(rows[k+1], map[string]string{"source": m.Source, "fstype": m.FS, "itotal": strconv.FormatInt(m.Inodes, 10), "iused": strconv.FormatInt(m.IUsed, 10), "iavail": strconv.FormatInt(m.Inodes-m.IUsed, 10), "ipcent": percent(m.IUsed, m.Inodes-m.IUsed),
				"size": show(m.Size), "used": show(m.Used), "avail": show(m.Avail), "pcent": percent(m.Used, m.Avail), "file": "-", "target": m.Target}[c])
		}
	}
	put(p, table(rows, align, " "))
	return status
}

// percent is df's Use%, rounded up.
func percent(used, avail int64) string {
	if used+avail <= 0 {
		return "-"
	}
	return fmt.Sprintf("%d%%", int64(math.Ceil(float64(used)*100/float64(used+avail))))
}

// fallocate makes files that take their room without being written: swap files, and what fills a disk.
func fallocate(_ context.Context, p *shell.Proc) int {
	const try = "\nTry 'fallocate --help' for more information."
	o, bad := getopt("c,collapse-range d,dig-holes i,insert-range l:,length n,keep-size o:,offset p,punch-hole z,zero-range x,posix v,verbose h,help V,version", p.Args)
	size := func(k string) (int64, bool) {
		if !o.has(k) {
			return 0, true
		}
		n, _, ok := blockSize(o.get(k, ""))
		return n, ok && n > 0 || o.get(k, "") == "0" && k == "o"
	}
	length, ok := size("l")
	at, fine := size("o")
	switch {
	case strings.HasPrefix(bad, "--"):
		return fail(p, 1, "unrecognized option '%s'"+try, clip(bad, 200))
	case bad == "-l" || bad == "-o":
		return fail(p, 1, "option requires an argument -- '%s'"+try, bad[1:])
	case bad != "":
		return fail(p, 1, "invalid option -- '%s'"+try, strings.TrimPrefix(bad, "-"))
	case o.has("h"):
		put(p, "\nUsage:\n fallocate [options] <filename>\n\nReserves room for a file, or gives some back.\n\nOptions:\n -d, --dig-holes      turn zeroes into holes\n -l, --length <num>   how much, in bytes or with KiB, MiB, GiB\n -n, --keep-size      leave the size as it is\n -o, --offset <num>   where to begin\n -x, --posix          use posix_fallocate(3)\n -z, --zero-range     write zeroes over a range\n -v, --verbose        say what was done\n\nFor more details see fallocate(1).\n")
		return 0
	case o.has("V"):
		put(p, "fallocate from util-linux 2.39.3\n")
		return 0
	case !ok:
		return fail(p, 1, "invalid length value specified")
	case !fine:
		return fail(p, 1, "invalid offset value specified")
	case len(o.args) == 0:
		return fail(p, 1, "no filename specified")
	case len(o.args) > 1:
		return fail(p, 1, "unexpected number of arguments")
	case !o.has("l") && !o.has("d"):
		return fail(p, 1, "no length argument specified")
	}
	name := p.Path(o.args[0])
	i, err := p.FS.Stat(name)
	if err != nil && o.has("n", "d", "p", "c", "i") {
		return fail(p, 1, "cannot open %s: %s", clip(o.args[0], 4096), vfs.Errno(err))
	}
	if o.has("n", "d", "p", "c", "i") { // the size stays, or changes in the middle: nobody looks at that here
		return 0
	}
	if want := at + length; err != nil || want > i.Len() {
		if err := p.FS.Truncate(name, want, true, 0o644); err != nil {
			return fail(p, 1, "%s: %s", pick(errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EFBIG), "fallocate failed", "cannot open "+clip(o.args[0], 4096)), vfs.Errno(err))
		}
	}
	if o.has("v") {
		say(p, "%s: %s (%d bytes) allocated.\n", o.args[0], human(length), length)
	}
	return 0
}

// blockSize reads -B's argument: 1M, G, 1024, 512, MB.
func blockSize(s string) (n int64, suffix string, ok bool) {
	d := strings.TrimLeft(s, "0123456789")
	n = 1
	if num := s[:len(s)-len(d)]; num != "" {
		var err error
		if n, err = strconv.ParseInt(num, 10, 64); err != nil || n <= 0 {
			return 0, "", false
		}
	} else {
		suffix = d
	}
	if d == "" {
		return n, "", true
	}
	k := strings.Index("KMGTP", strings.ToUpper(d[:1]))
	if k < 0 || d[1:] != "" && d[1:] != "B" && d[1:] != "iB" {
		return 0, "", false
	}
	base := pick(d[1:] == "B", int64(1000), 1024)
	for range k + 1 {
		if n > math.MaxInt64/base/2 {
			return 0, "", false
		}
		n *= base
	}
	return n, suffix, true
}

func human1000(n int64) string {
	const units = "BkMGTPE"
	v, i := float64(n), 0
	for v >= 1000 && i < len(units)-1 {
		v /= 1000
		i++
	}
	if i == 0 {
		return strconv.FormatInt(n, 10)
	}
	if t := ceil(v * 10); t < 100 {
		return fmt.Sprintf("%.1f%c", t/10, units[i])
	}
	return fmt.Sprintf("%.0f%c", ceil(v), units[i])
}

// block is a row of lsblk.
type block struct {
	name, dev, typ, fs, uuid, label, mount, model, serial, ptype string
	bytes                                                        int64
	kids                                                         []*block
}

const efiBytes = 512 << 20

// blocks is the tree of block devices.
func blocks(p *shell.Proc) []*block {
	m := p.Deps.Machine
	where := map[string]string{}
	for _, x := range mounts(p) {
		if _, dup := where[x.Source]; !dup {
			where[x.Source] = x.Target
		}
	}
	md0 := &block{name: "md0", dev: "9:0", typ: "raid1", fs: "ext4", uuid: world.FSUUID(m, "root"), label: "", mount: where["/dev/md0"], bytes: 1874716672 << 10}
	md1 := &block{name: "md1", dev: "9:1", typ: "raid0", fs: "ext4", uuid: world.FSUUID(m, "raid"), label: "", mount: where["/dev/md1"], bytes: world.RaidBlocks(m) << 10}
	if m.Serves() {
		md1.typ, md1.fs = "raid6", "xfs"
	}
	var out []*block
	minor := 0
	for i, d := range world.Disks(m) {
		b := &block{name: d.Name, dev: fmt.Sprintf("259:%d", minor), typ: "disk", model: d.Model, serial: d.Serial, bytes: d.Bytes}
		minor++
		if d.Boot {
			b.ptype = "gpt"
			efi := &block{name: d.Name + "p1", dev: fmt.Sprintf("259:%d", minor), typ: "part", fs: "vfat", uuid: world.EFIID(m), mount: where["/dev/"+d.Name+"p1"], bytes: efiBytes, ptype: "EFI System"}
			if i > 0 {
				efi.uuid = efi.uuid[5:] + "-" + efi.uuid[:4]
			}
			b.kids = []*block{efi, {name: d.Name + "p2", dev: fmt.Sprintf("259:%d", minor+1), typ: "part", fs: "linux_raid_member", uuid: world.FSUUID(m, "md0"), label: m.Hostname + ":0", bytes: 3749695488 * 512, kids: []*block{md0}, ptype: "Linux filesystem"}}
			minor += 2
		} else {
			b.fs, b.uuid, b.label, b.kids = "linux_raid_member", world.FSUUID(m, "md1"), m.Hostname+":1", []*block{md1}
		}
		out = append(out, b)
	}
	return out
}

// lsblkSize is one decimal, without a ".0".
func lsblkSize(n int64) string {
	const units = "BKMGTPE"
	v, i := float64(n), 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", v), ".0") + units[i:i+1]
}

func lsblk(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("a,all b,bytes d,nodeps e:,exclude f,fs i,ascii J,json l,list m,perms n,noheadings o:,output O,output-all p,paths P,pairs r,raw S,scsi t,topology h,help V,version I: x: s,inverse M z", p.Args)
	if bad != "" {
		return fail(p, 1, "%s '%s'\nTry 'lsblk --help' for more information.", pick(strings.HasPrefix(bad, "--"), "unrecognized option", "invalid option --"), strings.TrimPrefix(bad, pick(strings.HasPrefix(bad, "--"), "", "-")))
	}
	if o.has("V") {
		put(p, "lsblk from util-linux 2.39.3\n")
		return 0
	}
	cols := []string{"NAME", "MAJ:MIN", "RM", "SIZE", "RO", "TYPE", "MOUNTPOINTS"}
	if o.has("f") {
		cols = []string{"NAME", "FSTYPE", "FSVER", "LABEL", "UUID", "FSAVAIL", "FSUSE%", "MOUNTPOINTS"}
	}
	if v := o.get("o", ""); v != "" {
		plus := strings.HasPrefix(v, "+")
		l := strings.Split(strings.ToUpper(strings.TrimPrefix(v, "+")), ",")
		if cols = pick(plus, append(cols, l...), l); len(cols) > 40 {
			cols = cols[:40]
		}
	}
	use := map[string]world.Mount{}
	for _, m := range mounts(p) {
		use[m.Source] = m
	}
	flat := o.has("l", "r", "P", "J")
	known := map[string]func(b *block) string{
		"NAME": func(b *block) string { return b.name }, "KNAME": func(b *block) string { return b.name }, "PATH": func(b *block) string { return "/dev/" + b.name },
		"MAJ:MIN": func(b *block) string { a, c, _ := strings.Cut(b.dev, ":"); return fmt.Sprintf("%3s:%-3s", a, c) }, "RM": func(*block) string { return "0" }, "RO": func(*block) string { return "0" },
		"SIZE": func(b *block) string {
			return pick(flat, "", " ") + pick(o.has("b"), strconv.FormatInt(b.bytes, 10), lsblkSize(b.bytes))
		}, "TYPE": func(b *block) string { return b.typ },
		"MOUNTPOINT": func(b *block) string { return b.mount }, "MOUNTPOINTS": func(b *block) string { return b.mount }, "MODEL": func(b *block) string { return b.model },
		"SERIAL": func(b *block) string { return b.serial }, "FSTYPE": func(b *block) string { return b.fs }, "UUID": func(b *block) string { return b.uuid }, "LABEL": func(b *block) string { return b.label },
		"ROTA": func(*block) string { return "0" }, "TRAN": func(b *block) string { return pick(b.typ == "disk", "nvme", "") }, "VENDOR": func(*block) string { return "" },
		"STATE": func(b *block) string { return pick(b.typ == "disk", "live", "") }, "OWNER": func(*block) string { return "root" }, "GROUP": func(*block) string { return "disk" }, "MODE": func(*block) string { return "brw-rw----" },
		"PTTYPE": func(b *block) string { return pick(b.ptype == "gpt", "gpt", "") }, "PKNAME": func(*block) string { return "" },
		"FSVER": func(b *block) string {
			return map[string]string{"vfat": "FAT32", "ext4": "1.0", "linux_raid_member": "1.2"}[b.fs]
		},
		"FSAVAIL": func(b *block) string {
			m := use["/dev/"+b.name]
			return pick(m.Size > 0, lsblkSize(m.Avail<<10), "")
		},
		"FSUSE%": func(b *block) string {
			m := use["/dev/"+b.name]
			return pick(m.Size > 0, percent(m.Used, m.Avail), "")
		},
	}
	align := ""
	for _, c := range cols {
		if known[c] == nil {
			return fail(p, 1, "unknown column: %s", clip(c, 200))
		}
		align += pick(slices.Contains([]string{"RM", "SIZE", "RO", "FSAVAIL", "FSUSE%"}, c), "r", "l")
	}
	want := map[string]bool{}
	for _, a := range o.args {
		want[strings.TrimPrefix(a, "/dev/")] = true
	}
	var rows [][]string
	if !o.has("n") {
		rows = append(rows, slices.Clone(cols))
	}
	seen := map[string]bool{}
	found := false
	var walk func(b *block, lead, branch string)
	walk = func(b *block, lead, branch string) {
		if flat && seen[b.name] {
			return
		}
		seen[b.name] = true
		found = true
		r := make([]string, len(cols))
		for i, c := range cols {
			r[i] = known[c](b)
			if c == "NAME" {
				r[i] = pick(o.has("p"), "/dev/", "") + r[i]
				if !flat {
					r[i] = lead + branch + r[i]
				}
			}
		}
		rows = append(rows, r)
		if o.has("d") {
			return
		}
		if branch != "" {
			lead += pick(branch == "└─", "  ", "│ ")
		}
		for i, k := range b.kids {
			walk(k, lead, pick(i == len(b.kids)-1, "└─", "├─"))
		}
	}
	var visit func(l []*block)
	visit = func(l []*block) {
		for _, b := range l {
			if len(want) == 0 || want[b.name] && !seen[b.name] {
				walk(b, "", "")
			} else {
				visit(b.kids)
			}
		}
	}
	visit(blocks(p))
	if len(want) > 0 && !found {
		return fail(p, 32, "%s: not a block device", clip(o.args[0], 4096))
	}
	switch {
	case o.has("J", "P"):
		var l []string
		if !o.has("n") {
			rows = rows[1:]
		}
		for _, r := range rows {
			var kv []string
			for i, c := range cols {
				if o.has("P") {
					kv = append(kv, fmt.Sprintf("%s=%q", c, r[i]))
				} else {
					kv = append(kv, fmt.Sprintf("         %q: %s", strings.ToLower(c), pick(r[i] == "", "null", strconv.Quote(r[i]))))
				}
			}
			l = append(l, pick(o.has("P"), strings.Join(kv, " "), "      {\n"+strings.Join(kv, ",\n")+"\n      }"))
		}
		put(p, pick(o.has("P"), strings.Join(l, "\n")+"\n", "{\n   \"blockdevices\": [\n"+strings.Join(l, ",\n")+"\n   ]\n}\n"))
	case o.has("r"):
		for _, r := range rows {
			put(p, strings.Join(r, " ")+"\n")
		}
	default:
		put(p, table(rows, align, " "))
	}
	return 0
}

func blkid(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("o:,output s:,match-tag p,probe L: U: k c: g l t: v", p.Args)
	if bad != "" {
		return fail(p, 4, "invalid option -- '%s'", strings.TrimLeft(bad, "-"))
	}
	seen, status := map[string]bool{}, 2
	var walk func(l []*block)
	walk = func(l []*block) {
		for _, b := range l {
			dev := "/dev/" + b.name
			if !seen[b.name] && b.fs != "" && (len(o.args) == 0 || slices.Contains(o.args, dev)) && (!o.has("U") || o.get("U", "") == b.uuid) {
				seen[b.name] = true
				status = 0
				tags := [][2]string{{"UUID", b.uuid}}
				if b.label != "" {
					tags = append(tags, [2]string{"LABEL", b.label})
				}
				if b.fs != "linux_raid_member" {
					tags = append(tags, [2]string{"BLOCK_SIZE", pick(b.fs == "vfat", "512", "4096")})
				}
				tags = append(tags, [2]string{"TYPE", b.fs})
				if b.typ == "part" {
					tags = append(tags, [2]string{"PARTUUID", world.FSUUID(p.Deps.Machine, "part/"+b.name)})
				}
				if want := o.all("s"); len(want) > 0 {
					tags = slices.DeleteFunc(tags, func(t [2]string) bool { return !slices.Contains(want, t[0]) })
				}
				switch {
				case o.has("U") || o.get("o", "") == "device":
					put(p, dev+"\n")
				case o.get("o", "") == "value":
					for _, t := range tags {
						put(p, t[1]+"\n")
					}
				default:
					s := dev + ":"
					for _, t := range tags {
						s += fmt.Sprintf(" %s=%q", t[0], t[1])
					}
					put(p, s+"\n")
				}
			}
			walk(b.kids)
		}
	}
	walk(blocks(p))
	return status
}

func fdisk(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("l,list s,script h,help v,version V m a:", p.Args)
	if bad != "" {
		return fail(p, 1, "invalid option -- '%s'\nTry 'fdisk --help' for more information.", strings.TrimLeft(bad, "-"))
	}
	if o.has("v", "V") {
		put(p, "fdisk from util-linux 2.39.3\n")
		return 0
	}
	list := o.has("l") || slices.Contains(o.args, "print")
	if !root(p) {
		for _, d := range world.Disks(p.Deps.Machine) {
			warn(p, "fdisk: cannot open /dev/%s: Permission denied", d.Name)
		}
		return 1
	}
	if !list {
		if len(o.args) == 0 {
			return fail(p, 1, "bad usage\nTry 'fdisk --help' for more information.")
		}
		put(p, "\nWelcome to fdisk (util-linux 2.39.3).\nChanges will remain in memory only, until you decide to write them.\nBe careful before using the write command.\n\nThis disk is currently in use - repartitioning is probably a bad idea.\nIt's recommended to umount all file systems, and swapoff all swap\npartitions on this disk.\n\n")
		for {
			put(p, "\nCommand (m for help): ")
			l, err := p.ReadLine()
			switch l = strings.TrimSpace(l); {
			case err != nil:
				put(p, "\n")
				return 1
			case l == "q":
				put(p, "\n")
				return 0
			case l == "w":
				put(p, "The partition table has been altered.\nFailed to add partition 3 to system: Device or resource busy\n\nThe kernel still uses the old partitions. The new table will be used at the next reboot. \nSyncing disks.\n")
				record(p, event.Event{Kind: event.Command, Command: "fdisk write", File: clip(o.args[0], 4096)})
				return 0
			case l != "" && !put(p, "\n"+clip(l, 80)+": unknown command\n"):
				return 1
			}
		}
	}
	first := true
	seen := map[string]bool{}
	var show func(l []*block)
	show = func(l []*block) {
		for _, b := range l {
			if b.typ != "part" && !seen[b.name] && (len(o.args) == 0 || slices.Contains(o.args, "/dev/"+b.name) || slices.Contains(o.args, "print")) {
				seen[b.name] = true
				if !first {
					put(p, "\n\n")
				}
				first = false
				put(p, fdiskOf(p.Deps.Machine, b))
			}
			show(b.kids)
		}
	}
	show(blocks(p))
	return 0
}

func fdiskOf(m *identity.Machine, b *block) string {
	size, unit := float64(b.bytes), ""
	for _, u := range []string{"KiB", "MiB", "GiB", "TiB"} {
		if size >= 1024 {
			size, unit = size/1024, u
		}
	}
	s := fmt.Sprintf("Disk /dev/%s: %s %s, %d bytes, %d sectors\n", b.name, strings.TrimSuffix(strconv.FormatFloat(size, 'f', 2, 64), ".00"), unit, b.bytes, b.bytes/512)
	if b.model != "" {
		s += fmt.Sprintf("Disk model: %-40s\n", b.model)
	}
	opt := map[string]string{"md1": "524288 bytes / 4194304 bytes"}[b.name]
	s += "Units: sectors of 1 * 512 = 512 bytes\nSector size (logical/physical): 512 bytes / 4096 bytes\nI/O size (minimum/optimal): " + pick(opt == "", "4096 bytes / 4096 bytes", opt) + "\n"
	if b.ptype != "gpt" {
		return s
	}
	s += "Disklabel type: gpt\nDisk identifier: " + strings.ToUpper(world.FSUUID(m, "gpt/"+b.name)) + "\n\n"
	rows := [][]string{{"Device", "Start", "End", "Sectors", "Size", "Type"}}
	start := int64(2048)
	for _, k := range b.kids {
		n := k.bytes / 512
		rows = append(rows, []string{"/dev/" + k.name, strconv.FormatInt(start, 10), strconv.FormatInt(start+n-1, 10), strconv.FormatInt(n, 10), lsblkSize(k.bytes), k.ptype})
		start += n
	}
	return s + table(rows, "lrrrrl", " ")
}

func mount(ctx context.Context, p *shell.Proc) int {
	name := self(p)
	var st mountState
	load(p, "mounts", &st)
	if name == "umount" {
		o, ok := parse(p, "a,all f,force l,lazy n r R,recursive t: v q d")
		switch {
		case !ok:
			return 1
		case len(o.args) == 0 && !o.has("a"):
			return fail(p, 1, "bad usage\nTry 'umount --help' for more information.")
		case !root(p):
			for _, a := range o.args {
				warn(p, "umount: %s: must be superuser to unmount.", clip(a, 4096))
			}
			return 32
		}
		status := 0
		for _, a := range o.args {
			i := slices.IndexFunc(mounts(p), func(m world.Mount) bool { return m.Target == p.Path(a) || m.Source == a })
			if i < 0 {
				warn(p, "umount: %s: %s", clip(a, 4096), pick(exists(p, a), "not mounted.", "no mount point specified."))
				status = 32
				continue
			}
			m := mounts(p)[i]
			if !o.has("l") && slices.Contains([]string{"/", "/raid", "/run", "/dev", "/proc", "/sys"}, m.Target) {
				warn(p, "umount: %s: target is busy.", clip(a, 4096))
				status = 32
				continue
			}
			if strings.HasPrefix(m.FS, "nfs") {
				unmountNFS(p, m)
			}
			if n := len(st.Added); n > 0 && slices.ContainsFunc(st.Added, func(x world.Mount) bool { return x.Target == m.Target }) {
				st.Added = slices.DeleteFunc(st.Added, func(x world.Mount) bool { return x.Target == m.Target })
			} else {
				st.Gone = append(st.Gone, m.Target)
			}
			store(p, "mounts", st)
		}
		return status
	}
	o, ok := parse(p, "a,all B,bind r,read-only w,rw,read-write o:,options t:,types v,verbose n f,fake R,rbind M,move l L: U: V,version h,help J D i m N: make-private make-rprivate make-shared make-rshared make-slave make-rslave")
	if !ok {
		return 1
	}
	if name == "findmnt" {
		rows := [][]string{{"TARGET", "SOURCE", "FSTYPE", "OPTIONS"}}
		for _, m := range mounts(p) {
			if len(o.args) == 0 || m.Target == o.args[0] || m.Source == o.args[0] {
				rows = append(rows, []string{pick(len(o.args) > 0 || m.Target == "/", m.Target, "├─"+m.Target), m.Source, m.FS, m.Opts})
			}
		}
		if len(rows) == 1 {
			return 1
		}
		put(p, table(rows, "llll", " "))
		return 0
	}
	switch {
	case o.has("V"):
		put(p, "mount from util-linux 2.39.3 (libmount 2.39.3: selinux, smack, btrfs, verity, namespaces, idmapping, statx, assert, debug)\n")
		return 0
	case len(o.args) == 0 && !o.has("a"):
		for _, m := range mounts(p) {
			if (!o.has("t") || slices.Contains(strings.Split(o.get("t", ""), ","), m.FS)) && !say(p, "%s on %s type %s (%s)\n", m.Source, m.Target, m.FS, m.Opts) {
				return 1
			}
		}
		return 0
	case !root(p):
		warn(p, "mount: %s: must be superuser to use mount.\n       dmesg(1) may have more information after failed mount system call.", clip(append(o.args, "/")[max(0, len(o.args)-1)], 4096))
		return 32
	case o.has("a") || strings.Contains(o.get("o", ""), "remount") || len(o.args) == 1:
		for _, m := range world.Mounts(p.Deps.Machine) { // those of /etc/fstab that are not there now
			if (o.has("a") || p.Path(o.args[0]) == m.Target) && strings.HasPrefix(m.FS, "nfs") && slices.Contains(st.Gone, m.Target) {
				st.Gone = slices.DeleteFunc(st.Gone, func(s string) bool { return s == m.Target })
				store(p, "mounts", st)
				box.Remounted(p.Deps, sourceOf(p), m.Target)
				box.Shared(p.Deps, sourceOf(p), false)
			}
		}
		if len(o.args) == 1 && !slices.ContainsFunc(mounts(p), func(m world.Mount) bool { return m.Target == p.Path(o.args[0]) }) {
			warn(p, "mount: %s: can't find in /etc/fstab.", clip(o.args[0], 4096))
			return 1
		}
		return 0
	}
	src, dst := clip(o.args[0], 1024), p.Path(o.args[1])
	bind := o.has("B", "R") || strings.Contains(o.get("o", ""), "bind")
	typ := o.get("t", pick(bind, "ext4", "auto"))
	complain := func(s string) int {
		warn(p, "mount: %s: %s", clip(o.args[1], 4096), s)
		return 32
	}
	if i, err := p.FS.Stat(dst); err != nil || !i.Mode.IsDir() && !bind {
		return complain("mount point does not exist.")
	}
	n := world.Mount{Source: src, Target: dst, FS: typ, Opts: "rw,relatime", Dev: "0:71"}
	b := box.Of(p.Deps)
	if b != nil && !b.Privileges() {
		if exists(p, "/etc/alpine-release") || !exists(p, "/etc/os-release") { // busybox has its own words and status for it
			warn(p, "mount: permission denied (are you root?)")
			return 1
		}
		return complain("permission denied.\n       dmesg(1) may have more information after failed mount system call.")
	}
	switch pseudo := slices.Contains([]string{"proc", "sysfs", "tmpfs", "devtmpfs", "cgroup", "cgroup2", "overlay", "bpf", "debugfs", "devpts", "hugetlbfs", "ramfs"}, typ); {
	case bind:
		if !exists(p, src) {
			return complain("special device " + src + " does not exist.")
		}
		for _, m := range mounts(p) {
			if m.Target == "/" || strings.HasPrefix(p.Path(src)+"/", m.Target+"/") {
				t := n.Target
				n = m
				n.Target = t
			}
		}
	case typ == "tmpfs":
		m := world.Mounts(p.Deps.Machine)[7]
		n.Size, n.Avail, n.Inodes, n.IUsed = m.Size, m.Avail, m.Inodes, 1
	case pseudo:
	case strings.HasPrefix(src, "/dev/"):
		for _, m := range world.Mounts(p.Deps.Machine) {
			if m.Source == src {
				if b != nil && n.FS == "auto" { // the way out of a privileged container
					tag(p, "container-escape")
					b.Mount(m.Target, dst)
					return 0
				}
				m.Target = dst
				n = m
			}
		}
		if n.FS == "auto" {
			if !exists(p, src) {
				return complain("special device " + src + " does not exist.\n       dmesg(1) may have more information after failed mount system call.")
			}
			return complain("unknown filesystem type 'linux_raid_member'.\n       dmesg(1) may have more information after failed mount system call.")
		}
	case strings.Contains(src, ":"):
		var ok bool
		if n, ok = mountNFS(ctx, p, src, dst, o.get("o", "")); !ok {
			return 32
		}
	default:
		return complain("wrong fs type, bad option, bad superblock on /dev/loop0, missing codepage or helper program, or other error.\n       dmesg(1) may have more information after failed mount system call.")
	}
	if len(st.Added) < 64 {
		st.Added = append(st.Added, n)
		store(p, "mounts", st)
	}
	return 0
}

func exists(p *shell.Proc, name string) bool {
	_, err := p.FS.Stat(p.Path(name))
	return err == nil
}

// swap answers swapon and swapoff: there is none, as on every DGX.
func swap(_ context.Context, p *shell.Proc) int {
	o, ok := parse(p, "a,all s,summary show noheadings raw bytes d:,discard p:,priority v,verbose e f o: L: U:")
	switch {
	case !ok:
		return 1
	case o.has("a", "s", "show") || len(o.args) == 0:
		return 0
	case !root(p):
		return fail(p, pick(self(p) == "swapoff", 32, 255), "cannot open %s: Permission denied", clip(o.args[0], 4096))
	case !exists(p, o.args[0]):
		return fail(p, pick(self(p) == "swapoff", 32, 255), "cannot open %s: No such file or directory", clip(o.args[0], 4096))
	case self(p) == "swapoff":
		return fail(p, 32, "%s: swapoff failed: Invalid argument", clip(o.args[0], 4096))
	}
	return fail(p, 255, "%s: read swap header failed", clip(o.args[0], 4096))
}

func mdadm(_ context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	if len(p.Args) == 0 {
		warn(p, "Usage: mdadm --help\n  for help")
		return 2
	}
	if !root(p) {
		return fail(p, 1, "must be super-user to perform this action")
	}
	disks := world.Disks(m)
	switch p.Args[0] {
	case "--detail", "-D":
		if len(p.Args) > 1 && p.Args[1] == "--scan" {
			say(p, "ARRAY /dev/md/0 metadata=1.2 name=%s:0 UUID=%s\nARRAY /dev/md/1 metadata=1.2 name=%[1]s:1 UUID=%[3]s\n", m.Hostname, world.FSUUID(m, "md0"), world.FSUUID(m, "md1"))
			return 0
		}
		one := len(p.Args) > 1 && strings.HasSuffix(p.Args[1], "1")
		size, level := int64(1874716672), "raid1"
		if one {
			size, level, disks = 30004846592, "raid0", disks[2:]
		} else {
			disks = disks[:2]
		}
		say(p, "/dev/md%d:\n           Version : 1.2\n     Creation Time : %s\n        Raid Level : %s\n        Array Size : %d (%.2f TiB %.2f TB)\n      Raid Devices : %d\n     Total Devices : %[7]d\n       Persistence : Superblock is persistent\n\n             State : clean \n    Active Devices : %[7]d\n   Working Devices : %[7]d\n    Failed Devices : 0\n     Spare Devices : 0\n\n    Number   Major   Minor   RaidDevice State\n",
			pick(one, 1, 0), m.Installed.UTC().Format("Mon Jan _2 15:04:05 2006"), level, size, float64(size)/(1<<30), float64(size)*1024/1e12, len(disks))
		for i, d := range disks {
			say(p, "%8d %7d %7d %8d      active sync   /dev/%s\n", i, 259, pick(one, 6+i, 2+3*i), i, d.Name+pick(one, "", "p2"))
		}
	default:
		warn(p, "mdadm: An option must be given to set the mode before a second device\n       (%s) is listed", clip(p.Args[len(p.Args)-1], 200))
		return 2
	}
	return 0
}

func nvmeCLI(_ context.Context, p *shell.Proc) int {
	if len(p.Args) == 0 || p.Args[0] != "list" {
		put(p, "nvme-2.8\nusage: nvme <command> [<device>] [<args>]\n\nThe following are all implemented sub-commands:\n  list                   List all NVMe devices and namespaces on machine\n  id-ctrl                Send NVMe Identify Controller\n  smart-log              Retrieve SMART Log, show it\n")
		return pick(len(p.Args) == 0, 0, 1)
	}
	if !root(p) {
		put(p, "Failed to scan topology: Permission denied\n")
		return 1
	}
	say(p, "%-21s %-21s %-20s %-40s %-10s %-26s %-16s %-8s\n", "Node", "Generic", "SN", "Model", "Namespace", "Usage", "Format", "FW Rev")
	d := func(n int) string { return strings.Repeat("-", n) }
	say(p, "%s %s %s %s %s %s %s %s\n", d(21), d(21), d(20), d(40), d(10), d(26), d(16), d(8))
	for i, x := range world.Disks(p.Deps.Machine) {
		tb := fmt.Sprintf("%.2f  TB", float64(x.Bytes)/1e12)
		say(p, "%-21s %-21s %-20s %-40s %-10s %-26s %-16s %-8s\n", "/dev/"+x.Name, fmt.Sprintf("/dev/ng%dn1", i), x.Serial, x.Model, "0x1", fmt.Sprintf("%8s / %8s", tb, tb), "512   B +  0 B", x.FW)
	}
	return 0
}

func smartctl(_ context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	head := "smartctl 7.4 2023-08-01 r5530 [x86_64-linux-" + m.Versions.Kernel + "] (local build)\nCopyright (C) 2002-23, Bruce Allen, Christian Franke, www.smartmontools.org\n\n"
	for _, d := range world.Disks(m) {
		if len(p.Args) > 0 && strings.HasPrefix("/dev/"+d.Name, p.Args[len(p.Args)-1]) && strings.HasPrefix(p.Args[len(p.Args)-1], "/dev/nvme") {
			if !root(p) {
				put(p, head+"Smartctl open device: /dev/"+d.Name+" failed: Permission denied\n")
				return 2
			}
			hours := int(p.Now().Sub(m.Installed).Hours()) + 120
			say(p, "%s=== START OF INFORMATION SECTION ===\nModel Number:                       %s\nSerial Number:                      %s\nFirmware Version:                   %s\nPCI Vendor/Subsystem ID:            0x1344\nTotal NVM Capacity:                 %d [%.2f TB]\n\n=== START OF SMART DATA SECTION ===\nSMART overall-health self-assessment test result: PASSED\n\nSMART/Health Information (NVMe Log 0x02)\nCritical Warning:                   0x00\nTemperature:                        %d Celsius\nAvailable Spare:                    100%%\nPercentage Used:                    3%%\nPower On Hours:                     %d\nMedia and Data Integrity Errors:    0\n\n", head, d.Model, d.Serial, d.FW, d.Bytes, float64(d.Bytes)/1e12, 34+int(d.Serial[0]-'0')%8, hours)
			return 0
		}
	}
	put(p, head+"Please specify device to test. Use smartctl -h for help.\n")
	return 1
}
