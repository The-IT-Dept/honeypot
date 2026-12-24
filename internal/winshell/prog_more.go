package winshell

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

func init() {
	maps.Copy(programs, map[string]program{"forfiles": forFiles, "tftp": tftp, "wbadmin": wbAdmin, "dism": dism, "fltmc": fltMC, "driverquery": driverQuery, "mountvol": mountVol, "esentutl": esentUtl, "winrs": winRS})
}

var hexByte = regexp.MustCompile(`0x[0-9A-Fa-f]{2}`)

// forFiles runs a command for each file: a way round rules that forbid cmd.exe.
func forFiles(c *call) int {
	dir, mask, cmd, deep := ".", "*", `cmd /c echo @file`, false
	for i := 0; i < len(c.args); i++ {
		next := func() string {
			if i++; i < len(c.args) {
				return c.args[i]
			}
			return ""
		}
		switch strings.ToLower(c.args[i]) {
		case "/p", "-p":
			dir = next()
		case "/m", "-m":
			mask = next()
		case "/c", "-c":
			cmd = next()
		case "/d", "-d":
			_ = next()
		case "/s", "-s":
			deep = true
		default:
			return c.fail("ERROR: Invalid argument/option - '" + c.args[i] + "'.\nType \"FORFILES /?\" for usage.\n")
		}
	}
	root := c.path(dir)
	if _, i, err := c.disk.Find(root); err != nil || !i.Mode.IsDir() {
		return c.fail("ERROR: The directory name is invalid.\n")
	}
	dirs := []string{root}
	if deep {
		dirs = c.tree(root)
	}
	cmd = hexByte.ReplaceAllStringFunc(cmd, func(s string) string { b, _ := hex.DecodeString(s[2:]); return string(b) })
	n := 0
	for _, d := range dirs {
		for _, f := range c.glob(strings.TrimSuffix(d, `\`) + `\` + mask) {
			i := f.info
			ext := path.Ext(i.Name)
			q := func(s string) string { return `"` + s + `"` }
			line := strings.NewReplacer("@path", q(WinPath(i.Path)), "@file", q(i.Name), "@fname", q(strings.TrimSuffix(i.Name, ext)), "@ext", q(strings.TrimPrefix(ext, ".")), "@isdir", map[bool]string{true: "TRUE", false: "FALSE"}[i.Mode.IsDir()],
				"@fsize", strconv.FormatInt(i.Len(), 10), "@fdate", i.MTime.Format("1/2/2006"), "@ftime", i.MTime.Format("3:04:05 PM"), "@relpath", q(`.\`+i.Name)).Replace(cmd)
			if n++; n == 1 {
				c.print("\n")
			}
			_, run := c.prepare(line, c.stdio)
			run()
		}
	}
	if n == 0 {
		return c.fail("ERROR: Files of type \"" + mask + "\" not found.\n")
	}
	return 0
}

func tftp(c *call) int {
	_, rest := flags(c.args)
	if len(rest) < 3 {
		return c.fail("\nTransfers files to and from a remote computer running the TFTP service.\n\nTFTP [-i] host [GET | PUT] source [destination]\n\n")
	}
	file := path.Base(strings.ReplaceAll(rest[2], `\`, "/"))
	if len(rest) > 3 {
		file = rest[3]
	}
	method := strings.ToUpper(rest[1])
	if _, _, err := c.download("tftp://"+rest[0]+"/"+strings.TrimLeft(rest[2], "/"), "tftp", file, method); err == errNoName { //nolint:errorlint // download returns it as it is
		return c.fail("tftp: bad address: " + rest[0] + "\n")
	}
	return c.fail("Timeout occurred\n\nConnect request failed\n")
}

func wbAdmin(c *call) int {
	a := lower(strings.Join(c.args, " "))
	c.print("wbadmin 1.0 - Backup command-line tool\n(C) Copyright Microsoft Corporation. All rights reserved.\n\n")
	switch {
	case strings.HasPrefix(a, "delete"):
		c.sess.Tag("ransomware")
		c.b.sleep(1500 * time.Millisecond)
		if strings.HasPrefix(a, "delete catalog") {
			c.print("The backup catalog has been successfully deleted.\n")
			return 0
		}
		return c.fail("ERROR - No backups found.\n")
	case strings.HasPrefix(a, "get versions"), strings.HasPrefix(a, "get status"), strings.HasPrefix(a, "get disks"):
		return c.fail("ERROR - No backup was found.\n")
	}
	return c.fail("ERROR - Command incomplete.\nFor more information, type WBADMIN HELP.\n")
}

func dism(c *call) int {
	c.print("\nDeployment Image Servicing and Management tool\nVersion: 10.0.26100.1150\n\n")
	a := lower(strings.Join(c.args, " "))
	if a == "" || !strings.Contains(a, "/online") {
		return c.fail("\nError: 87\n\nAn /Online or /Image option is required to service an image.\nTo service the running operating system, use the /Online option.\n\nThe DISM log file can be found at C:\\Windows\\Logs\\DISM\\dism.log\n")
	}
	c.print("Image Version: " + Build + "\n\n")
	bar := "\n[==========================100.0%==========================] \n"
	c.b.sleep(3 * time.Second)
	switch {
	case strings.Contains(a, "/enable-feature"), strings.Contains(a, "/add-capability"):
		c.print("Enabling feature(s)" + bar)
	case strings.Contains(a, "/disable-feature"):
		if strings.Contains(a, "defender") {
			c.sess.Tag("defence-evasion")
		}
		c.print("Disabling feature(s)" + bar)
	}
	c.print("The operation completed successfully.\n")
	return 0
}

func fltMC(c *call) int {
	a := lower(strings.Join(c.args, " "))
	if strings.HasPrefix(a, "unload") || strings.HasPrefix(a, "detach") {
		c.sess.Tag("defence-evasion")
		return 0
	}
	c.print("\nFilter Name                     Num Instances    Altitude    Frame\n------------------------------  -------------  ------------  -----\n")
	for _, f := range []struct {
		name     string
		n        int
		altitude string
	}{{"bindflt", 1, "409800"}, {"UCPD", 4, "385250.5"}, {"WdFilter", 4, "328010"}, {"storqosflt", 0, "244000"}, {"wcifs", 0, "189900"}, {"CldFlt", 0, "180451"}, {"bfs", 6, "150000"}, {"FileCrypt", 0, "141100"}, {"luafv", 1, "135000"}, {"npsvctrig", 1, "46000"}, {"Wof", 2, "40700"}} {
		c.print(fmt.Sprintf("%-30s  %8d       %-12s    0\n", f.name, f.n, f.altitude))
	}
	return 0
}

func driverQuery(c *call) int {
	rows := [][]string{}
	for _, d := range [][2]string{{"1394ohci", "1394 OHCI Compliant Host Co"}, {"ACPI", "Microsoft ACPI Driver"}, {"AFD", "Ancillary Function Driver f"}, {"disk", "Disk Driver"}, {"HTTP", "HTTP Service"}, {"ixgbs", "Intel(R) Ethernet 10G Drive"}, {"KSecDD", "KSecDD"}, {"mrxsmb", "SMB MiniRedirector Wrapper "},
		{"mssmbios", "Microsoft System Management"}, {"NDIS", "NDIS System Driver"}, {"Ntfs", "Ntfs"}, {"nvlddmkm", "nvlddmkm"}, {"pci", "PCI Bus Driver"}, {"srv2", "Server SMB 2.xxx Driver"}, {"stornvme", "Microsoft Standard NVM Expr"}, {"Tcpip", "TCP/IP Protocol Driver"}, {"tcpipreg", "TCP/IP Registry Compatibili"},
		{"volmgr", "Volume Manager Driver"}, {"WdBoot", "Microsoft Defender Antiviru"}, {"WdFilter", "Microsoft Defender Antiviru"}} {
		kind := "Kernel "
		if d[0] == "mrxsmb" || d[0] == "Ntfs" || d[0] == "srv2" || d[0] == "WdFilter" {
			kind = "File System "
		}
		rows = append(rows, []string{fmt.Sprintf("%-12s", d[0]), fmt.Sprintf("%-22.22s", d[1]), fmt.Sprintf("%-13s", kind), fmt.Sprintf("%-22s", "")})
	}
	c.table([]string{"Module Name ", "Display Name          ", "Driver Type  ", "Link Date             "}, rows)
	return 0
}

func mountVol(c *call) int {
	if len(c.args) > 0 {
		return 0
	}
	c.print("Creates, deletes, or lists a volume mount point.\n\nMOUNTVOL [drive:]path VolumeName\nMOUNTVOL [drive:]path /D\nMOUNTVOL [drive:]path /L\nMOUNTVOL [drive:]path /P\nMOUNTVOL /R\nMOUNTVOL /N\nMOUNTVOL /E\nMOUNTVOL drive: /S\n\nPossible values for VolumeName along with current mount points are:\n\n")
	for _, d := range []string{`C:\`, `D:\`, "*** NO MOUNT POINTS ***"} {
		c.print(`    \\?\Volume{` + c.m.Seed.UUID("win/volume/"+d) + "}\\\n        " + d + "\n\n")
	}
	return 0
}

// shadow turns a path into a shadow copy to the file it is a copy of.
func shadow(p string) (string, bool) {
	low := strings.ToLower(p)
	for _, root := range []string{`\\?\globalroot\device\harddiskvolumeshadowcopy`, `\\.\globalroot\device\harddiskvolumeshadowcopy`} {
		if rest, ok := strings.CutPrefix(low, root); ok {
			if i := strings.IndexByte(rest, '\\'); i > 0 {
				return `C:` + p[len(root)+i:], true
			}
		}
	}
	return p, false
}

// takeHive copies one of the registry's files, which are in use, to where an attacker wants it. ok is false when src is
// none of them.
func (f *frame) takeHive(src, dst string) (ok bool) {
	dir, name := splitPath(clean(src))
	if !strings.EqualFold(strings.TrimSuffix(dir, `\`), `C:\Windows\System32\config`) {
		return false
	}
	key := hklm + strings.ToUpper(name)
	b, ok := f.saveKey(key, false)
	return ok && f.saveHive(key, dst, b)
}

// esentUtl copies files, also those that are in use, which is what attackers have it for.
func esentUtl(c *call) int {
	c.print("\nExtensible Storage Engine Utilities for Microsoft(R) Windows(R)\nVersion 10.0\nCopyright (C) Microsoft Corporation. All Rights Reserved.\n\n")
	src, dst, vss := "", "", false
	for i := 0; i < len(c.args); i++ {
		switch a := lower(c.args[i]); {
		case a == "/y" && i+1 < len(c.args):
			i++
			src = c.args[i]
		case a == "/d" && i+1 < len(c.args):
			i++
			dst = c.args[i]
		case strings.HasPrefix(a, "/vss"):
			vss = true
		case a[:min(len(a), 2)] == "/d" && len(a) > 2:
			dst = c.args[i][2:]
		}
	}
	if src == "" || dst == "" {
		return c.fail("Usage Error: Invalid arguments specified.\n\nDESCRIPTION:  Database utilities for the Extensible Storage Engine for Microsoft(R) Windows(R).\n\n")
	}
	c.print("Initiating COPY FILE mode...\n     Source File: " + src + "\nDestination File: " + dst + "\n\n                      Copy Progress (% complete)\n\n          0    10   20   30   40   50   60   70   80   90  100\n          |----|----|----|----|----|----|----|----|----|----|\n")
	real, old := shadow(src)
	var n int64
	if !vss && !old || !c.takeHive(real, c.path(dst)) {
		b, err := c.disk.Read(c.path(real))
		if err == nil {
			var p string
			if p, err = c.disk.Write(c.path(dst), b, false); err == nil {
				c.wroteFile(p, "esentutl")
			}
		}
		if err != nil {
			return c.fail("\nOperation terminated with error -1032 (JET_errFileAccessDenied, Cannot access file, the file is locked or in use) after 0.16 seconds.\n\n")
		}
	}
	if _, i, err := c.disk.Find(c.path(dst)); err == nil {
		n = i.Len()
	}
	c.b.sleep(400 * time.Millisecond)
	total := fmt.Sprintf("0x%x (%d) (%d MB)", n, n, n>>20)
	c.print("          ...................................................\n\n\n\tTotal bytes read                = " + total + "\n\tTotal bytes written             = " + total + "\n\nOperation completed successfully in 0.47 seconds.\n\n")
	return 0
}

// winRS runs a command on another machine. Only this one answers.
func winRS(c *call) int {
	host, user, pass := "", "", ""
	i := 0
	for ; i < len(c.args) && c.args[i] != "" && strings.ContainsRune("/-", rune(c.args[i][0])); i++ {
		k, v, _ := strings.Cut(c.args[i][1:], ":")
		switch strings.ToLower(k) {
		case "r", "remote":
			host = v
		case "u", "username":
			user = v
		case "p", "password":
			pass = v
		}
	}
	line := strings.Join(c.args[i:], " ")
	if line == "" {
		return c.fail("Winrs error:Invalid command line.\n")
	}
	h := strings.TrimPrefix(strings.TrimPrefix(host, "http://"), "https://")
	h, _, _ = strings.Cut(h, ":")
	if h == "" || c.isMe(h) {
		f := c.child()
		f.runCmd(line, c.stdio)
		return f.code
	}
	c.log(event.Event{Kind: event.Forward, Command: line, Data: map[string]any{"target": host, "type": "winrs", "user": user, "password": pass}})
	if _, err := c.address("winrs", h); err != nil {
		return c.fail("Winrs error:WinRM cannot process the request. The following error occurred while using Kerberos authentication: Cannot find the computer " + h + ". Verify that the computer exists on the network and that the name provided is spelled correctly.\n")
	}
	c.b.sleep(5 * time.Second)
	return c.fail("Winrs error:The WinRM client cannot process the request. The client cannot connect to the destination specified in the request. Verify that the service on the destination is running and is accepting requests.\n")
}

// dump makes a memory dump of a process: its header, and a size that a real one would have. Nothing is behind it. It
// returns the size, or 0 when the file cannot be made.
func (f *frame) dump(pid int, file, tool string) int64 {
	name := "lsass.exe"
	f.h.mu.Lock()
	for _, p := range f.h.procs {
		if p.pid == pid {
			name = p.name
		}
	}
	f.h.mu.Unlock()
	le := binary.LittleEndian
	b := make([]byte, 4096)
	copy(b, "MDMP\x93\xa7\x00\x00")
	le.PutUint32(b[8:], 2)                       // streams
	le.PutUint32(b[12:], 32)                     // where they are listed
	le.PutUint32(b[20:], uint32(f.now().Unix())) //nolint:gosec // until 2106
	le.PutUint64(b[24:], 0x1826)
	for i, s := range [][3]uint32{{7, 56, 64}, {4, 4, 256}} { // the system, and an empty list of modules
		for k, v := range s {
			le.PutUint32(b[32+12*i+4*k:], v)
		}
	}
	le.PutUint16(b[64:], 9) // x64
	le.PutUint16(b[66:], 6)
	b[70], b[71] = 128, 3
	le.PutUint32(b[72:], 10)
	le.PutUint32(b[80:], 26100)
	le.PutUint32(b[84:], 2)
	size := int64(46<<20) + int64(f.m.Seed.Int("win/dump/"+name, 9000))*4096
	p, err := f.disk.writeSized(f.path(file), b, size)
	if err != nil {
		return 0
	}
	f.sess.Tag("credential-theft")
	f.log(event.Event{Kind: "process.dump", File: WinPath(p), Size: size, Data: map[string]any{"process": name, "pid": pid, "tool": tool}})
	return size
}

// miniDump is what comsvcs.dll does for rundll32: "MiniDump 624 C:\x.dmp full", or #24.
func (c *call) miniDump() {
	_, rest, _ := strings.Cut(lower(c.raw), "comsvcs")
	at := strings.IndexFunc(rest, func(r rune) bool { return r == ' ' || r == ',' })
	if at < 0 {
		return
	}
	w := strings.Fields(strings.ReplaceAll(c.raw[len(c.raw)-len(rest)+at:], ",", " "))
	if len(w) < 3 {
		return
	}
	pid, err := strconv.Atoi(w[1])
	if err == nil && (strings.EqualFold(w[0], "minidump") || strings.HasPrefix(w[0], "#")) {
		c.b.sleep(700 * time.Millisecond)
		c.dump(pid, strings.Trim(w[2], `"`), "comsvcs.dll")
	}
}

// procDump is the program of that name, which attackers bring.
func (c *call) procDump() int {
	c.print("\nProcDump v11.0 - Sysinternals process dump utility\nCopyright (C) 2009-2022 Mark Russinovich and Andrew Richards\nSysinternals - www.sysinternals.com\n\n")
	_, rest := flags(c.args)
	if len(rest) == 0 {
		return 0
	}
	pid, err := strconv.Atoi(rest[0])
	if err != nil {
		name := strings.TrimSuffix(lower(rest[0]), ".exe") + ".exe"
		if pid = c.pidOf(name); pid == 4 {
			return c.fail("No process matching the specified name can be found.\nTry elevating the command prompt.\n") - 2
		}
	}
	file := strings.TrimSuffix(rest[0], ".exe") + ".exe_" + c.now().Format("060102_150405") + ".dmp"
	if len(rest) > 1 {
		if file = rest[1]; !strings.Contains(path.Base(strings.ReplaceAll(file, `\`, "/")), ".") {
			file += ".dmp"
		}
	}
	t := func() string { return "[" + c.now().Format("15:04:05") + "] " }
	c.print(t() + "Dump 1 initiated: " + c.path(file) + "\n")
	c.b.sleep(600 * time.Millisecond)
	n := c.dump(pid, file, "procdump")
	if n == 0 {
		return c.fail(t() + "Dump 1 error: Error writing dump file: 0x80070005\n")
	}
	mb := n >> 20
	c.print(fmt.Sprintf("%sDump 1 writing: Estimated dump file size is %d MB.\n%[1]sDump 1 complete: %[2]d MB written in 0.6 seconds\n%[1]sDump count reached.\n\n", t(), mb))
	return 0
}
