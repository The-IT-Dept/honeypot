package winshell

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// program is the start of an executable that is the same each time: enough for `type`, file sizes and hashes.
func exe(m *identity.Machine, name string) []byte {
	b := make([]byte, 1024)
	copy(b, "MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8\x00\x00\x00\x00\x00\x00\x00\x40")
	b[60] = 0x80
	copy(b[64:], "\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21This program cannot be run in DOS mode.\r\r\n$")
	copy(b[128:], "PE\x00\x00\x64\x86\x06\x00")
	r := m.Seed.Rand("win/exe/" + name)
	for i := 512; i < len(b); i += 8 {
		binary.LittleEndian.PutUint64(b[i:], r.Uint64())
	}
	return b
}

// system32 are programs that are on the disk but have nothing to say here. The ones that work are added to them.
var system32 = strings.Fields(`advapi32.dll amsi.dll bcrypt.dll calc.exe cmdkey.exe cmstp.exe comctl32.dll conhost.exe consent.exe control.exe crypt32.dll csrss.exe defrag.exe
	dllhost.exe dns.exe dwm.exe eventvwr.exe fodhelper.exe gdi32.dll kernel32.dll LogonUI.exe lsass.exe lsasrv.dll magnify.exe mmc.exe msi.dll msvcrt.dll netapi32.dll
	notepad.exe ntdll.dll ntoskrnl.exe nvapi64.dll nvml.dll osk.exe perfmon.exe rpcrt4.dll samlib.dll secur32.dll services.exe sethc.exe shell32.dll smss.exe spoolsv.exe svchost.exe
	taskmgr.exe user32.dll userinit.exe utilman.exe vaultcmd.exe winhttp.dll wininet.dll wininit.exe winlogon.exe ws2_32.dll`)

func buildDisk(m *identity.Machine) *vfs.Tree {
	at, boot := installed(m), BootTime(m)
	media := time.Date(2024, 4, 1, 7, 2, 14, 0, time.UTC)
	patched := boot.Add(-31 * time.Minute)
	t := vfs.NewTree(at)
	dir := func(p string, when time.Time, attr int) {
		t.Add("/C:/"+p, &vfs.Node{Mode: fs.ModeDir | 0o755, MTime: when, GID: attr})
	}
	file := func(p string, when time.Time, s string) {
		t.File("/"+p, 0o644, when, strings.ReplaceAll(s, "\n", "\r\n"))
	}
	t.Dir("/C:", 0o755, at)
	t.Dir("/D:", 0o755, at)

	dir("$Recycle.Bin", at, attrHidden|attrSystem)
	dir("inetpub", at.Add(38*time.Minute), 0)
	dir("inetpub/wwwroot", at.Add(38*time.Minute), 0)
	dir("PerfLogs", media, 0)
	dir("Program Files", patched.Add(-3*time.Hour), 0)
	for _, d := range []string{"Common Files", "Git", "NVIDIA Corporation", "OpenSSH", "PowerShell/7", "Python312", "uvnc bvba/UltraVNC", "Windows Defender", "Microsoft SQL Server/90/Shared"} {
		dir("Program Files/"+d, at.Add(3*time.Hour), 0)
	}
	dir("Program Files (x86)", at.Add(71*24*time.Hour), 0)
	dir("Program Files (x86)/Common Files", media, 0)
	dir("Program Files (x86)/Microsoft/Edge/Application", at.Add(71*24*time.Hour), 0)
	dir("ProgramData", at, attrHidden)
	dir("ProgramData/Microsoft/Windows Defender/Platform/4.18.26110.6-0", patched, 0)
	dir("ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp", at, 0)
	dir("ProgramData/ssh", at, 0)
	dir("System Volume Information", at, attrHidden|attrSystem)
	dir("Recovery", at, attrHidden|attrSystem)
	dir("Users", at.Add(2*time.Minute), 0)
	dir("Windows", boot.Add(40*time.Second), 0)
	for _, d := range []string{"System32/config", "System32/drivers/etc", "System32/Tasks", "System32/wbem", "System32/WindowsPowerShell/v1.0", "SysWOW64", "Temp", "Tasks", "Fonts", "INF", "Logs", "Prefetch", "Microsoft.NET/Framework64/v4.0.30319", "SoftwareDistribution", "WinSxS"} {
		dir("Windows/"+d, patched, 0)
	}
	big := func(p string, when time.Time, size int64, attr, owner int) {
		t.Add("/"+p, &vfs.Node{Mode: 0o644, MTime: when, Size: size, Data: exe(m, p), GID: attr, UID: owner})
	}
	big("C:/pagefile.sys", boot, 34359738368, attrHidden|attrSystem, inUse)
	big("C:/swapfile.sys", boot, 16777216, attrHidden|attrSystem, inUse)
	big("C:/DumpStack.log.tmp", boot, 12288, attrHidden|attrSystem, inUse)
	size := func(p string) int64 { return int64(48+m.Seed.Int("win/size/"+p, 700)) * 1024 }
	for name := range programs {
		if !strings.Contains(name, ".") && name != "wmic" && name != "powershell" && name != "pwsh" {
			big("C:/Windows/System32/"+name+".exe", media, size(name), 0, 0)
		}
	}
	for _, name := range system32 {
		big("C:/Windows/System32/"+name, media, size(name), 0, 0)
	}
	const step = 256 << 10 // by which hives grow
	for name, size := range map[string]int64{"SAM": 128 << 10, "SECURITY": 64 << 10, "SOFTWARE": step * int64(300+m.Seed.Int("win/software", 40)), "SYSTEM": step * int64(52+m.Seed.Int("win/system", 16)), "DEFAULT": 512 << 10} {
		big("C:/Windows/System32/config/"+name, boot, size, 0, inUse)
	}
	big("C:/Windows/System32/cmd.exe", media, 331776, 0, 0)
	big("C:/Windows/SysWOW64/cmd.exe", media, 253952, 0, 0)
	big("C:/Windows/explorer.exe", patched, 2774080, 0, 0)
	big("C:/Windows/regedit.exe", media, 389120, 0, 0)
	big("C:/Windows/notepad.exe", media, 200704, 0, 0)
	big("C:/Windows/System32/wbem/WMIC.exe", media, 577024, 0, 0)
	big("C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe", media, 454656, 0, 0)
	big("C:/Program Files/PowerShell/7/pwsh.exe", at.Add(3*time.Hour), 293944, 0, 0)
	big("C:/Program Files/Git/cmd/git.exe", at.Add(3*time.Hour), 46016, 0, 0)
	big("C:/Program Files/Python312/python.exe", at.Add(3*time.Hour), 103192, 0, 0)
	big("C:/Program Files/uvnc bvba/UltraVNC/winvnc.exe", at.Add(4*time.Hour), 2843464, 0, 0)
	big("C:/Program Files/OpenSSH/sshd.exe", at.Add(3*time.Hour), 985600, 0, 0)
	sql := strings.ReplaceAll(sqlRoot, `\`, "/") + "/MSSQL"
	big(sql+"/Binn/sqlservr.exe", at.Add(5*time.Hour), 744352, 0, 0)
	for _, db := range []string{"master.mdf", "mastlog.ldf", "tempdb.mdf", "RenderQueue.mdf", "RenderQueue_log.ldf"} {
		big(sql+"/DATA/"+db, boot.Add(time.Hour), 8<<20, 0, inUse)
	}
	file("C:/Windows/win.ini", media, "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]\n[Mail]\nMAPI=1\n")
	file("C:/Windows/system.ini", media, "; for 16-bit app support\n[386Enh]\nwoafont=dosapp.fon\nEGA80WOA.FON=EGA80WOA.FON\nEGA40WOA.FON=EGA40WOA.FON\nCGA80WOA.FON=CGA80WOA.FON\nCGA40WOA.FON=CGA40WOA.FON\n\n[drivers]\nwave=mmdrv.dll\ntimer=timer.drv\n\n[mci]\n")
	file("C:/Windows/System32/drivers/etc/hosts", at, "# Copyright (c) 1993-2009 Microsoft Corp.\n#\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\n#\n# This file contains the mappings of IP addresses to host names. Each\n# entry should be kept on an individual line. The IP address should\n# be placed in the first column followed by the corresponding host name.\n# The IP address and the host name should be separated by at least one\n# space.\n#\n# Additionally, comments (such as these) may be inserted on individual\n# lines or following the machine name denoted by a '#' symbol.\n\n# localhost name resolution is handled within DNS itself.\n#\t127.0.0.1       localhost\n#\t::1             localhost\n"+
		fmt.Sprintf("%s\t%s\t%s\n", m.PrivateIP, m.FQDN(), m.Hostname))
	file("C:/inetpub/wwwroot/iisstart.htm", at.Add(38*time.Minute), "<!DOCTYPE html>\n<html>\n<head>\n<title>IIS Windows Server</title>\n</head>\n<body>\n<div id=\"container\">\n<a href=\"http://go.microsoft.com/fwlink/?linkid=66138&amp;clcid=0x409\"><img src=\"iisstart.png\" alt=\"IIS\" width=\"960\" height=\"600\" /></a>\n</div>\n</body>\n</html>\n")

	profile(t, "Public", at.Add(2*time.Minute))
	profile(t, "Default", media)
	profile(t, "Administrator", at.Add(9*time.Minute))
	render := renderUser(m)
	profile(t, render, at.Add(3*time.Hour))
	desk := "C:/Users/Administrator/Desktop/"
	when := func(label string) time.Time {
		return at.Add(time.Duration(24*3600+m.Seed.Int("win/file/"+label, max(1, int(boot.Sub(at).Seconds())-24*3600))) * time.Second)
	}
	word := baitPassword
	file(desk+"passwords.txt", when("passwords"), fmt.Sprintf("DON'T DELETE - move to the vault when somebody has time!!\n\nlocal admin (all render boxes)\n  Administrator / %s\n\nrender queue\n  %s\\%s / %s\n\nSQL (RenderQueue)\n  sa / %s\n\niDRAC\n  root / %s\n\nNAS  \\\\"+m.Story.Host("files")+".%s\\projects\n  backup / %s\n",
		word(m, "admin"), m.WinDomain, render, word(m, "render"), word(m, "sa"), word(m, "idrac"), Domain(m), word(m, "nas")))
	file(desk+m.Hostname+".rdp", when("rdp"), fmt.Sprintf("screen mode id:i:2\nuse multimon:i:0\ndesktopwidth:i:2560\ndesktopheight:i:1440\nsession bpp:i:32\ncompression:i:1\nkeyboardhook:i:2\nfull address:s:%s\nusername:s:%s\\%s\npassword 51:b:01000000D08C9DDF0115D1118C7A00C04FC297EB01000000%s\nauthentication level:i:2\nprompt for credentials:i:0\nnegotiate security layer:i:1\ngatewayusagemethod:i:4\nredirectclipboard:i:1\n",
		m.WinIP, m.WinDomain, render, strings.ToUpper(m.Seed.Hex("win/rdp/a", 64)+m.Seed.Hex("win/rdp/b", 64)+m.Seed.Hex("win/rdp/c", 64))))
	file("C:/Users/Administrator/Documents/gpu-hosts.csv", when("csv"), fmt.Sprintf("name,address,role,gpus\n%s,%s,training,%d x %s\n%s,%s,render,2 x RTX PRO 6000 Blackwell\n", m.Hostname, m.PrivateIP, len(m.GPUs), m.Model, m.WinHostname, m.WinIP))
	file("C:/Users/Administrator/Documents/onboarding notes.txt", when("notes"), "1. RDP in as Administrator, join the queue with add-node.ps1\n2. TCC mode is not supported on these cards: leave WDDM on\n3. Models live on D:\\Models, never on C:\n4. If the worker hangs restart it from Task Manager, session 2\n")
	file("C:/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", boot.Add(26*time.Hour),
		"nvidia-smi\nGet-Service MSSQLSERVER\ncd D:\\Projects\ngit pull\n.\\scripts\\add-node.ps1 -Name "+m.WinHostname+"\nnet use Z: \\\\"+m.Story.Host("files")+"."+Domain(m)+"\\projects /user:backup "+word(m, "nas")+"\nTest-NetConnection "+m.PrivateIP.String()+" -Port 22\nRestart-Service uvnc_service\n")
	big("C:/Users/Administrator/NTUSER.DAT", boot, 2<<20, attrHidden, inUse)
	big("C:/Users/Administrator/Downloads/582.99-quadro-rtx-desktop-notebook-winserver-64bit-international-dch-whql.exe", at.Add(3*time.Hour), 921487360, 0, 0)

	file("D:/Projects/worker.toml", when("toml"), fmt.Sprintf("[queue]\ndsn = \"mssql://render_app:%s@%s/RenderQueue\"\npoll_seconds = 5\n\n[gpu]\ndevices = [0, 1]\nbackend = \"optix\"\n\n[storage]\nroot = \"D:\\\\Projects\\\\output\"\n", word(m, "app"), m.WinHostname))
	file("D:/Projects/scripts/cleanup.ps1", when("cleanup"), "Get-ChildItem D:\\Projects\\output -Recurse |\n  Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } |\n  Remove-Item -Force\n")
	file("D:/Projects/scripts/add-node.ps1", when("node"), "param([string]$Name)\n$q = 'INSERT INTO nodes(name, gpus) VALUES (N''' + $Name + ''', 2)'\nInvoke-Sqlcmd -ServerInstance . -Database RenderQueue -Query $q\n")
	for i, f := range []string{"shot_010_lighting_v014.exr", "shot_010_lighting_v015.exr", "shot_020_fx_v003.exr", "turntable_v022.mp4"} {
		big("D:/Projects/output/"+f, when(f), int64(90_000_000+m.Seed.Int("win/out/"+fmt.Sprint(i), 500_000_000)), 0, 0)
	}
	t.Dir("/D:/Models", 0o755, when("models"))
	for _, f := range []struct {
		n string
		g float64
	}{{"flux.1-dev.safetensors", 23.8}, {"Qwen3-32B-Q8_0.gguf", 34.8}, {"sd3.5_large.safetensors", 16.5}} {
		big("D:/Models/"+f.n, when(f.n), int64(f.g*1e9)+int64(m.Seed.Int("win/model/"+f.n, 1e7)), 0, 0)
	}
	t.Dir("/D:/Backups", 0o755, when("backups"))
	big("D:/Backups/RenderQueue_full.bak", boot.Add(49*time.Hour), 734003200, 0, 0)
	t.Dir("/D:/venvs/render/Scripts", 0o755, at.Add(5*time.Hour))
	big("D:/venvs/render/Scripts/python.exe", at.Add(5*time.Hour), 270104, 0, 0)
	return t.Freeze()
}

// profile adds a user's directories.
func profile(t *vfs.Tree, name string, at time.Time) {
	home := "/C:/Users/" + name
	t.Dir(home, 0o755, at)
	for _, d := range profileDirs(name) {
		t.Dir(home+"/"+d, 0o755, at)
	}
	attr := func(d string, a int) {
		t.Add(home+"/"+d, &vfs.Node{Mode: fs.ModeDir | 0o755, MTime: at, GID: a})
	}
	if name == "Default" || name == "Public" {
		t.Add(home, &vfs.Node{Mode: fs.ModeDir | 0o755, MTime: at, GID: map[string]int{"Default": attrHidden, "Public": 0}[name]})
	}
	if name != "Public" {
		attr("AppData", attrHidden)
	}
}

func profileDirs(name string) []string {
	if name == "Public" {
		return []string{"Desktop", "Documents", "Downloads", "Libraries", "Music", "Pictures", "Videos"}
	}
	return []string{"AppData/Local/Temp", "AppData/LocalLow", "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup", "Contacts", "Desktop", "Documents", "Downloads", "Favorites", "Links", "Music", "Pictures", "Saved Games", "Searches", "Videos"}
}
