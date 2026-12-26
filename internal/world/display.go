package world

import (
	"encoding/hex"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// displayFiles are what an X server leaves on the disk while it runs: its socket, its lock, the key and the log.
func (b *builder) displayFiles(pid int) {
	t, m := b.t, b.m
	at := m.Boot.Add(41 * time.Second)
	t.Add("/tmp/.X11-unix/X0", &vfs.Node{Mode: fs.ModeSocket | 0o777, MTime: at})
	t.File("/tmp/.X0-lock", 0o444, at, fmt.Sprintf("%10d\n", pid))
	t.Dir("/run/lightdm", 0o711, at)
	t.Dir("/run/lightdm/root", 0o700, at)
	cookie, _ := hex.DecodeString(m.Own().Hex("x11/cookie", 32))
	t.File("/run/lightdm/root/:0", 0o600, at, "\x01\x00\x00"+string(rune(len(m.Hostname)))+m.Hostname+"\x00\x010\x00\x12MIT-MAGIC-COOKIE-1\x00\x10"+string(cookie))
	var log strings.Builder
	for i, l := range strings.Split(strings.NewReplacer("{kernel}", "Linux "+m.Hostname+" "+m.Versions.Kernel+" "+KernelBuild+" x86_64", "{cmdline}", strings.TrimSpace(CmdLine(m)), "{at}", at.UTC().Format("Mon Jan _2 15:04:05 2006")).Replace(xorgLog), "\n") {
		if l != "" && !strings.HasPrefix(l, "\t") {
			l = fmt.Sprintf("[%10.3f] %s", 41+float64(i)*0.007, l)
		}
		log.WriteString(l + "\n")
	}
	t.File("/var/log/Xorg.0.log", 0o644, at, log.String())
}

const xorgLog = `
X.Org X Server 1.21.1.11
X Protocol Version 11, Revision 0
Current Operating System: {kernel}
Kernel command line: {cmdline}
xorg-server 2:21.1.12-1ubuntu1.9 (For technical support please see http://www.ubuntu.com/support) 
Current version of pixman: 0.42.2
	Before reporting problems, check http://wiki.x.org
	to make sure that you have the latest version.
Markers: (--) probed, (**) from config file, (==) default setting,
	(++) from command line, (!!) notice, (II) informational,
	(WW) warning, (EE) error, (NI) not implemented, (??) unknown.
(==) Log file: "/var/log/Xorg.0.log", Time: {at}
(==) Using system config directory "/usr/share/X11/xorg.conf.d"
(==) No Layout section.  Using the first Screen section.
(==) No screen section available. Using defaults.
(**) |-->Screen "Default Screen Section" (0)
(**) |   |-->Monitor "<default monitor>"
(==) No monitor specified for screen "Default Screen Section".
	Using a default monitor configuration.
(==) Automatically adding devices
(==) Automatically enabling devices
(==) Automatically adding GPU devices
(==) Max clients allowed: 256, resource mask: 0x1fffff
(II) Loader magic: 0x5b2c1f8e5020
(II) Module ABI versions:
	X.Org ANSI C Emulation: 0.4
	X.Org Video Driver: 25.2
	X.Org XInput driver : 24.4
	X.Org Server Extension : 10.0
(++) using VT number 7

(II) LoadModule: "glx"
(==) Matched modesetting as autoconfigured driver 0
(==) Matched fbdev as autoconfigured driver 1
(==) Matched vesa as autoconfigured driver 2
(II) modesetting: Driver for Modesetting Kernel Drivers: kms
(II) modeset(0): using drv /dev/dri/card0
(==) modeset(0): Depth 24, (==) framebuffer bpp 32
(==) modeset(0): RGB weight 888
(==) modeset(0): Default visual is TrueColor
(II) modeset(0): Output VGA-1 connected
(II) modeset(0): Output VGA-1 using initial mode 1024x768 +0+0
(==) modeset(0): DPI set to (96, 96)
(II) Initializing extension Generic Event Extension
(II) Initializing extension SHAPE
(II) Initializing extension MIT-SHM
(II) Initializing extension XTEST
(II) Initializing extension BIG-REQUESTS
(II) Initializing extension XKEYBOARD
(II) Initializing extension RANDR
(II) config/udev: Adding input device Power Button (/dev/input/event0)
(II) event0  - Power Button: device is a keyboard`
