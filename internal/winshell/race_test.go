package winshell

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

// Several logins of one visitor change and list the same accounts, tasks, services and registry.
func TestSessionsShareAHost(t *testing.T) {
	cmd, ps := windows(t, false), windows(t, true)
	var all sync.WaitGroup
	for _, x := range []struct {
		run func(context.Context, string)
		src string
	}{
		{cmd, `net user joe Passw0rd! /add & net localgroup administrators joe /add & net user & net user joe & net user joe /delete`},
		{cmd, `reg add HKLM\Software\Foo /v a /d b /f & reg query HKLM\Software\Foo /s & reg delete HKLM\Software\Foo /f & reg save HKLM\SAM C:\sam /y`},
		{cmd, `schtasks /create /tn t /tr cmd /sc daily /f & schtasks /run /tn t & schtasks /query & schtasks /delete /tn t /f & wmic useraccount list`},
		{cmd, `sc create s binPath= cmd & sc start s & sc query s & sc delete s & tasklist & taskkill /f /im cmd.exe & netsh advfirewall set allprofiles state off & vssadmin delete shadows /all /quiet`},
		{ps, `Get-LocalUser; New-LocalUser ann -Password (ConvertTo-SecureString x -AsPlainText -Force); Set-LocalUser ann -Password x; Disable-LocalUser ann; Get-LocalGroupMember Administrators; Remove-LocalUser ann`},
		{ps, `New-Item HKLM:\Software\Foo; Set-ItemProperty HKLM:\Software\Foo -Name a -Value b; Get-ItemProperty HKLM:\Software\*; Get-ChildItem HKLM:\Software; Remove-Item HKLM:\Software\Foo`},
		{ps, `Get-ScheduledTask; Start-ScheduledTask t; Unregister-ScheduledTask t; Get-Service; Get-Process; Get-CimInstance Win32_Process; Get-CimInstance Win32_StartupCommand; Stop-Process -Name cmd`},
		{ps, `Set-MpPreference -DisableRealtimeMonitoring $true; Add-MpPreference -ExclusionPath C:\; Get-MpPreference; Get-MpComputerStatus`},
	} {
		for range 2 {
			all.Go(func() {
				for range 8 {
					x.run(t.Context(), x.src)
				}
			})
		}
	}
	all.Wait()
}

// A line that ends in the middle of a command leaves the host's lock open for the visitor's other logins.
func TestLineThatEndsLeavesNoLock(t *testing.T) {
	ps := windows(t, true)
	for _, src := range []string{`Set-MpPreference -ExclusionPath $l`, `Add-MpPreference -ExclusionPath $l`, `Unregister-ScheduledTask $l`, `Start-ScheduledTask $l`, `Register-ScheduledTask -TaskName t; Start-ScheduledTask -TaskName $l`, `New-LocalUser u -Description $l`} {
		ps(t.Context(), `$l = @('x' * 1000) * 2000; `+src)
		done := make(chan struct{})
		go func() { ps(t.Context(), `Get-LocalUser`); close(done) }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatalf("%s: the lock is kept", src)
		}
	}
}

// A key whose letters take more bytes when they are small is listed as it was written, and ends no line.
func TestRegistryKeyThatGrows(t *testing.T) {
	var out strings.Builder
	d, _, stop := testkit.Deps()
	defer stop()
	run := func(src string) string {
		out.Reset()
		New(shell.Options{Deps: d, Sess: svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22), User: "Administrator", Stdout: &out}, false).Run(t.Context(), src)
		return out.String()
	}
	const key = `HKLM\Software\ȺȺȺȺ\ȺȺ`
	run(`reg add ` + key + ` /v a /d b /f`)
	if s := run(`reg query HKLM\Software\ȺȺȺȺ`); !strings.Contains(s, `ȺȺȺȺ\ȺȺ`) {
		t.Errorf("%q", s)
	}
}
