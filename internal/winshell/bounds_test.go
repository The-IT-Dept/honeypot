package winshell

import (
	"context"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// cases are the strings of a kind that the source has a case for.
func cases(t *testing.T, files, like string) (l []string) {
	t.Helper()
	names, err := filepath.Glob(files)
	if err != nil || len(names) == 0 {
		t.Fatal(files, err)
	}
	for _, f := range names {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range regexp.MustCompile(`(?m)^\t+case (".*"):`).FindAllStringSubmatch(string(b), -1) {
			for _, n := range regexp.MustCompile(`"(`+like+`)"`).FindAllStringSubmatch(c[1], -1) {
				l = append(l, n[1])
			}
		}
	}
	slices.Sort(l)
	return slices.DeleteFunc(slices.Compact(l), func(s string) bool { return strings.Contains(s, "sleep") })
}

func windows(t *testing.T, ps bool) func(context.Context, string) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	return func(ctx context.Context, src string) {
		New(shell.Options{Deps: d, Sess: svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22), User: "Administrator", Stdout: io.Discard}, ps).Run(ctx, src)
	}
}

func TestPowerShellIsBounded(t *testing.T) {
	members := cases(t, "psmember.go", "[a-z]+")
	names := append(members, "-replace", "-split", "-join", "-f", "-match", "-like", "-contains", "-eq", "-in", "*", "+", "..", "-as", "-is", "-band")
	for _, c := range strings.Fields("Select-Object Sort-Object Group-Object Measure-Object ForEach-Object Where-Object Out-String Format-Table Format-List ConvertTo-Json ConvertFrom-Json ConvertTo-Csv ConvertFrom-Csv ConvertTo-Html Export-Csv Select-String Out-File Set-Content Add-Content Get-Content Write-Output Write-Host Compare-Object Get-Member Tee-Object Join-Path Split-Path Get-Unique New-Object Invoke-Expression Get-Random") {
		names = append(names, "|"+c)
	}
	names = append(names, strings.Fields("[string]::Join [string]::Format [string]::Concat [string]::new [regex]::Replace [regex]::Matches [regex]::Split [convert]::ToBase64String [convert]::FromBase64String [convert]::ToInt32 [math]::Pow [Text.Encoding]::UTF8.GetBytes [Text.Encoding]::Unicode.GetString [Text.Encoding]::Unicode.GetBytes [array]::Reverse [array]::CreateInstance [enum]::GetValues [bitconverter]::ToString [uri]::EscapeDataString")...)

	l := bomb.Lang{
		Values: []string{"$s", "$s", "$l", "$w", "$d", "$h", "$b", "'a'", "''", "','", "1", "0", "-1", "2000000000", "$null", "(1..2000000000)", "'(a|b)*a{900}'", "('{0,2000000000}')", "('{0}{0}{0}{0}'*1000)", "'$0$0$0$0$0$0'", "'.*'", "{$_*2}", "{$s}", "($l*1000)", "($s*6)", "[char[]]$s", "-Depth 100", "-Unique", "-Property *", "@{n='x';e={$s}}", "-Width 2000000000", "-join"},
		Funcs:  names,
		Call: func(f string, a []string) string {
			switch {
			case f[0] == '|':
				return "(" + a[0] + " " + f + " " + strings.Join(a[1:], " ") + ")"
			case f[0] == '[':
				return f + "(" + strings.Join(a, ",") + ")"
			case regexp.MustCompile(`^[a-z]`).MatchString(f):
				return "(" + a[0] + ")." + f + "(" + strings.Join(a[1:], ",") + ")"
			}
			return "(" + a[0] + " " + f + " " + a[len(a)-1] + ")"
		},
		Whole: func(e string) string {
			return "$s='ab,'*50000; $l=1..20000; $w=@('ab'*200)*1000; $h=@{a=$s;b=$l}; $b=[Text.Encoding]::ASCII.GetBytes($s); $d=@(); 1..40|%{$d=@($d,$d)}; while(1){ try { $x=" + e + "; $y=\"$x$x\" } catch {} }"
		},
		Run: windows(t, true),
	}
	l.Sweep(t, 1)
	whole := func(e string) string {
		return "$s='a'*1000000; $q='a,b\"'*100000; $l=1..20000; $w=@('abcdefgh')*20000; $h=@{a=$s;b=$l}; $b=[Text.Encoding]::ASCII.GetBytes($s); $o=[pscustomobject]@{a=$s;b=1}; $d=@(1); 1..40|%{$d=@(,$d)}; $r=@{}; for($i=0;$i -lt 1500;$i++){ try { $r[$i]=" + e + " } catch {} }"
	}
	l.Keep(t, whole, []string{"$s"}, []string{"$s", "$s"}, []string{"$s", "1"}, []string{"$s", "1", "999990"}, []string{"$q", "','"}, []string{"$q", "'a','bbb'"}, []string{"$q", "'a'", "'bbb'"}, []string{"$l"}, []string{"$l", "$l"}, []string{"$l", "{$_}"}, []string{"$l", "{$s}"}, []string{"$w"}, []string{"$w", "','"}, []string{"','", "$w"}, []string{"$h"}, []string{"$h", "'a'"},
		[]string{"$b"}, []string{"$b", "$b"}, []string{"$o"}, []string{"$o", "-Property a"}, []string{"$d"}, []string{"$d", "-Depth 100"}, []string{"$i"}, []string{"$i", "$i"}, []string{"'{0}{1}'", "$s", "$s"}, []string{"'{0,1000000}'", "$i"}, []string{"$s", "'.'", "'$0$0'"})
	l.Call = func(f string, _ []string) string { return f }
	l.Funcs = []string{`"$s$i"`, `"$l"`, `"$h$o"`, "$s+$i", "@($s,$s)", "@{a=$s}", "$l+$l", "$h.Clone()", "[char[]]$s", "[byte[]]$b", "[string]$l", "[int[]]$l", "$s[$i]", "$s[0..100000]", "$l[0..19999]", "$b[0..99999]", "-join $w", "-split $q", "{$s}", "$s -eq $s", "$w -eq 'a'", "$i..20000", "[xml]\"<a>$s</a>\"", "[pscustomobject]@{a=$i;b=$s}", "($s|Out-String)", "($l|Out-String)", "$(foreach($x in $l){$x})", "$(foreach($x in $w){\"$x$x\"})", "($i+1)", "(-$i)", "[regex]::new($q)",
		"(iex '1+1')", "(iex ('('*100000))", "(iex ('@('*50000))", "(iex ('$a='*50000+'1'))", "(iex ('-'*300000+'1'))", "(iex ('if(1){'*40000))", "(iex ('1;'*100000))", "(iex ('\"$('*50000))", "(iex ('1+'*100000+'1'))", "(iex ('function a{'*40000))", "(cmd /c \"echo $q\")", "(powershell -c \"'a'*1000000\")", "(New-Object IO.MemoryStream(,$b))", "(New-Object byte[] 1000000)", "(New-Object Collections.ArrayList(,$l))", "(New-Object Text.StringBuilder $s)", "(Get-Content C:\\Windows\\win.ini)", "(Get-Process)", "(Get-ChildItem C:\\ -Recurse)", "(Get-WmiObject Win32_Process)", "(Get-Service)"}
	l.Keep(t, whole, nil)
}

func TestCmdIsBounded(t *testing.T) {
	run := windows(t, false)
	if testing.Short() {
		t.Skip("it measures memory and time")
	}
	for _, src := range []string{
		`powershell -c "('a'*1000000) -replace '^.*$',('$0'*20000)"`, `powershell -c "[regex]::Replace('a'*1000000,'^.*$','$0'*20000)"`,
		`set a=x& for /l %i in (1,1,40) do set a=%a%%a%`, `cmd /v:on /c "set a=xxxxxxxx& for /l %i in (1,1,40) do set a=!a!!a!"`, `cmd /v:on /c "set a=xxxxxxxx& for /l %i in (1,1,17) do @set a=!a!!a!& set b=!a:x=yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy!& echo !b:y=zzzzzzzzzzzzzzz!"`,
		`for /l %i in (1,0,2) do echo x>>a`, `for /l %i in (1,1,30) do type a>>a & echo x>>a`, `echo x>a& for /l %i in (1,1,60) do (type a a a a >b & type b b b b >a)`, `for /l %a in (1,1,9999) do for /l %b in (1,1,9999) do for /l %c in (1,1,9999) do @rem`, `for /r C:\ %a in (*) do for /r C:\ %b in (*) do echo %a%b`, `dir /s C:\ & dir /s C:\ & tree C:\ /f`,
		`fsutil file createnew big 99999999999& type big& certutil -encode big x& findstr a big`, `for /f "tokens=1-31 delims=" %a in ('type C:\Windows\win.ini') do cmd /c %a%b%c`, `:a|:a|:a`, `cmd /c cmd /c cmd /c cmd /c cmd /c cmd /c cmd /c cmd /c dir /s C:\`, `echo %0|%0`, `sort C:\Windows\win.ini /rec 99999999`, `more +99999999 a`,
	} {
		bomb.Run(t, src, func(ctx context.Context) { run(ctx, src) })
	}
}
