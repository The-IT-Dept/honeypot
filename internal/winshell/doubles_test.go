package winshell

import (
	"context"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// TestDoubles has values that are made of themselves, again and again: whatever is not counted once is not counted sixty
// times, and is twice as large each time.
func TestDoubles(t *testing.T) {
	run := windows(t, true)
	for _, e := range []string{"(ConvertTo-Json @($x,$x) -Compress)", "(ConvertTo-Json $x)", "(ConvertTo-Json @{a=$x;b=$x} -Depth 90)", "($x+$x)", "\"$x$x\"", "@($x,$x)", "@(,$x)+@(,$x)", "($x -join $x)", "('{0}{0}' -f $x)", "($x*2)", "($x -replace '.','$0$0')", "($x -replace '\"','\"\"')", "([string]$x).Replace('\"','\"\"')", "($x|ConvertTo-Csv)", "(@($x,$x)|Out-String)", "([string]::Join(',',@($x,$x)))", "([string]::Format('{0}{0}',$x))", "([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes([string]$x)))", "@{a=$x;b=$x}", "[pscustomobject]@{a=$x;b=$x}", "(,$x*2)", "([regex]::Escape([string]$x+'.'))", "($x|%{$x;$x})", "(@($x)|Format-List|Out-String)", "([System.Uri]::EscapeDataString([string]$x+'%'))"} {
		for _, first := range []string{`'"'`, "@(,@())"} {
			src := "$x=" + first + "; for($i=0;$i -lt 90;$i++){ $x=" + e + " }; \"$x\".Length"
			bomb.Run(t, src, func(ctx context.Context) { run(ctx, src) })
		}
	}
	run = windows(t, false)
	for _, e := range []string{`set x=%x%%x%`, `set "x=%x:a=aa%"`, `set x=!x!!x!`, `echo %x%%x%>>a.txt & type a.txt>>b.txt & type b.txt>>a.txt`} {
		src := "@echo off & setlocal enabledelayedexpansion & set x=a & for /l %i in (1,1,90) do " + e
		bomb.Run(t, src, func(ctx context.Context) { run(ctx, src) })
	}
}
