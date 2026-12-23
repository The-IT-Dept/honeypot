// Package winshell is a pretend Windows command prompt and PowerShell. The rules of package shell apply.
package winshell

import (
	"context"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// Shell is one Windows login. (Placeholder: the Windows lane replaces this file.)
type Shell struct{ o shell.Options }

// New opens a login. PowerShell starts it in PowerShell instead of cmd.exe.
func New(o shell.Options, powershell bool) *Shell { return &Shell{o: o} }

// Run evaluates one command line and returns its exit code.
func (s *Shell) Run(ctx context.Context, src string) int { return 1 }

// Interactive shows the banner and a prompt until exit.
func (s *Shell) Interactive(ctx context.Context) int { return 0 }

// Resize tells the shell its terminal changed size.
func (s *Shell) Resize(cols, rows int) {}
