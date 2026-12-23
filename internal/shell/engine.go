package shell

import "context"

// Shell is one login's shell. (Placeholder: the engine replaces this file.)
type Shell struct{ o Options }

// New opens a login shell.
func New(o Options) *Shell { return &Shell{o: o} }

// Sys is the state its commands share.
func (s *Shell) Sys() *Sys { return nil }

// Run evaluates a script, as sshd does for an exec request, and returns its exit status.
func (s *Shell) Run(ctx context.Context, src string) int { return 127 }

// Interactive shows the login banner and a prompt, and runs what is typed until exit, end of input or ctx. It does its
// own line editing: Stdin is a raw terminal and Stdout must be given CR LF.
func (s *Shell) Interactive(ctx context.Context) int { return 0 }

// Resize tells the shell its terminal changed size.
func (s *Shell) Resize(cols, rows int) {}
