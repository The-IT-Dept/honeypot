use strict; $| = 1; use POSIX ":sys_wait_h";
my @got; $SIG{$_} = sub { push @got, shift } for qw(USR1 USR2 CHLD); $SIG{PIPE} = 'IGNORE';
kill USR1 => $$; kill 'USR2', $$; kill -0, $$; print "@got\n"; @got = ();
my $p = fork // die; if (!$p) { $SIG{TERM} = 'DEFAULT'; sleep 30; exit } kill TERM => $p; waitpid $p, 0; printf "sig %d exit %d %s\n", $? & 127, $? >> 8, WIFSIGNALED($?) ? WTERMSIG($?) : '-'; print "@got\n";
$p = fork; if (!$p) { exit 3 } 1 while waitpid($p, WNOHANG) == 0; print WIFEXITED($?) ? "exited " . WEXITSTATUS($?) : "?", "\n";
eval { local $SIG{ALRM} = sub { die "timeout\n" }; alarm 1; select undef, undef, undef, 5; alarm 0; 1 } or print "died: $@";
{ local $SIG{__WARN__} = sub { print "W: $_[0]" }; warn "careful\n"; warn "no newline"; my $u; { no warnings; my $x = "a" . $u } }
{ local $SIG{__DIE__} = sub { print "D: $_[0]" }; eval { die "oops\n" }; print "E: $@"; }
pipe(R, W); close R; my $n = syswrite(W, "x"); print defined $n ? "wrote" : "epipe $!", "\n";
my $r = system "exit 9"; print $r >> 8, " $?\n"; $r = system 'kill -TERM $$'; print $r & 127, "\n"; $r = system "/no/such/thing"; print "$r ", $? == -1 ? "none $!" : $?, "\n";
print exists $SIG{INT} ? "has INT\n" : "no\n", defined $SIG{INT} ? "set\n" : "unset\n"; @got = (); undef $SIG{USR1}; $SIG{USR1} = 'IGNORE'; kill USR1 => $$; print scalar(@got), "\n";
my @names = split ' ', do { require Config; $Config::Config{sig_name} }; print "$names[9] $names[15] $names[17]\n";
END { print "end block $?\n"; $? = 6 } exit 2;
