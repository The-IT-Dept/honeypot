package sigtrap;
sub import {
    shift;
    my ($h, %g) = (sub { die "Caught a SIG$_[0]" }, 'normal-signals' => [qw(HUP INT PIPE TERM)], 'error-signals' => [qw(ABRT BUS FPE ILL QUIT SEGV SYS TRAP)], 'old-interface-signals' => [qw(ABRT BUS FPE ILL PIPE QUIT SEGV SYS TERM TRAP)]);
    while (@_) { my $a = shift; if ($a eq 'handler') { $h = shift } elsif ($g{$a}) { $SIG{$_} = $h for @{$g{$a}} } elsif ($a eq 'die' || $a eq 'stack-trace' || $a eq 'untrapped' || $a eq 'any') { } else { $SIG{$a} = $h } }
}
