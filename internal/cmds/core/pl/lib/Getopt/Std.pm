package Getopt::Std;
our @ISA = 'Exporter';
our @EXPORT = qw(getopt getopts);
our $STANDARD_HELP_VERSION;
sub getopts ($;$) {
    my ($o, $h) = @_;
    my ($bad, $to) = (0, scalar caller);
    my %t;
    while ($o =~ /(.)(:?)/g) { $t{$1} = $2 ? 2 : 1 }
    no strict 'refs';
    while (@ARGV && $ARGV[0] =~ /^-(.)(.*)/s) {
        my ($f, $r) = ($1, $2);
        if ($ARGV[0] eq '--') { shift @ARGV; last }
        if (!$t{$f}) { warn "Unknown option: $f\n"; $bad++; if (length $r) { $ARGV[0] = "-$r" } else { shift @ARGV } next }
        if ($t{$f} == 2) { shift @ARGV; if (!length $r) { ++$bad unless @ARGV; $r = shift @ARGV } if (ref $h) { $h->{$f} = $r } else { ${"${to}::opt_$f"} = $r } next }
        if (ref $h) { $h->{$f} = 1 } else { ${"${to}::opt_$f"} = 1 }
        if (length $r) { $ARGV[0] = "-$r" } else { shift @ARGV }
    }
    $bad == 0;
}
sub getopt (;$$) { my ($o, $h) = @_; my %t = map { $_ => 1 } split //, defined $o ? $o : ''; my $to = caller; no strict 'refs';
    while (@ARGV && $ARGV[0] =~ /^-(.)(.*)/s) { my ($f, $r) = ($1, $2); shift @ARGV; last if $f eq '-' && $r eq ''; if ($t{$f}) { $r = shift @ARGV unless length $r } else { unshift @ARGV, "-$r" if length $r; $r = 1 } if (ref $h) { $h->{$f} = $r } else { ${"${to}::opt_$f"} = $r } } 1 }
