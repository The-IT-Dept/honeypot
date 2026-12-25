package Carp;
our @ISA = 'Exporter';
our @EXPORT = qw(confess croak carp);
our @EXPORT_OK = qw(cluck verbose longmess shortmess);
our ($CarpLevel, $Verbose) = (0, 0);

sub _trace {
    my ($i, $s) = (1, '');
    my @c;
    while (@c = caller($i)) {
        last unless defined $c[3];
        $s .= "\t$c[3]" . ($c[3] eq '(eval)' ? ' {...}' : '(' . join(', ', _args($i)) . ')') . " called at $c[1] line $c[2]\n" if $s;
        $s = " at $c[1] line $c[2].\n" unless $s;
        $i++;
    }
    return $s;
}

# where the one who called the package that complains did so
sub _short {
    my $by = caller(1);
    my $i = 1;
    while (my @c = caller($i)) {
        return " at $c[1] line $c[2].\n" if $c[0] ne $by && !$c[0]->isa($by) && !$by->isa($c[0]);
        $i++;
    }
    return undef;
}
sub longmess { my $m = join '', @_; return $m . _trace() }
sub shortmess { my $m = join '', @_; my $at = _short(); return $m . (defined $at ? $at : _trace()) }
sub croak { die $_[0] if ref $_[0]; my $at = _short(); die join('', @_), defined $at ? $at : _trace() }
sub confess { die @_, _trace() }
sub carp { my $at = _short(); warn join('', @_), defined $at ? $at : _trace() }
sub cluck { warn @_, _trace() }
