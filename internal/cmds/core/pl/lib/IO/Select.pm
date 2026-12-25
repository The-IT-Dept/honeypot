package IO::Select;
# the handles are at the numbers of their descriptors
sub new { my $c = shift; my $s = bless [], ref $c || $c; $s->add(@_) if @_; $s }
sub _fd { my $f = shift; $f = $f->[0] if ref $f eq 'ARRAY'; defined $f && $f =~ /^\d+$/ ? $f : fileno $f }
sub add { my $s = shift; my $n = 0; for (@_) { my $d = _fd($_); next unless defined $d; $n++; $s->[$d] = $_ } $n }
sub remove {
    my $s = shift;
    my $n = 0;
    for my $f (@_) {
        my $d = _fd($f);
        if (!defined $d) { ($d) = grep { defined $s->[$_] && $s->[$_] == $f } 0 .. $#$s }
        next unless defined $d && defined $s->[$d];
        $s->[$d] = undef;
        $n++;
    }
    $n;
}
sub exists { my ($s, $f) = @_; my $d = _fd($f); defined $d ? $s->[$d] : undef }
sub handles { grep { defined } @{$_[0]} }
sub count { scalar grep { defined } @{$_[0]} }
sub bits { my $s = shift; my $v = ''; for (0 .. $#$s) { vec($v, $_, 1) = 1 if defined $s->[$_] } length $v ? $v : undef }
sub _ready {
    my ($s, $w, $t) = @_;
    my $b = $s->bits;
    return () unless defined $b;
    my $n = $w ? CORE::select(undef, $b, undef, $t) : CORE::select($b, undef, undef, $t);
    return () unless $n > 0;
    map { defined $s->[$_] && vec($b, $_, 1) ? $s->[$_] : () } 0 .. $#$s;
}
sub can_read { _ready($_[0], 0, $_[1]) }
sub can_write { _ready($_[0], 1, $_[1]) }
sub has_exception { () }
sub has_error { () }
sub select {
    shift if defined $_[0] && !ref $_[0];
    my ($r, $w, $e, $t) = @_;
    my ($rb, $wb) = (defined $r ? $r->bits : undef, defined $w ? $w->bits : undef);
    my $n = CORE::select($rb, $wb, undef, $t);
    return () unless $n > 0;
    my @r = map { defined $r->[$_] && vec($rb, $_, 1) ? $r->[$_] : () } 0 .. $#$r if defined $rb;
    my @w = map { defined $w->[$_] && vec($wb, $_, 1) ? $w->[$_] : () } 0 .. $#$w if defined $wb;
    (\@r, \@w, []);
}
