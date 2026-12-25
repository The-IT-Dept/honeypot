package List::Util;
our @ISA = 'Exporter';
our @EXPORT_OK = qw(all any first min max minstr maxstr none notall product reduce reductions sum sum0 shuffle sample uniq uniqint uniqnum uniqstr head tail zip mesh pairs unpairs pairkeys pairvalues pairmap pairgrep pairfirst);
sub first (&@) { my $c = shift; for (@_) { return $_ if $c->() } undef }
sub any (&@) { my $c = shift; for (@_) { return 1 if $c->() } '' }
sub all (&@) { my $c = shift; for (@_) { return '' unless $c->() } 1 }
sub none (&@) { my $c = shift; for (@_) { return '' if $c->() } 1 }
sub notall (&@) { my $c = shift; for (@_) { return 1 unless $c->() } '' }
sub reduce (&@) {
    my $c = shift;
    return undef unless @_;
    my $p = caller;
    no strict 'refs';
    local (*{"${p}::a"}, *{"${p}::b"}) = (\my $x, \my $y);
    $x = shift;
    for (@_) { $y = $_; $x = $c->() }
    $x;
}
sub reductions (&@) {
    my $c = shift;
    return unless @_;
    my $p = caller;
    no strict 'refs';
    local (*{"${p}::a"}, *{"${p}::b"}) = (\my $x, \my $y);
    my @o = $x = shift;
    for (@_) { $y = $_; push @o, $x = $c->() }
    @o;
}
sub head ($@) { my $n = shift; $n += @_ if $n < 0; $n = @_ if $n > @_; $n < 1 ? () : @_[0 .. $n - 1] }
sub tail ($@) { my $n = shift; $n += @_ if $n < 0; $n = @_ if $n > @_; $n < 1 ? () : @_[@_ - $n .. $#_] }
sub sample ($@) { my $n = shift; my @l = shuffle(@_); $n = @l if $n > @l; @l[0 .. $n - 1] }
sub zip { my $n = max(map { scalar @$_ } @_) || 0; my @l = @_; map { my $i = $_; [map { $_->[$i] } @l] } 0 .. $n - 1 }
sub mesh { map { @$_ } zip(@_) }
sub pairs { my @o; push @o, bless [shift, shift], 'List::Util::_Pair' while @_; @o }
sub unpairs { map { @$_[0, 1] } @_ }
sub pairkeys { my @o; while (@_) { push @o, shift; shift } @o }
sub pairvalues { my @o; while (@_) { shift; push @o, shift } @o }
sub pairmap (&@) { my $c = shift; my $p = caller; no strict 'refs'; local (*{"${p}::a"}, *{"${p}::b"}) = (\my $x, \my $y); my @o; while (@_) { ($x, $y) = (shift, shift); push @o, $c->() } @o }
sub pairgrep (&@) { my $c = shift; my $p = caller; no strict 'refs'; local (*{"${p}::a"}, *{"${p}::b"}) = (\my $x, \my $y); my @o; while (@_) { ($x, $y) = (shift, shift); push @o, $x, $y if $c->() } @o }

package List::Util::_Pair;
sub key { $_[0][0] }
sub value { $_[0][1] }
