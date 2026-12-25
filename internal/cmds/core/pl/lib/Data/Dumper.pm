package Data::Dumper;
our $VERSION = '2.188';
our @ISA = 'Exporter';
our @EXPORT = 'Dumper';
our @EXPORT_OK = 'DumperX';
our ($Indent, $Terse, $Sortkeys, $Useqq, $Maxdepth, $Pair, $Quotekeys, $Deepcopy, $Purity, $Varname, $Deparse, $Trailingcomma, $Freezer, $Toaster, $Useperl, $Sparseseen, $Maxrecurse) = (2, 0, 0, 0, 0, ' => ', 1, 0, 0, 'VAR', 0, 0, '', '', 0, 0, 1000);
sub new { my ($c, $v, $n) = @_; ref $v eq 'ARRAY' or do { require Carp; Carp::croak('Usage:  PACKAGE->new(ARRAYREF [, ARRAYREF])') }; bless {v => $v, n => $n || [], map { $_ => ${"Data::Dumper::$_"} } qw(Indent Terse Sortkeys Useqq Maxdepth Pair Quotekeys Varname)}, $c }
for my $n (qw(Indent Terse Sortkeys Useqq Maxdepth Pair Quotekeys Varname Deepcopy Purity Deparse Trailingcomma)) { no strict 'refs'; *$n = sub { my $s = shift; return $s->{$n} unless @_; $s->{$n} = shift; $s } }
sub Values { my ($s, $v) = @_; return @{$s->{v}} unless $v; $s->{v} = $v; $s }
sub Names { my ($s, $v) = @_; return @{$s->{n}} unless $v; $s->{n} = $v; $s }
sub Dump {
    my $s = shift;
    $s = $s->new(@_) unless ref $s;
    my $i = 0;
    my @n = map { my $n = $s->{n}[$i++]; defined $n && length $n ? $n : $s->{Varname} . $i } @{$s->{v}};
    my $o = _dump($s->{v}, \@n, @$s{qw(Indent Terse Sortkeys Useqq Maxdepth Pair Quotekeys)});
    wantarray ? @$o : join '', @$o;
}
*Dumpxs = *Dumpperl = \&Dump;
sub Dumper { my $r = Data::Dumper->new([@_]); wantarray ? join '', $r->Dump : scalar $r->Dump }
sub DumperX { Data::Dumper->Dump([@_]) }
