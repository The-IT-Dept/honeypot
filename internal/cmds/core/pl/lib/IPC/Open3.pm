package IPC::Open3;
use Symbol;
our @ISA = 'Exporter';
our @EXPORT = 'open3';
sub _run {
    my ($me, $to, $in, $out, $err, @cmd) = @_;
    my ($i, $o, $e);
    my @close;
    my $h = sub { my $n = shift; ref $n || ref \$n eq 'GLOB' ? $n : do { no strict 'refs'; $n =~ /::|'/ ? \*$n : \*{"${to}::$n"} } };
    if (defined $_[2] && !ref $_[2] && $_[2] =~ s/^<&=?//) { $i = fileno($_[2] =~ /^\d+$/ ? \*{"main::$_[2]"} : $h->($_[2])) } else { $_[2] = gensym unless defined $_[2] && length $_[2]; pipe my $r, my $w or die "$me: pipe failed: $!"; $i = fileno $r; push @close, $r; open $h->($_[2]), '>&', $w; close $w; my $old = select $h->($_[2]); $| = 1; select $old }
    if (defined $_[3] && !ref $_[3] && $_[3] =~ s/^>&=?//) { $o = fileno $h->($_[3]) } else { $_[3] = gensym unless defined $_[3] && length $_[3]; pipe my $r, my $w or die "$me: pipe failed: $!"; $o = fileno $w; push @close, $w; open $h->($_[3]), '<&', $r; close $r }
    if (!defined $_[4] || !length $_[4]) { $e = $me eq 'open2' ? 2 : $o } elsif (!ref $_[4] && $_[4] =~ s/^>&=?//) { $e = fileno $h->($_[4]) } else { pipe my $r, my $w or die "$me: pipe failed: $!"; $e = fileno $w; push @close, $w; open $h->($_[4]), '<&', $r; close $r }
    my $pid = _spawn($i, $o, $e, @cmd);
    close $_ for @close;
    unless (defined $pid) { require Carp; Carp::croak("$me: exec of " . join(' ', @cmd) . " failed: $!") }
    $pid;
}
sub open3 { @_ >= 4 or do { require Carp; Carp::croak('open3(' . join(', ', @_) . '): not enough arguments') }; my @c = splice @_, 3; _run('open3', scalar caller, $_[0], $_[1], $_[2], @c) }
