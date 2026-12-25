package File::Copy;
our @ISA = 'Exporter';
our @EXPORT = qw(copy move);
our @EXPORT_OK = qw(cp mv);
sub _to { my ($f, $t) = @_; if (!ref $t && !ref $f && -d $t) { my ($b) = $f =~ m{([^/]*)/*$}; $t =~ s{/*$}{/$b} } $t }
sub copy {
    @_ == 2 || @_ == 3 or do { require Carp; Carp::croak('Usage: copy(FROM, TO [, BUFFERSIZE]) ') };
    my ($f, $t) = @_;
    $t = _to($f, $t);
    if (!ref $f && !ref $t && -e $t) { my @a = stat $f; my @b = stat $t; if (@a && $a[0] == $b[0] && $a[1] == $b[1]) { require Carp; Carp::carp("'$f' and '$t' are identical (not copied)"); return 0 } }
    my ($in, $out) = ($f, $t);
    unless (ref $f || ref \$f eq 'GLOB') { undef $in; open $in, '<', $f or return 0 }
    unless (ref $t || ref \$t eq 'GLOB') { undef $out; open $out, '>', $t or return 0 }
    binmode $in;
    binmode $out;
    my $b;
    while (1) { my $n = sysread $in, $b, 65536; return 0 unless defined $n; last unless $n; print $out $b or return 0 }
    close $out unless ref $t;
    close $in unless ref $f;
    1;
}
sub cp { my ($f, $t) = @_; my $r = copy($f, $t); chmod((stat $f)[2] & 0777, _to($f, $t)) if $r && !ref $f && !ref $t; $r }
sub move { my ($f, $t) = @_; $t = _to($f, $t); return 1 if rename $f, $t; cp($f, $t) && unlink $f ? 1 : 0 }
*mv = \&move;
