package File::Basename;
our @ISA = 'Exporter';
our @EXPORT = qw(fileparse fileparse_set_fstype basename dirname);
sub fileparse {
    my ($p, @s) = @_;
    my ($d, $b) = $p =~ m{^(.*/)?(.*)}s;
    $d = './' unless defined $d && length $d;
    my $t = '';
    for (@s) { my $s = ref $_ || /[\\^\$.*+?()\[\]|]/ ? $_ : quotemeta $_; if ($b =~ s/($s)$//s) { $t = $1 . $t } }
    wantarray ? ($b, $d, $t) : $b;
}
sub basename { my $p = shift; $p =~ s{(.)/*\z}{$1}s; my ($b, $d, $t) = fileparse($p, map { "\Q$_\E" } @_); $b = $t if !length $b && length $t; length $b ? $b : $d }
sub dirname { my ($b, $d) = fileparse($_[0]); if (!length $b) { $d =~ s{(.)/*\z}{$1}s; ($b, $d) = fileparse($d) } $d =~ s{(.)/*\z}{$1}s; $d }
sub fileparse_set_fstype { 'Unix' }
