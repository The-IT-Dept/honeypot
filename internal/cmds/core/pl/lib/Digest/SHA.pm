package Digest::SHA;
our @ISA = 'Exporter';
our @EXPORT_OK = grep !/^_/, _names();
sub new { my ($c, $n) = @_; $n = 1 unless defined $n; $n =~ s/\D+//g; bless {n => $n || 1, d => ''}, ref $c || $c }
sub add { my $s = shift; $s->{d} .= $_ for @_; $s }
sub addfile { my ($s, $f, $m) = @_; unless (ref $f || ref \$f eq 'GLOB') { open my $h, '<', $f or do { require Carp; Carp::croak("$f: $!") }; $f = $h } my $b; $s->{d} .= $b while read $f, $b, 65536; $s }
sub _do { my ($s, $e) = @_; no strict 'refs'; my $r = &{"sha$s->{n}$e"}($s->{d}); $s->{d} = ''; $r }
sub digest { _do($_[0], '') }
sub hexdigest { _do($_[0], '_hex') }
sub b64digest { _do($_[0], '_base64') }
sub algorithm { $_[0]{n} }
sub reset { $_[0]{d} = ''; $_[0] }
