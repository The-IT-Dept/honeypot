package Digest::MD5;
our @ISA = 'Exporter';
our @EXPORT_OK = qw(md5 md5_hex md5_base64);
sub new { my $c = shift; if (ref $c) { $$c = ''; return $c } my $d = ''; bless \$d, $c }
sub reset { ${$_[0]} = ''; $_[0] }
sub add { my $s = shift; $$s .= $_ for @_; $s }
sub addfile { my ($s, $f) = @_; my $b; $$s .= $b while read $f, $b, 65536; $s }
sub digest { my $r = md5(${$_[0]}); ${$_[0]} = ''; $r }
sub hexdigest { my $r = md5_hex(${$_[0]}); ${$_[0]} = ''; $r }
sub b64digest { my $r = md5_base64(${$_[0]}); ${$_[0]} = ''; $r }
