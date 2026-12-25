package Time::HiRes;
our @ISA = 'Exporter';
our @EXPORT_OK = (_names(), qw(tv_interval stat lstat utime));
sub tv_interval { my ($a, $b) = @_; $b = [gettimeofday()] unless defined $b; $b->[0] - $a->[0] + ($b->[1] - $a->[1]) / 1e6 }
sub stat { CORE::stat(@_ ? $_[0] : $_) }
sub lstat { CORE::lstat(@_ ? $_[0] : $_) }
sub utime { CORE::utime(@_) }
