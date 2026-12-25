package File::stat;
our @EXPORT = qw(stat lstat);
our @ISA = 'Exporter';
my @f = qw(dev ino mode nlink uid gid rdev size atime mtime ctime blksize blocks);
for my $i (0 .. $#f) { no strict 'refs'; *{$f[$i]} = sub { $_[0][$i] } }
sub stat { my @s = CORE::stat(@_ ? $_[0] : $_) or return; bless \@s, 'File::stat' }
sub lstat { my @s = CORE::lstat(@_ ? $_[0] : $_) or return; bless \@s, 'File::stat' }
