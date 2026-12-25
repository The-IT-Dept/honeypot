package FileHandle;
use IO::File;
our @ISA = 'IO::File';
our @EXPORT = (qw(pipe print printf getline getlines gets autoflush flush fileno eof close opened binmode), @IO::File::EXPORT);
sub import { my $c = shift; my $to = caller; no strict 'refs'; *{"${to}::$_"} = \&{"Fcntl::$_"} for grep { defined &{"Fcntl::$_"} } @Fcntl::EXPORT, qw(SEEK_SET SEEK_CUR SEEK_END); *{"${to}::pipe"} = \&pipe if "@_" =~ /pipe/ }
sub pipe { my ($r, $w) = (IO::Handle->new, IO::Handle->new); CORE::pipe($r, $w) or return undef; ($_[0], $_[1]) = ($r, $w); 1 }
1;
