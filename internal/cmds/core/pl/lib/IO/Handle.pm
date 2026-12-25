package IO::Handle;
use Symbol;
our @ISA = 'Exporter';
our @EXPORT_OK = qw(autoflush printflush SEEK_SET SEEK_CUR SEEK_END _IOFBF _IOLBF _IONBF);
sub SEEK_SET () { 0 }
sub SEEK_CUR () { 1 }
sub SEEK_END () { 2 }
sub new { my $c = shift; bless gensym, ref $c || $c || 'IO::Handle' }
sub new_from_fd { my $s = shift->new; my ($fd, $m) = @_; $s->fdopen($fd, $m) or return undef; $s }
sub _mode { my $m = shift; $m = '<' unless defined $m; {r => '<', w => '>', a => '>>', 'r+' => '+<', 'w+' => '+>', 'a+' => '+>>', rb => '<', wb => '>'}->{$m} || $m }
sub fdopen { my ($s, $fd, $m) = @_; $fd = fileno $fd if ref $fd || $fd !~ /^\d+$/; $m = _mode($m); open($s, $m . '&=', $fd) ? $s : undef }
sub autoflush { my $old = select $_[0]; my $was = $|; $| = @_ > 1 ? $_[1] : 1; select $old; $was }
sub fileno { CORE::fileno $_[0] }
sub close { CORE::close $_[0] }
sub eof { CORE::eof $_[0] }
sub getc { CORE::getc $_[0] }
sub print { my $s = shift; print $s @_ }
sub say { my $s = shift; local $\ = "\n"; print $s @_ }
sub printf { my $s = shift; my $f = shift; CORE::printf $s $f, @_ }
sub printflush { my $s = shift; my $r = print $s @_; $s->flush; $r }
sub getline { my $s = shift; scalar <$s> }
sub getlines { my $s = shift; <$s> }
sub read { CORE::read $_[0], $_[1], $_[2], $_[3] || 0 }
sub sysread { CORE::sysread $_[0], $_[1], $_[2], $_[3] || 0 }
sub syswrite { @_ > 2 && defined $_[2] ? CORE::syswrite $_[0], $_[1], $_[2], $_[3] || 0 : CORE::syswrite $_[0], $_[1] }
sub write { my ($s, $b, $n, $o) = @_; print $s substr($b, $o || 0, defined $n ? $n : length $b) }
sub binmode { @_ > 1 ? CORE::binmode $_[0], $_[1] : CORE::binmode $_[0] }
sub truncate { CORE::truncate $_[0], $_[1] }
sub stat { CORE::stat $_[0] }
sub fcntl { CORE::fcntl $_[0], $_[1], $_[2] }
sub ioctl { CORE::ioctl $_[0], $_[1], $_[2] }
sub input_line_number { local $.; my $s = shift; CORE::tell $s; $. }
sub error { 0 }
sub clearerr { 0 }
sub sync { '0 but true' }
sub untaint { 0 }
