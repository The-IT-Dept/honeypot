package IO::File;
use IO::Handle;
use IO::Seekable;
use Fcntl ();
our @ISA = qw(IO::Handle IO::Seekable Exporter);
our @EXPORT = (qw(SEEK_SET SEEK_CUR SEEK_END), @Fcntl::EXPORT);
Fcntl->import;
sub new { my $c = shift; my $s = $c->SUPER::new; if (@_) { $s->open(@_) or return undef } $s }
sub new_tmpfile { my $s = shift->SUPER::new; CORE::open($s, '+>', undef) ? $s : undef }
sub open {
    my ($s, $f, $m, $p) = @_;
    return CORE::open $s, $f if @_ < 3;
    return CORE::sysopen $s, $f, $m, defined $p ? $p : 0666 if $m =~ /^\d+$/;
    CORE::open $s, IO::Handle::_mode($m), $f;
}
