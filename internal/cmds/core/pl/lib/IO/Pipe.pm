package IO::Pipe;
use IO::Handle;
our @ISA = 'IO::Handle';
sub new { my $c = shift; my $s = $c->SUPER::new; my ($r, $w) = (IO::Handle->new, IO::Handle->new); pipe $r, $w or return undef; ${*$s}{p} = [$r, $w]; $s }
sub handles { @{${*{$_[0]}}{p}} }
sub reader { my $s = shift; my ($r, $w) = $s->handles; close $w; open $s, '<&', $r; close $r; $s }
sub writer { my $s = shift; my ($r, $w) = $s->handles; close $r; open $s, '>&', $w; close $w; $s }
