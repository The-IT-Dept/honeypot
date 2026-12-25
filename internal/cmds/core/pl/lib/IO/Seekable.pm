package IO::Seekable;
use IO::Handle;
our @ISA = 'Exporter';
our @EXPORT = qw(SEEK_SET SEEK_CUR SEEK_END);
sub SEEK_SET () { 0 }
sub SEEK_CUR () { 1 }
sub SEEK_END () { 2 }
sub seek { CORE::seek $_[0], $_[1], $_[2] }
sub sysseek { CORE::sysseek $_[0], $_[1], $_[2] }
sub tell { CORE::tell $_[0] }
sub getpos { CORE::tell $_[0] }
sub setpos { CORE::seek $_[0], $_[1], 0 }
