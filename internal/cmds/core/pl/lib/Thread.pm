package Thread;
use threads;
our @ISA = 'threads';
sub new { my $c = shift; threads->create(@_) }
