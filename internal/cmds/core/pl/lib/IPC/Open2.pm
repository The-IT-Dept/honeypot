package IPC::Open2;
use IPC::Open3;
our @ISA = 'Exporter';
our @EXPORT = 'open2';
sub open2 { my @c = splice @_, 2; my $e; IPC::Open3::_run('open2', scalar caller, $_[1], $_[0], $e, @c) }
