package IO::Socket::IP;
use IO::Socket::INET;
our @ISA = 'IO::Socket::INET';
sub import { shift; Exporter::export_to_level('IO::Socket', 1, 'IO::Socket', @_) }
sub new { my $c = shift; my %a = @_ == 1 ? (PeerHost => @_) : @_; $a{PeerPort} = delete $a{PeerService} if $a{PeerService}; $a{LocalPort} = delete $a{LocalService} if $a{LocalService}; $c->SUPER::new(%a) }
