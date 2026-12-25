package IO::Socket::UNIX;
use IO::Socket ();
use Socket;
our @ISA = 'IO::Socket';
sub import { shift; Exporter::export_to_level('IO::Socket', 1, 'IO::Socket', @_) }
sub new { my $c = shift; unshift @_, 'Peer' if @_ == 1; $c->SUPER::new(@_) }
sub configure {
    my ($s, $o) = @_;
    $s->socket(AF_UNIX, $o->{Type} || SOCK_STREAM, 0) or return undef;
    if (defined $o->{Local}) { bind $s, sockaddr_un($o->{Local}) or return undef }
    if ($o->{Listen}) { listen $s, $o->{Listen} or return undef }
    elsif (defined $o->{Peer}) { $s->connect(sockaddr_un($o->{Peer})) or return undef }
    $s;
}
sub hostpath { my $a = getsockname $_[0]; (sockaddr_un($a))[0] }
sub peerpath { my $a = getpeername $_[0]; (sockaddr_un($a))[0] }
