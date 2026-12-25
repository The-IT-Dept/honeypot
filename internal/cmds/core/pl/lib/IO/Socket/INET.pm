package IO::Socket::INET;
use IO::Socket ();
use Socket;
our @ISA = 'IO::Socket';
sub import { shift; Exporter::export_to_level('IO::Socket', 1, 'IO::Socket', @_) }
sub new { my $c = shift; unshift @_, 'PeerAddr' if @_ == 1; $c->SUPER::new(@_) }

sub _err { my ($s, $e, $why) = @_; my $n = $! + 0; $IO::Socket::errstr = $@ = join ': ', ref $s, $why; close $s if defined fileno $s; $! = $e || $n; undef }

sub _where {
    my ($a, $p, $proto) = @_;
    $p = $1 if defined $a && $a !~ /^\[/ && $a =~ s/,([\w()-]+)$//;
    ($a, $p) = ($1, $2) if defined $a && $a =~ /^([^:]+):([\w()\/-]+)$/;
    if (defined $p) {
        my $or = $p =~ s/\((\d+)\)$// ? $1 : undef;
        my $n = $p =~ /^(\d+)$/ ? $1 : (getservbyname($p, $proto || 'tcp'))[2] || $or;
        return (undef, undef, "Bad service '$p'") unless defined $n;
        $p = $n;
    }
    ($a, $p, undef);
}

sub configure {
    my ($s, $o) = @_;
    $o->{PeerAddr} = $o->{PeerHost} if defined $o->{PeerHost} && !defined $o->{PeerAddr};
    $o->{LocalAddr} = $o->{LocalHost} if defined $o->{LocalHost} && !defined $o->{LocalAddr};
    my $proto = $o->{Proto};
    my $n = 0;
    if (defined $proto) {
        ($proto, $n) = $proto =~ /^\d+$/ ? (scalar getprotobynumber($proto), $proto) : ($proto, scalar getprotobyname $proto);
        return _err($s, 22, "Bad protocol '$o->{Proto}'") unless defined $n;
    }
    my ($la, $lp, $e) = _where($o->{LocalAddr}, $o->{LocalPort}, $proto);
    return _err($s, 22, $e) if $e;
    my ($ra, $rp);
    ($ra, $rp, $e) = _where($o->{PeerAddr}, $o->{PeerPort}, $proto);
    return _err($s, 22, $e) if $e;
    my $type = $o->{Type} || ($proto && $proto eq 'udp' ? SOCK_DGRAM : $proto && $proto eq 'icmp' ? SOCK_RAW : SOCK_STREAM);
    $n ||= $type == SOCK_STREAM ? 6 : $type == SOCK_DGRAM ? 17 : 0;
    $s->socket(AF_INET, $type, $n) or return _err($s, 0, "socket: $!");
    $s->blocking($o->{Blocking}) if defined $o->{Blocking};
    setsockopt $s, SOL_SOCKET, SO_REUSEADDR, pack 'i', 1 if $o->{ReuseAddr} || $o->{Reuse};
    setsockopt $s, SOL_SOCKET, SO_BROADCAST, pack 'i', 1 if $o->{Broadcast};
    if (defined $la || defined $lp || $o->{Listen}) {
        my $ip = defined $la && length $la ? inet_aton($la) : INADDR_ANY;
        return _err($s, 22, "Bad hostname '$la'") unless defined $ip;
        bind $s, sockaddr_in($lp || 0, $ip) or return _err($s, 0, "bind: $!");
    }
    if ($o->{Listen}) {
        listen $s, $o->{Listen} or return _err($s, 0, "listen: $!");
        return $s;
    }
    return $s unless defined $ra && length $ra;
    unless (defined $rp || $type != SOCK_STREAM) { return _err($s, 22, 'Cannot determine peer port') }
    my $ip = inet_aton($ra);
    return _err($s, 22, "Bad hostname '$ra'") unless defined $ip;
    return $s->connect(pack_sockaddr_in($rp || 0, $ip)) ? $s : do { my ($n, $m) = ($! + 0, $@); close $s; $@ = $m; $! = $n; undef };
}
sub sockaddr { my $a = getsockname $_[0] or return undef; (sockaddr_in($a))[1] }
sub sockport { my $a = getsockname $_[0] or return undef; (sockaddr_in($a))[0] }
sub sockhost { my $a = $_[0]->sockaddr; defined $a ? inet_ntoa($a) : undef }
sub peeraddr { my $a = getpeername $_[0] or return undef; (sockaddr_in($a))[1] }
sub peerport { my $a = getpeername $_[0] or return undef; (sockaddr_in($a))[0] }
sub peerhost { my $a = $_[0]->peeraddr; defined $a ? inet_ntoa($a) : undef }
