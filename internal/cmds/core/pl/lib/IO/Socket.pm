package IO::Socket;
use IO::Handle;
use Socket;
our @ISA = 'IO::Handle';
our @EXPORT = @Socket::EXPORT;
our @EXPORT_OK = @Socket::EXPORT_OK;
our $errstr;
sub import {
    my $p = shift;
    require IO::Socket::INET;
    require IO::Socket::UNIX;
    if (@_ && $_[0] eq ':all') { shift; push @_, @EXPORT }
    Exporter::export_to_level('IO::Socket', 1, $p, @_);
}
sub new {
    my ($c, %a) = @_;
    my $s = $c->SUPER::new;
    $s->autoflush(1);
    ${*$s}{io_socket_timeout} = delete $a{Timeout};
    if ($c eq 'IO::Socket' && $a{Domain}) { require IO::Socket::INET; bless $s, $a{Domain} == 1 ? 'IO::Socket::UNIX' : 'IO::Socket::INET' }
    return %a ? $s->configure(\%a) : $s;
}
sub configure { $_[0] }
sub socket {
    my ($s, $d, $t, $p) = @_;
    socket $s, $d, $t, $p or return undef;
    @{*$s}{qw(d t p)} = ($d, $t, $p);
    $s;
}
sub socketpair { my ($c, $d, $t, $p) = @_; my ($x, $y) = ($c->new, $c->new); socketpair $x, $y, $d, $t, $p or return (); ($x, $y) }
sub connect {
    my $s = shift;
    my $a = @_ == 1 ? shift : sockaddr_in(@_);
    my $t = ${*$s}{io_socket_timeout};
    return $s if _connect($s, $a, $t || 0);
    $errstr = $@ = ref($s) . ': connect: ' . ($! == 110 && $t ? 'timeout' : $!);
    undef;
}
sub close { CORE::close $_[0] }
sub bind { my $s = shift; bind($s, @_ == 1 ? shift : sockaddr_in(@_)) ? $s : undef }
sub listen { listen($_[0], $_[1] || 5) ? $_[0] : undef }
sub accept {
    my ($s, $c) = @_;
    my $t = ${*$s}{io_socket_timeout};
    if ($t && !_wait($s, $t)) { $@ = 'accept: timeout'; $! = 110; return }
    my $n = ($c || ref $s)->new;
    my $p = accept $n, $s or return;
    @{*$n}{qw(d t p)} = @{*$s}{qw(d t p)};
    $n->autoflush(1);
    return wantarray ? ($n, $p) : $n;
}
sub sockname { getsockname $_[0] }
sub peername { getpeername $_[0] }
sub connected { my $p = getpeername $_[0]; $p }
sub send { my ($s, $m, $f, $p) = @_; defined $p ? send $s, $m, $f || 0, $p : send $s, $m, $f || 0 }
sub recv { recv $_[0], $_[1], $_[2], $_[3] || 0 }
sub shutdown { shutdown $_[0], $_[1] }
sub setsockopt { setsockopt $_[0], $_[1], $_[2], $_[3] }
sub getsockopt { getsockopt $_[0], $_[1], $_[2] }
sub sockopt { my $s = shift; my $o = shift; if (@_) { return setsockopt $s, SOL_SOCKET, $o, pack 'i', shift } my $r = getsockopt $s, SOL_SOCKET, $o; defined $r ? unpack 'i', $r : undef }
sub timeout { my $s = shift; my $o = ${*$s}{io_socket_timeout}; ${*$s}{io_socket_timeout} = shift if @_; $o }
sub sockdomain { ${*{$_[0]}}{d} }
sub socktype { ${*{$_[0]}}{t} }
sub protocol { ${*{$_[0]}}{p} }
sub atmark { 0 }
sub register_domain { }
