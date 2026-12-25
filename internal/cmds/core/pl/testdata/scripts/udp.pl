use IO::Socket::INET; use Socket; use strict;
my $r = IO::Socket::INET->new(LocalAddr => '127.0.0.1', Proto => 'udp') or die "$@";
my $port = $r->sockport;
my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'udp') or die;
$s->send("query one");
my $from = $r->recv(my $data, 1024);
my ($p, $a) = sockaddr_in($from);
print "$data from ", inet_ntoa($a), " ", ($p == $s->sockport ? "same" : "other"), "\n";
socket(FLOOD, PF_INET, SOCK_DGRAM, 17); my $psize = 64;
my $sent = 0;
for (1 .. 5) { $sent += send(FLOOD, pack("a$psize", "x$_"), 0, pack_sockaddr_in($port, inet_aton("127.0.0.1"))) }
print "sent $sent\n";
my $got = 0; for (1 .. 5) { recv($r, my $b, 1500, 0); $got += length $b; print unpack("Z*", $b), " " } print "$got\n";
my $rin = ''; vec($rin, fileno($r), 1) = 1; print "ready: ", scalar(select(my $rout = $rin, undef, undef, 0.05)), "\n";
$s->send("more"); print "ready: ", scalar(select($rout = $rin, undef, undef, 1)), " ", vec($rout, fileno($r), 1), "\n";
