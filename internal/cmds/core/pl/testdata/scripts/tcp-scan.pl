#!/usr/bin/perl -w
use strict; use Socket;
socket(my $l, PF_INET, SOCK_STREAM, getprotobyname('tcp')) or die "socket $!";
setsockopt($l, SOL_SOCKET, SO_REUSEADDR, pack("l", 1)) or die;
bind($l, sockaddr_in(0, INADDR_LOOPBACK)) or die "bind $!";
listen($l, SOMAXCONN) or die;
my ($port, $addr) = sockaddr_in(getsockname($l));
print inet_ntoa($addr), "\n";
my %open;
foreach my $p ($port, 9, 11) {
  socket(my $s, PF_INET, SOCK_STREAM, 6) || die;
  my $to = sockaddr_in($p, inet_aton('127.0.0.1'));
  if (connect($s, $to)) { $open{$p}++; my ($pp) = unpack_sockaddr_in(getpeername($s)); print "open ", $pp == $port ? "ours" : $pp, "\n" }
  else { printf "closed %d: %s (%d)\n", $p, $!, $! + 0 }
  close $s;
}
print scalar(keys %open), " open\n";
my ($a, $b, $c, $d) = split /\./, "192.0.2.254";
for (1 .. 4) { if (++$d > 255) { $d = 0; if (++$c > 255) { $c = 0; $b++ } } print "$a.$b.$c.$d\n" }
my $n = unpack 'N', inet_aton("192.0.2.7"); print "$n ", inet_ntoa(pack 'N', $n + 1), "\n";
print length(sockaddr_in(80, INADDR_ANY)), " ", AF_INET, " ", SOCK_DGRAM, "\n";
