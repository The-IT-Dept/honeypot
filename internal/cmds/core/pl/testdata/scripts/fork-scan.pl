#!/usr/bin/perl
# Many children, each with its share of the work, reaped by the parent.
use strict; use warnings; use POSIX qw(:sys_wait_h); use IO::Socket::INET; use Time::HiRes qw(sleep time);
$| = 1;
my $max = 4; my %kids; my @done;
my @hosts = map { "127.0.0.$_" } 1 .. 9;
sub reap { while ((my $k = waitpid(-1, WNOHANG)) > 0) { push @done, [$kids{$k}, $? >> 8]; delete $kids{$k} } }
for my $h (@hosts) {
  while (keys %kids >= $max) { reap(); sleep 0.01 }
  my $pid = fork(); die "fork: $!" unless defined $pid;
  if ($pid == 0) {
    my $s = IO::Socket::INET->new(PeerAddr => $h, PeerPort => 9, Proto => 'tcp', Timeout => 1);
    exit($s ? 1 : (split /\./, $h)[3]);
  }
  $kids{$pid} = $h;
}
while (keys %kids) { reap(); sleep(0.01) }
print "$_->[0] $_->[1]\n" for sort { $a->[0] cmp $b->[0] } @done;
print "left: ", waitpid(-1, WNOHANG), " ", $! + 0, "\n";
