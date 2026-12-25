#!/usr/bin/perl -w
# Tries a word list against a little login server, a child for each user.
use strict; use IO::Socket; use Getopt::Std; use Getopt::Long; our ($opt_h, %o); { local @ARGV = qw(-v -u root -p 22 rest); getopts('vu:p:', \%o); print join(",", map { "$_=$o{$_}" } sort keys %o), " @ARGV\n" }
my ($host, $threads, @users, %def, $verb) = ('127.0.0.1', 1); { local @ARGV = qw(--host=127.0.0.1 -t 3 --user a --user=b --def x=1 --no-verb file); GetOptions('host|h=s' => \$host, 't|threads=i' => \$threads, 'user=s' => \@users, 'def=s' => \%def, 'verb!' => \$verb) or die; print "$host $threads @users $def{x} $verb @ARGV\n" }
my $l = new IO::Socket::INET(Listen => 10, LocalAddr => $host, Proto => 'tcp', Reuse => 1) || die; my $port = $l->sockport; my $srv = fork(); if ($srv == 0) { for (1 .. 6) { my $c = $l->accept; $c->autoflush; print $c "login: "; chomp(my $u = <$c>); print $c "Password: "; chomp(my $p = <$c>); print $c "$u:$p" eq 'admin:example2' ? "Last login: now\n\$ " : "Login incorrect\n"; close $c } exit } close $l;
my @w = map { chomp; $_ } <DATA>; my %kid; my @res; for my $u (qw(root admin)) { my $r; my $pid = open($r, "-|"); if (!$pid) { for my $p (@w) { my $s = IO::Socket::INET->new(PeerAddr => $host, PeerPort => $port, Timeout => 3) or next; my $b; sysread($s, $b, 100); syswrite $s, "$u\n"; sysread $s, $b, 100; syswrite $s, "$p\n"; $b = ''; while (sysread $s, my $x, 100) { $b .= $x } print "$u $p ", $b =~ /incorrect/ ? "no" : "YES", "\n" } exit 0 } $kid{$pid} = $r } for my $p (sort { $a <=> $b } keys %kid) { my $fh = $kid{$p}; push @res, <$fh>; close $fh } print sort @res; waitpid $srv, 0; print "done\n";
__DATA__
example1
example2
example3
