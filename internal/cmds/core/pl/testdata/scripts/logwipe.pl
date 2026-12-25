#!/usr/bin/perl
# Takes an address out of text logs and a record out of a wtmp-like file.
use strict; my $ip = '192.0.2.66';
open(my $o, '>', 'auth.log') or die; print $o "Dec  1 10:00:0$_ box sshd[$_]: Accepted password for root from ", ($_ % 3 ? "192.0.2.1$_" : $ip), " port 4$_ ssh2\n" for 1 .. 9; close $o;
{ local ($^I, @ARGV) = ('.orig', 'auth.log'); while (<>) { next if /\Q$ip\E/; print } }
open my $i, '<', 'auth.log'; my @l = <$i>; close $i; print scalar(@l), " left\n", @l[0, -1];
print -s 'auth.log.orig' > -s 'auth.log' ? "smaller\n" : "same\n";
my $rec = "s x2 i a32 a4 a32 a256 s2 l l2 i4 a20"; my $len = length pack($rec); print "record $len\n";
open(my $w, '>', 'wtmp') or die; binmode $w;
print $w pack($rec, 7, 100 + $_, "pts/$_", "ts/$_", $_ == 2 ? "ghost" : "user$_", "h$_", 0, 0, 0, 1700000000 + $_, 0, 192, 0, 2, $_, "") for 1 .. 4; close $w;
open($w, '+<', 'wtmp') or die; binmode $w; my ($out, $b) = ('');
while (read($w, $b, $len) == $len) { my @f = unpack($rec, $b); s/\0.*//s for @f[2, 4]; printf "%d %s %s\n", @f[1, 2, 4]; $out .= $b unless $f[4] eq 'ghost' }
seek($w, 0, 0); print $w $out; truncate($w, length $out); close $w; print -s 'wtmp', " ", (-s _) / $len, "\n";
utime 1000000000, 1000000000, 'wtmp'; my @s = stat 'wtmp'; print "$s[8] $s[9]\n"; print scalar(gmtime($s[9])), "\n";
my $old = 'auth.log.orig'; rename $old, 'x.old' or print "no: $!\n"; print join(",", sort glob("*.{log,old}")), "\n"; print unlink(<x.*d>), "\n";
