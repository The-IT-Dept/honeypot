#!/usr/bin/perl
# What scripts of this kind lean on without a thought: a log in place of STDOUT, each on a list, packed text, time limits.
use strict;
my $log = "/tmp/w/log.$$";
open(my $keep, ">&", \*STDOUT) or die; open(STDOUT, ">$log") or die; $| = 1; print "ours\n"; system("echo from a shell"); system("echo", "from a program"); print `echo caught`; print "more\n";
open(STDERR, ">&STDOUT") or die; system("echo to stderr >&2"); open(STDOUT, ">&", $keep) or die; open(my $l, "<", $log) or die; print "log: $_" while <$l>; close $l; unlink $log;
my @x = qw(a b c); while (my ($i, $v) = each @x) { print "$i=$v " } print "\n"; my ($k) = each @x; keys @x; $k = each @x; print "$k\n"; { my ($i, $v) = each @x; $v = 'z' } print "@x\n";
($_ = "aabbccdd") =~ tr/a-c//s; print "$_\n"; (my $n = "x  y   z") =~ tr/ //s; print "$n\n"; (my $m = "aabb") =~ tr/a-z//cs; print "$m\n";
printf "%v02x %vd %v03d %vX\n", "10.0.200.1", "1.22.333", "1.2", "\xab\xcd";
my $packed = pack("u", 'print "unpacked ", 6 * 7, "\n"; 1') ; eval(unpack("u", $packed)) or print "err $@"; eval "print qq(ends at a zero\\n);\0\0\0"; print $@; eval unpack("a40", 'print "padded\n";'); print $@;
my $r = eval { local $SIG{ALRM} = sub { die "late\n" }; alarm 1; select(undef, undef, undef, 5) }; print defined $r ? "in time\n" : "error: $@"; $r = eval { $SIG{ALRM} = sub { die "again\n" }; alarm 1; sleep 5 }; print "error: $@"; alarm 0;
my $deep = 3; print eval q{ my $a = 4; eval q{ my $b = 5; eval q{ "$deep$a$b" } } }, "\n"; sub inner { my $own = shift; eval q{ eval q{ $own * 2 } } } print inner(21), "\n";
INIT { print "init\n" } BEGIN { print "begin\n" } END { print "end\n" }
eval { my $o = bless {}, 'Thing'; $o->nothing }; print $@; eval { Nothing->new }; print $@;
