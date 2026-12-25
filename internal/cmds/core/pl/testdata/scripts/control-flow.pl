use strict;
OUTER: for my $i (1..3) { for my $j (1..3) { next OUTER if $j == 2; last OUTER if $i == 3; print "$i$j " } } print "\n";
my $i = 0; while ($i < 5) { $i++; next if $i % 2; print $i } continue { print "c" } print "\n";
do { print $i--; } until $i <= 0; print "\n"; do { print "once\n" } while (0);
$i = 3; print $i-- while $i > 0; print "\n"; print "u\n" unless $i;
for (my $k = 0, my $z = 5; $k < 3; $k++, $z--) { print "$k$z " } print "\n";
{ print "block\n"; last; print "no\n"; }
my @a = (5, 3, 9, 1); print join(",", sort { $a <=> $b } @a), " ", join(",", reverse sort @a), " ", join(",", sort { $b <=> $a || $a cmp $b } @a), "\n";
my %h; $h{$_}++ for qw(a b a c a b); print join(",", map { "$_$h{$_}" } sort { $h{$b} <=> $h{$a} or $a cmp $b } keys %h), "\n";
print exists $h{a} ? "e" : "n", exists $h{zz} ? "e" : "n", delete $h{a}, exists $h{a} ? "e" : "n", scalar(keys %h), "\n";
my @m = ([1,2],[3,4]); print $m[1][0], $m[1]->[1], scalar(@{$m[0]}), "$m[0][1]", "\n"; push @{$m[2]}, 7; print scalar(@m), $m[2][0], "\n";
my $r = { list => [1,2,3], h => { x => 'y' }, c => sub { return "called @_" } }; print "$r->{list}[1] $$r{list}[0] @{$r->{list}} ${$r->{h}}{x} ", $r->{c}->(1, 2), " ", &{$r->{c}}(3), "\n";
sub fact { my $n = shift; return $n <= 1 ? 1 : $n * fact($n - 1) } print fact(10), "\n";
sub ctx { return wantarray ? "list" : defined(wantarray) ? "scalar" : "void" } my @l = ctx(); my $s = ctx(); print "$l[0] $s\n";
my ($p, $q, @rest) = (1, 2, 3, 4); ($p, $q) = ($q, $p); print "$p$q@rest\n"; my $count = () = "abcabc" =~ /b/g; print "$count\n";
print "a" . 1 + 2, "\n"; print "3 apples" * 2, "\n"; print "10" + "20", " ", "1" . "2", " ", "5" x 3, " ", 2 ** 10, " ", 7 % 3, " ", -7 % 3, " ", int(7 / 2), " ", 7 / 2, "\n";
my @x = (1) x 3; print "@x\n"; my $u; { no warnings; print "u:", $u // "undef", "\n"; } $u ||= 5; $u &&= 6; $u //= 7; $u .= "x"; print "$u\n";
print "ok\n" if "abc" lt "abd" and not "a" eq "b" and 1 <=> 2 and ("a" cmp "b") == -1; print join(",", 1 <=> 2, "b" cmp "a", 1 == 1, !!0 eq ""), "\n";
eval { die "oops\n" }; print "err: $@"; eval { die { code => 42 } }; print "code $@->{code}\n"; eval { die [1, 2] }; print "arr @{$@}\n"; eval { my $z = 1 / 0; }; print $@; eval { eval { die "in\n" }; print "i $@"; die "out\n" }; print "o $@";
print "val ", eval { 42 }, " ", eval("1+") // "undef", " ", ($@ ? "syn" : "none"), "\n";
my $str = "x" . "-" x 10 . "x"; print length $str, " ", substr($str, 0, 3), " ", substr($str, -2), " ", index($str, "-"), " ", rindex($str, "-"), " ", ucfirst lc "HELLO", " ", lcfirst "ABC", "\n";
substr($str, 0, 1) = "YY"; print "$str\n"; substr($str, 0, 2, "Z"); print "$str\n"; my $rev = reverse "abc"; print "$rev\n"; print join(",", reverse 1..3), "\n";
print join("|", "a1b2c3" =~ /(\w)(\d)/g), "\n"; while ("k1=v1;k2=v2" =~ /(\w+)=(\w+)/g) { print "$1>$2 " } print "\n"; (my $t = "  trim  ") =~ s/^\s+|\s+$//g; print "[$t]\n";
my @sorted = map { $_->[0] } sort { $a->[1] <=> $b->[1] } map { [$_, length] } qw(ccc a bb); print "@sorted\n"; print "@{[grep { $_ > 2 } 1..5]} ", scalar(grep { /a/ } qw(a b ab)), "\n";
local $, = "-"; local $\ = "!\n"; print 1, 2, 3; { local $" = ":"; my @z = (1, 2); print "@z"; }
$, = undef; $\ = undef; print splice(@{[1..5]}, 1, 2), "\n"; my @sp = (1..5); splice(@sp, 1, 2, "a", "b", "c"); print "@sp\n"; print "$#{[1,2,3]} $#sp\n";
my ($first) = grep { $_ eq "b" } @sp; print "$first\n"; print "chained: ", (1 < 2) == 1 ? "y" : "n", "\n"; my @e = (); print "empty\n" unless @e; print "n: ${\($#e)}\n";
print join(",", (1..3, 'a'..'e', 'aa'..'ad')), "\n"; my $v = "a9"; $v++; print "$v "; $v = "Zz"; $v++; print "$v "; $v = "zz"; $v++; print "$v\n"; printf("%s %s\n", 1e3, 1_000_000); print 0x1f, " ", 0b101, " ", 0o17 // '', " ", 017, " ", 1.50, " ", 1e20, " ", 1/3, " ", 1e-5, " ", 255 == 255.0, "\n";
