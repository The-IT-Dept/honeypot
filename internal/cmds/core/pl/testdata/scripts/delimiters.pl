# Every operator that takes quotes, with every kind of delimiter an intruder may pick.
use strict;
my $url = 'http://example.com/a,b';
for my $op ('m', 'qr') {
	for my $d (qw(, ! % @ ^ | ~ - + = : ; . " ` & * / ?), '#', '{}', '[]', '()', '<>') {
		my ($open, $close) = length $d == 2 ? split(//, $d) : ($d, $d);
		my $re = '^HTTP(S?)';
		$re =~ s/\Q$_\E/\\$_/g for grep { !/[()]/ } $open eq $close ? $open : ();
		$re = '^http' if $d =~ /^[\^?]/;
		$re = 'http' if $d eq '^';
		my $r = eval "\$url =~ $op$open$re${close}i ? 1 : 0";
		print "$op$d ", defined $r ? $r : "died $@", "\n";
	}
}
print $url =~ m,^http://([^/]+)/,i ? "$1\n" : "no\n";
print $url =~ m !example!, " ", $url =~ m
	{ example }x, "\n";
(my $a = $url) =~ s,http://,,; print "$a\n";
($a = $url) =~ s{http}
	# a comment between
	{ftp}; print "$a\n";
($a = $url) =~ s(http)[<$&>]; print "$a\n";
($a = $url) =~ s<(\w+)://><$1:>; print "$a\n";
($a = $url) =~ s|/|{|g; print "$a\n";
($a = $url) =~ s!/!\!!g; print "$a\n";
($a = $url) =~ s'http'$x'; print "$a\n";
($a = $url) =~ s;(\w+)$;uc $1;e; print "$a\n";
($a = $url) =~ s{(\w)}{ { my %h = (c => $1); uc $h{c} } }ge; print "$a\n";
($a = $url) =~ tr,a-z/,A-Z_,; print "$a\n";
($a = $url) =~ tr{a-m}{n-z}; print "$a\n";
($a = $url) =~ y#a-y#b-z#; print "$a\n";
($a = $url) =~ tr(/)[|]; print "$a\n";
($a = $url) =~ y!a-zA-Z!!cd; print "$a\n";
($a = $url) =~ tr-a\-y-b\-z-; print "$a\n";
print q,a b,, q{a{b}c}, q(a(b)c), q<a<b>c>, q[a[b]c], q#a b#, q!a\!b!, q'a\'b', q;x;, "\n";
print qq,$a\n,, qq{$a {b}{$url}\n}, qq#$url\n#, qq'$url\n', qq|a\|b\n|, qq(a(b)\n), qq @ $url\n@;
print join('|', qw,a b,, qw!c d!, qw#e f#, qw{g {h} i}, qw<j k>, qw[l m], qw/n o/, qw'p q', qw
	(r s)), "\n";
print join('|', split m,/+,, $url), " ", join('|', split qr!,!, $url), "\n";
my %h = (q => 1, s => 2, y => 3, m => 4, tr => 5, qw => 6); print join(' ', map { "$_$h{$_}" } sort keys %h), " $h{q}$h{s}$h{y}$h{m}$h{tr}\n";
print "ok\n" if 'a.b' =~ m.a\.b. && 'a?b' =~ m?a\?b? && 'aab' =~ m*a\*b*; print "end\n";
