use strict; use warnings;
# delimiters
$_ = "http://example.com:8080/a/b?c=d";
print "1 $1|$2|$3\n" if m,^http://([^/:]+)(?::(\d+))?(/\S*)?$,i;
print "2 ok\n" if m#^http://#;
print "3 ok\n" if m{^http://}x and m(example) and m[com] and m<a/b> and m!\?c! and m|c=d$| and m"8080" and m'com:8' and m;/b; and m%d$% and m+a/b\?+ and m=http= and m:http\:: ;
(my $a = $_) =~ s,/,|,g; print "4 $a\n";
($a = $_) =~ s{http}{ftp}; print "5 $a\n";
($a = $_) =~ s(http)
  <gopher>; print "6 $a\n";
($a = $_) =~ s[(\d+)]{$1+1}e; print "7 $a\n";
($a = $_) =~ s!example!x!; print "8 $a\n";
($a = $_) =~ tr/a-z/A-Z/; print "9 $a\n";
($a = $_) =~ y,/,_,; print "10 $a\n";
($a = $_) =~ tr{a-c}{x-z}; print "11 $a\n";
($a = $_) =~ tr#/#\\#; print "12 $a\n";
my $n = ($a = $_) =~ tr/a-zA-Z//; print "13 $n\n";
print q(paren (nested) ok), q{brace {n}}, q[br], q<an>, q!ex!, q,comma,, q/sl/, q|p|, q#h#, "\n";
print qq(p $n), qq{b $n}, qq[b $n], qq<a $n>, qq!e $n!, qq,c $n,, qq|p $n|, qq#h $n#, qq'x $n', "\n";
print join("+", qw(a b c), qw/d e/, qw[f g], qw{h}, qw<i j>, qw!k l!, qw,m n,, qw|o|), "\n";
my @r = (qr/a/i, qr{b}x, qr(c), qr,d,m, qr!e!s, qr'$f'); print "@r\n";
my $s = "a.b.c"; print join("|", split(/\./, $s)), " ", join("|", split m,\., => $s), " ", join("|", split "b", $s), "\n";
print "yes\n" if "foo" =~ m ,foo, ;
my %h = (s => 1, y => 2, tr => 3, m => 4, q => 5, qq => 6); print "$h{s}$h{y}$h{tr}$h{m}$h{q}$h{qq} ", join(",", map { "$_=$h{$_}" } sort keys %h), "\n";
my $x = { q => 1, y => { s => 2 } }; print $x->{y}{s}, $x->{q}, "\n";
print "A\tB\x41\x{42}\101\cA\e[0m\0end\n";
print 'single $x @y \n', "\n";
my @l = (1,2,3); print "last $#l $l[-1] $l[$#l] @l[0,1] ${\ scalar @l} @{[ map { $_*2 } @l ]}\n";
print "email\@example.com cost \$5 50% done\n";
my $str = <<"A" . <<'B' . <<~C;
interp $n
A
raw $n
B
   indented $n
     more
   C
print $str;
printf "%s %5d|%-5d|%05d %x %X %o %b %e %g %.3f %c %% %5s|%-5s|\n", "s", 42, 42, 42, 255, 255, 8, 5, 12345.678, 0.0001, 3.14159, 65, "ab", "cd";
printf "%3\$s %1\$s %2\$s\n", "a", "b", "c"; printf "%vd %s\n", "1.22.333", "x"; printf "%*d|%-*d|%.*f\n", 5, 42, 5, 42, 2, 3.14159;
