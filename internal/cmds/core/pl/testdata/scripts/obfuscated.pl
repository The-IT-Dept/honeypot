# The ways a kit hides what it runs.
my $s = 'print "layer one\n";'; eval unpack u => pack u => $s;
eval join '', map { chr } (112,114,105,110,116,32,34,108,97,121,101,114,32,116,119,111,92,110,34); print $@;
my $r = reverse ';"n\eerht reyal" tnirp'; eval $r; (my $t = 'cevag "ebg13\a";') =~ tr/A-Za-z/N-ZA-Mn-za-m/; eval $t;
eval pack 'w*', unpack 'w*', pack 'w*', map ord, split //, 'print "ber\n";'; my $k = 0x2a; my $x = join '', map { chr(ord($_) ^ $k) } split //, "print qq{xor\\n}"; eval join '', map { chr(ord($_) ^ $k) } split //, $x;
$_ = q{print"four\n"}; eval; eval { eval "die qq{in\\n}"; print "got $@"; die "out\n" }; print "then $@"; my $code = "sub { return \$_[0] * 2 }"; print eval($code)->(21), "\n";
&{ sub { print "anon @_\n" } }(1, 2); &{"named"}("sym"); sub named { print "by name @_\n" } my $n = "named"; &$n("var"); __PACKAGE__->can('named')->("can"); "main"->$n(); *alias = \&named; alias("glob");
@h{qw(a b)} = (1, 2); print map({ "$_=$h{$_};" } sort keys %h), "\n"; print "\x41\x{42}\103\cA" eq "ABC\001" ? "esc\n" : "no\n"; print chr(0x70) . "\x65\x72\x6c", "\n"; print eval { "\Lup\E \Udown\E \ufirst \Qa.b\E" }, "\n";
$_ = "aGk="; tr#A-Za-z0-9+/##cd; tr#A-Za-z0-9+/# -_#; my $len = pack("c", 32 + 0.75 * length); print unpack("u", $len . $_), "\n"; print "ok\n" if "abc" =~ m'b' and "a/b" =~ m#/# and "a|b" =~ m|a\|b| and "x,y" =~ m,x\,y, and "p{2}" =~ m{p\{2\}} and "q!" =~ m!q\!!;
($a, $b) = ("a:b" =~ m;(.):(.);); print "$a$b\n"; ($c = "a,b,a") =~ s,a,x,g; print "$c\n"; $c =~ s{x}
 {y}; $c =~ s(b)[z]; $c =~ s<x>/w/; print "$c\n"; $c =~ y,a-z,A-Z,; $c =~ tr{A-Z}{a-z}; print "$c ", ($c =~ tr/a-z//), "\n"; print qq#a#, qq'$c', q(b(c)d), qq<$c<x>>, qw/a b/[1], "\n"; print "@{[qw!a b!, qw,c d,]}\n"; my $re = qr,^h(.)$,i; print "HI" =~ $re ? $1 : "no", "\n"; print "yes\n" if "http://example.com:81/x" =~ m,^http://([^/:]+)(?::(\d+))?(/\S*)?$,i; print "$1 $2 $3\n";
print <<A . <<"B" . <<'C' . lc(<<~D); print "end\n";
a $c
A
b @{[1+1]}
B
c $c\n
C
    IND
      ENT
    D
