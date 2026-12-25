#!/usr/bin/perl
# Writes and runs scripts of other kinds.
use strict; my $n = 3; open my $f, '>', 'gen.sh'; print $f <<'SH', <<"MORE"; close $f; chmod 0700, 'gen.sh'; print `./gen.sh a "b c"`; print $?, "\n"; open(P, "|-", "$^X -") or die; print P <<"EOP"; close P; print "sub $?\n";
#!/bin/sh
echo "$# $1 $2"
SH
for i in `seq $n`; do echo n\$i; done
MORE
print "inner ", $n * 2, "\\n"; exit 0;
EOP
print `$^X -e 'print "nested @ARGV\n"' x y`; my $code = 'my $s = 0; $s += $_ for 1..4; $s'; print eval $code, "\n"; my $t = eval { eval { die { code => 5 } }; die $@ if ref $@; 1 }; print $@->{code}, "\n"; eval { warn "to err\n"; die bless({ m => 'obj' }, 'Err') }; print ref $@, $@->{m}, "\n"; package Err { sub new { bless {}, shift } } print "line ", __LINE__, "\n"; die sprintf("%s: %s\n", "fatal", "bye");
