package Getopt::Long;
our @ISA = 'Exporter';
our @EXPORT = qw(GetOptions $REQUIRE_ORDER $PERMUTE $RETURN_IN_ORDER);
our @EXPORT_OK = qw(HelpMessage VersionMessage Configure GetOptionsFromArray GetOptionsFromString);
our ($REQUIRE_ORDER, $PERMUTE, $RETURN_IN_ORDER) = (0 .. 2);
my %c = (permute => 1, ignore_case => 1, auto_abbrev => 1);
sub import { my $p = shift; my (@n, @c); while (@_) { my $a = shift; if ($a eq ':config') { @c = @_; last } push @n, $a } Configure(@c); Exporter::export_to_level($p, 1, $p, @n ? (@EXPORT, @n) : ()) }
sub Configure { for (@_) { my $v = s/^no_?(?=\w)// ? 0 : 1; s/ignorecase/ignore_case/; if ($_ eq 'gnu_getopt') { @c{qw(bundling ignore_case)} = (1, 0) } elsif ($_ eq 'posix_default' || $_ eq 'require_order') { $c{permute} = 0 } else { $c{$_} = $v } if ($_ eq 'bundling' && $v) { $c{ignore_case} = 0 } } }
sub GetOptions { GetOptionsFromArray(\@ARGV, @_) }
sub GetOptionsFromArray {
    my ($argv, @spec) = @_;
    my $h = ref $spec[0] && ref $spec[0] eq 'HASH' ? shift @spec : undef;
    my (%o, $other);
    while (@spec) {
        my $s = shift @spec;
        my $d = @spec && ref $spec[0] ? shift @spec : undef;
        if ($s eq '<>') { $other = $d; next }
        my ($n, $t) = $s =~ /^([\w|?-]*?)((?:[!+]|[=:][siof\d+-][@%]?(?:\{.*\})?)?)$/ or die "Error in option spec: \"$s\"\n";
        my @n = split /\|/, $n;
        if (!$d) { if ($h) { $d = exists $h->{$n[0]} && ref $h->{$n[0]} ? $h->{$n[0]} : $t =~ /\@/ ? ($h->{$n[0]} ||= []) && undef : \$h->{$n[0]} if 1 } else { my $to = 'main'; no strict 'refs'; (my $v = $n[0]) =~ s/\W/_/g; $d = \${"${to}::opt_$v"} } }
        $o{$c{ignore_case} && length $_ > ($c{bundling} ? 1 : 0) ? lc : $_} = [$n[0], $t, $d, $h] for @n;
    }
    my ($ok, @rest) = 1;
    while (@$argv) {
        my $a = shift @$argv;
        if ($a eq '--') { push @rest, @$argv; @$argv = (); last }
        if ($a !~ /^-./) { if ($other) { $other->($a) } elsif ($c{permute}) { push @rest, $a } else { unshift @$argv, $a; last } next }
        my ($dash, $n, $v) = $a =~ /^(--?)([^=]+)(?:=(.*))?$/s;
        if ($c{bundling} && $dash eq '-' && length $n > 1) { my $f = substr $n, 0, 1; my $x = $o{$f}; my $r = substr($n, 1) . (defined $v ? "=$v" : ''); if ($x && $x->[1] =~ /^[=:]/) { $v = $r } else { unshift @$argv, "-$r" } $n = $f }
        my $k = $c{ignore_case} && length $n > ($c{bundling} ? 1 : 0) ? lc $n : $n;
        my ($x, $no) = ($o{$k}, 0);
        if (!$x && $k =~ /^no-?(.+)/ && $o{$1} && $o{$1}[1] eq '!') { $x = $o{$1}; $no = 1 }
        if (!$x && $c{auto_abbrev}) { my %m; $m{$o{$_}[0]} = $o{$_} for grep { index($_, $k) == 0 } keys %o; if (keys %m == 1) { ($x) = values %m } elsif (keys %m > 1) { warn "Option $n is ambiguous (" . join(', ', sort keys %m) . ")\n"; $ok = ''; next } }
        if (!$x) { if ($c{pass_through}) { push @rest, $a } else { warn "Unknown option: $n\n"; $ok = '' } next }
        my ($name, $t, $d) = @$x;
        if ($t =~ /^([=:])(.)([@%]?)/) {
            my ($must, $type, $list) = ($1 eq '=', $2, $3);
            if (!defined $v) { if ($must && @$argv || @$argv && $argv->[0] !~ /^-./) { $v = shift @$argv } elsif ($must) { warn "Option $n requires an argument\n"; $ok = ''; next } else { $v = $type eq 's' ? '' : 0 } }
            my $h = $list eq '%' || ref $d eq 'HASH';
            my $w = $v;
            my $key;
            ($key, $w) = $v =~ /^([^=]*)=?(.*)$/s if $h;
            if ($type eq 'i' && $w !~ /^[-+]?\d+$/ || $type eq 'f' && $w !~ /^[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?$/) { warn "Value \"$w\" invalid for option $n (" . ($type eq 'i' ? 'number' : 'real number') . " expected)\n"; $ok = ''; next }
            if ($h) { if (ref $d eq 'HASH') { $d->{$key} = $w } elsif (ref $d eq 'CODE') { $d->($name, $key, $w) } else { $$d->{$key} = $w } next }
            if (ref $d eq 'ARRAY') { push @$d, $w } elsif (ref $d eq 'CODE') { eval { $d->($name, $w); 1 } or do { warn $@; $ok = '' } } elsif ($list eq '@') { if ($d) { push @{$$d}, $w } else { push @{$x->[3]{$name}}, $w } } else { $$d = $w }
        } elsif (ref $d eq 'CODE') { $d->($name, $no ? 0 : 1) } elsif ($t eq '+') { $$d = ($$d || 0) + 1 } elsif (ref $d eq 'ARRAY') { push @$d, 1 } else { $$d = $no ? 0 : 1 }
    }
    @$argv = (@rest, @$argv);
    $ok;
}
