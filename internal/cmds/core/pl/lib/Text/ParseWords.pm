package Text::ParseWords;
our @ISA = 'Exporter';
our @EXPORT = qw(shellwords quotewords nested_quotewords parse_line);
sub shellwords { my @l = @_ ? @_ : $_; s/\A\s+// for @l; grep { defined && length } quotewords('\s+', 0, @l) }
sub quotewords { my ($d, $k, @l) = @_; map { parse_line($d, $k, $_) } @l }
sub nested_quotewords { my ($d, $k, @l) = @_; map { [parse_line($d, $k, $_)] } @l }
sub parse_line {
    my ($d, $keep, $l) = @_;
    my ($w, @p);
    while (length $l) {
        if ($l =~ s/^"((?:[^"\\]|\\.)*)"//s) { my $q = $1; if ($keep) { $q = qq("$q") } else { $q =~ s/\\(.)/$1/sg } $w = defined $w ? $w . $q : $q }
        elsif ($l =~ s/^'((?:[^'\\]|\\.)*)'//s) { my $q = $1; $q = "'$q'" if $keep; $w = defined $w ? $w . $q : $q }
        elsif ($l =~ s/^(?:$d)//s) { push @p, $w; undef $w; push @p, undef if 0 }
        elsif ($l =~ s/^\\(.)//s) { my $q = $keep ? "\\$1" : $1; $w = defined $w ? $w . $q : $q }
        elsif ($l =~ s/^([^"'\\])//s) { $w = defined $w ? $w . $1 : $1 }
        else { return () }
    }
    push @p, $w if defined $w;
    @p;
}
