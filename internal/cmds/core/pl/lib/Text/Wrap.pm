package Text::Wrap;
our @ISA = 'Exporter';
our @EXPORT = qw(wrap fill);
our @EXPORT_OK = qw($columns $break $huge $unexpand $tabstop $separator $separator2);
our ($columns, $break, $huge, $unexpand, $tabstop, $separator) = (76, '(?=\s)(?:\r\n|\X)', 'wrap', 1, 8, "\n");
sub wrap {
    my ($a, $b, @t) = @_;
    my $t = join ' ', map { my $x = $_; $x =~ s/\s+\z//; $x } @t;
    my $tail = @t && $t[-1] =~ /(\n)\z/ ? $1 : '';
    my ($o, $p) = ('', $a);
    for my $para (split /\n/, $t, -1) {
        my $l = $p;
        my $n = 0;
        for my $w (grep { length } split /\s+/, $para) {
            if ($n && length($l) + 1 + length $w > $columns - 1) { $o .= "$l\n"; $l = $b; $n = 0 }
            while (length($l) + length $w > $columns - 1) { my $k = $columns - 1 - length $l; last if $k < 1; $o .= $l . substr($w, 0, $k, '') . "\n"; $l = $b }
            $l .= ($n ? ' ' : '') . $w;
            $n++;
        }
        $o .= "$l\n";
        $p = $b;
    }
    chomp $o;
    $o . $tail;
}
sub fill { join "\n", map { wrap($_[0], $_[1], $_) } split /\n\s*\n/, join "\n", @_[2 .. $#_] }
