package IO::Dir;
use Symbol;
sub new { my ($c, $d) = @_; my $s = bless gensym, $c; if (defined $d) { opendir $s, $d or return undef } $s }
sub open { opendir $_[0], $_[1] }
sub read { readdir $_[0] }
sub rewind { rewinddir $_[0] }
sub close { closedir $_[0] }
