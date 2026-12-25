package DirHandle;
sub new { my ($c, $d) = @_; my $s = bless {}, $c; if (defined $d) { $s->open($d) or return undef } $s }
sub open { my ($s, $d) = @_; opendir $s->{d}, $d }
sub read { my $s = shift; readdir $s->{d} }
sub rewind { my $s = shift; rewinddir $s->{d} }
sub close { my $s = shift; closedir $s->{d} }
1;
