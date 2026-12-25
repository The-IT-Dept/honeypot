package Term::ANSIColor;
our @ISA = 'Exporter';
our %c = (clear => 0, reset => 0, bold => 1, dark => 2, faint => 2, italic => 3, underline => 4, underscore => 4, blink => 5, reverse => 7, concealed => 8);
{ my $i = 0; for (qw(black red green yellow blue magenta cyan white)) { $c{$_} = 30 + $i; $c{"on_$_"} = 40 + $i; $c{"bright_$_"} = 90 + $i; $c{"on_bright_$_"} = 100 + $i; $i++ } }
our @EXPORT = qw(color colored);
our @EXPORT_OK = qw(uncolor colorstrip colorvalid coloralias);
our %EXPORT_TAGS = (constants => [map { uc } sort keys %c], pushpop => [qw(PUSHCOLOR POPCOLOR LOCALCOLOR)]);
push @EXPORT_OK, @{$EXPORT_TAGS{constants}};
our ($AUTORESET, $EACHLINE);
for my $n (keys %c) { no strict 'refs'; *{uc $n} = sub { my $s = join '', @_; "\e[$c{$n}m" . $s . ($AUTORESET && length $s ? "\e[0m" : '') } }
sub color { my @k = map { split } @_; for (@k) { exists $c{lc $_} or do { require Carp; Carp::croak("Invalid attribute name $_") } } @k ? "\e[" . join(';', map { $c{lc $_} } @k) . 'm' : '' }
sub colored { my ($s, @a); if (ref $_[0]) { @a = @{shift()}; $s = join '', @_ } else { $s = shift; @a = @_ } my $c = color(@a); length $s ? $c . $s . "\e[0m" : '' }
sub colorstrip { my @s = @_; s/\e\[[\d;]*m//g for @s; wantarray ? @s : join '', @s }
sub colorvalid { for (map { split } @_) { return 0 unless exists $c{lc $_} } 1 }
