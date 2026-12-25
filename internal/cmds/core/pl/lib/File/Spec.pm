package File::Spec;
use Cwd ();
sub canonpath { my (undef, $p) = @_; return unless defined $p; $p =~ s{/{2,}}{/}g; $p =~ s{(?:/\.)+(?:/|\z)}{/}g; $p =~ s{^(?:\./)+}{}s unless $p eq './'; $p =~ s{^/(?:\.\./)+}{/}; $p =~ s{^/\.\.\z}{/}; $p =~ s{/\z}{} unless $p eq '/'; $p }
sub catdir { my $s = shift; $s->canonpath(join '/', @_, '') }
sub catfile { my $s = shift; my $f = $s->canonpath(pop); return $f unless @_; my $d = $s->catdir(@_); $d .= '/' unless substr($d, -1) eq '/'; $d . $f }
sub curdir { '.' }
sub updir { '..' }
sub rootdir { '/' }
sub devnull { '/dev/null' }
sub tmpdir { defined $ENV{TMPDIR} && -d $ENV{TMPDIR} ? $ENV{TMPDIR} : '/tmp' }
sub no_upwards { my $s = shift; grep { $_ ne '.' && $_ ne '..' } @_ }
sub case_tolerant { 0 }
sub file_name_is_absolute { $_[1] =~ m{^/}s ? 1 : '' }
sub path { map { length $_ ? $_ : '.' } split /:/, $ENV{PATH}, -1 }
sub splitpath { my ($s, $p, $n) = @_; return ('', $p, '') if $n; $p =~ m{^((?:.*/(?:\.\.?\z)?)?)([^/]*)}s; ('', $1, $2) }
sub splitdir { split m{/}, $_[1], -1 }
sub catpath { my ($s, $v, $d, $f) = @_; $d .= '/' if length $d && length $f && $d !~ m{/\z}; $d . $f }
sub join { my $s = shift; $s->catfile(@_) }
sub rel2abs { my ($s, $p, $b) = @_; return $s->canonpath($p) if $p =~ m{^/}; $b = Cwd::getcwd() unless defined $b && length $b; $b = $s->rel2abs($b) unless $b =~ m{^/}; $s->catdir($b, $p) }
sub abs2rel { my ($s, $p, $b) = @_; $b = Cwd::getcwd() unless defined $b && length $b; my @p = grep { length } split m{/}, $s->rel2abs($p); my @b = grep { length } split m{/}, $s->rel2abs($b); while (@p && @b && $p[0] eq $b[0]) { shift @p; shift @b } CORE::join('/', ('..') x @b, @p) || '.' }
