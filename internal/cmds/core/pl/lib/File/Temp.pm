package File::Temp;
use IO::File;
our @ISA = qw(IO::File Exporter);
our @EXPORT = qw(tempfile tempdir tmpnam tmpfile unlink0 cleanup SEEK_SET SEEK_CUR SEEK_END);
our @EXPORT_OK = qw(mktemp mkstemp mkdtemp mkstemps);
our %EXPORT_TAGS = (POSIX => [qw(tmpnam tmpfile)], mktemp => [qw(mktemp mkstemp mkdtemp mkstemps)], seekable => [qw(SEEK_SET SEEK_CUR SEEK_END)]);
our $KEEP_ALL = 0;
use overload '""' => sub { ${*{$_[0]}}{f} }, 'bool' => sub { 1 }, '0+' => sub { fileno $_[0] }, fallback => 1;
my (@files, @dirs);
my $me = $$;
sub _name { my $t = shift; my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9, '_'); $t =~ s/X(?=X*\z)/$c[rand @c]/ge; $t }
sub _make { my ($t, $s, $dir) = @_; for (1 .. 50) { my $n = _name($t) . $s; if ($dir) { return $n if mkdir $n, 0700 } elsif (sysopen my $h, $n, 0302, 0600) { return ($h, $n) } last unless $! == 17 } require Carp; Carp::croak('Error in ' . ($dir ? 'tempdir' : 'tempfile') . "() using template $t: Could not create " . ($dir ? 'directory' : 'temp file') . " $t: $!") }
sub _where { my ($t, %o) = @_; my $d = defined $o{DIR} ? $o{DIR} : !defined $t || $o{TMPDIR} ? $ENV{TMPDIR} || '/tmp' : ''; $t = 'XXXXXXXXXX' unless defined $t; length $d ? "$d/$t" : $t }
sub tempfile { my $t = @_ % 2 ? shift : undef; my %o = @_; $t = $o{TEMPLATE} if defined $o{TEMPLATE}; my ($h, $n) = _make(_where($t, %o), $o{SUFFIX} || ''); push @files, $n if $o{UNLINK} || !wantarray; wantarray ? ($h, $n) : $h }
sub tempdir { my $t = @_ % 2 ? shift : undef; my %o = @_; $t = $o{TEMPLATE} if defined $o{TEMPLATE}; my $d = _make(_where($t, %o), '', 1); push @dirs, $d if $o{CLEANUP}; $d }
sub new { my $c = shift; my $t = @_ % 2 ? shift : undef; my %o = @_; $t = $o{TEMPLATE} if defined $o{TEMPLATE}; my ($h, $n) = _make(_where($t, %o), $o{SUFFIX} || ''); push @files, $n unless exists $o{UNLINK} && !$o{UNLINK}; ${*$h}{f} = $n; bless $h, $c }
sub newdir { my $c = shift; my $d = tempdir(@_, CLEANUP => 1); bless {DIRNAME => $d}, 'File::Temp::Dir' }
sub filename { ${*{$_[0]}}{f} }
sub unlink_on_destroy { 1 }
sub tmpnam { my ($h, $n) = _make('/tmp/XXXXXXXXXX', ''); wantarray ? ($h, $n) : $n }
sub tmpfile { (tmpnam())[0] }
sub mktemp { _name(shift) }
sub mkstemp { _make(shift, '') }
sub mkstemps { _make(@_) }
sub mkdtemp { _make(shift, '', 1) }
sub unlink0 { unlink $_[1] }
sub cleanup { return if $$ != $me || $KEEP_ALL; unlink @files; @files = (); if (@dirs) { require File::Path; File::Path::rmtree([@dirs]); @dirs = () } }
END { cleanup() }
package File::Temp::Dir;
use overload '""' => sub { $_[0]{DIRNAME} }, fallback => 1;
sub dirname { $_[0]{DIRNAME} }
