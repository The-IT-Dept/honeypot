package File::Spec::Functions;
use File::Spec;
our @ISA = 'Exporter';
our @EXPORT = qw(canonpath curdir rootdir updir no_upwards file_name_is_absolute path);
our @EXPORT_OK = qw(devnull tmpdir splitpath splitdir catpath abs2rel rel2abs case_tolerant catdir catfile);
push @EXPORT, qw(catdir catfile);
our %EXPORT_TAGS = (ALL => [@EXPORT_OK, @EXPORT]);
for my $n (@EXPORT, @EXPORT_OK) { no strict 'refs'; my $c = File::Spec->can($n); *$n = sub { $c->('File::Spec', @_) } }
