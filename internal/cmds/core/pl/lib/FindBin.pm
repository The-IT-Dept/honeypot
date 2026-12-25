package FindBin;
use Cwd ();
use File::Basename;
our @ISA = 'Exporter';
our @EXPORT_OK = qw($Bin $Script $RealBin $RealScript $Dir $RealDir);
our ($Bin, $Script, $RealBin, $RealScript);
if ($0 eq '-e' || $0 eq '-') { $Script = $RealScript = $0; $Bin = $RealBin = Cwd::getcwd() }
else { my $p = $0 =~ m{^/} ? $0 : Cwd::getcwd() . "/$0"; ($Script, $Bin) = fileparse($p); $Bin = Cwd::abs_path($Bin); my $r = Cwd::abs_path($p) || $p; ($RealScript, $RealBin) = fileparse($r); $RealBin =~ s{(.)/$}{$1} }
our ($Dir, $RealDir) = ($Bin, $RealBin);
