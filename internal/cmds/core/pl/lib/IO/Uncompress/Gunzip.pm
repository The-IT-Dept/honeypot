package IO::Uncompress::Gunzip;
use Compress::Zlib ();
our @ISA = 'Exporter';
our @EXPORT_OK = qw(gunzip $GunzipError);
our %EXPORT_TAGS = (all => [@EXPORT_OK]);
our $GunzipError;
sub gunzip {
    my ($i, $o) = @_;
    my $d;
    if (ref $i eq 'SCALAR') { $d = $$i } else { my $h = $i; unless (ref $i) { undef $h; open $h, '<', $i or do { $GunzipError = "cannot open file '$i': $!"; return } } local $/; $d = <$h> }
    my $r = Compress::Zlib::memGunzip($d);
    unless (defined $r) { $GunzipError = 'Bad Magic'; return }
    if (ref $o eq 'SCALAR') { $$o = $r } else { my $h = $o; unless (ref $o) { undef $h; open $h, '>', $o or do { $GunzipError = "cannot open file '$o': $!"; return } } print $h $r; close $h unless ref $o }
    1;
}
