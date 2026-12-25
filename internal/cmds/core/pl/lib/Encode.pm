package Encode;
our @ISA = 'Exporter';
our @EXPORT = qw(decode decode_utf8 encode encode_utf8 str2bytes bytes2str encodings find_encoding find_mime_encoding clone_encoding);
our @EXPORT_OK = qw(is_utf8 _utf8_off _utf8_on from_to FB_CROAK FB_DEFAULT FB_QUIET FB_WARN LEAVE_SRC);
our %EXPORT_TAGS = (all => [@EXPORT, @EXPORT_OK], default => [@EXPORT], fallbacks => [qw(FB_CROAK FB_DEFAULT FB_QUIET FB_WARN)]);
sub FB_DEFAULT () { 0 }
sub FB_CROAK () { 1 }
sub FB_QUIET () { 4 }
sub FB_WARN () { 6 }
sub LEAVE_SRC () { 8 }
sub _utf8_on { '' }
sub _utf8_off { '' }
sub from_to ($$$;$) { my (undef, $f, $t) = @_; $_[0] = encode($t, decode($f, $_[0])); length $_[0] }
sub find_encoding { my $n = shift; my $s = bless {Name => $n}, 'Encode::Encoding'; eval { $s->encode('a'); 1 } ? $s : undef }
sub encodings { qw(ascii ascii-ctrl iso-8859-1 null utf-8-strict utf8) }
package Encode::Encoding;
sub name { $_[0]{Name} }
sub mime_name { uc $_[0]{Name} }
sub encode { Encode::encode($_[0]{Name}, $_[1]) }
sub decode { Encode::decode($_[0]{Name}, $_[1]) }
