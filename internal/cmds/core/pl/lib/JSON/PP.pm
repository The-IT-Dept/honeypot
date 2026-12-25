package JSON::PP;
our $VERSION = '4.16';
our @ISA = 'Exporter';
our @EXPORT = qw(encode_json decode_json from_json to_json);
@EXPORT = @EXPORT[0, 1];
require JSON::PP::Boolean;
our $true = do { my $v = 1; bless \$v, 'JSON::PP::Boolean' };
our $false = do { my $v = 0; bless \$v, 'JSON::PP::Boolean' };
sub true { $true }
sub false { $false }
sub null { undef }
sub is_bool { ref $_[0] eq 'JSON::PP::Boolean' }
sub encode_json { my $d = shift; _encode($d, {allow_nonref => 1}) }
sub decode_json { my $t = shift; _decode($t, {allow_nonref => 1}) }
sub new { bless {allow_nonref => 1}, shift }
for my $n (qw(ascii latin1 utf8 indent canonical space_before space_after relaxed allow_nonref allow_blessed convert_blessed allow_unknown allow_bignum loose escape_slash allow_tags shrink)) {
    no strict 'refs';
    *$n = sub { $_[0]{$n} = @_ > 1 ? $_[1] ? 1 : 0 : 1; $_[0] };
    *{"get_$n"} = sub { $_[0]{$n} ? 1 : '' };
}
sub pretty { my ($s, $v) = @_; $v = 1 if @_ < 2; $s->{$_} = $v for qw(indent space_before space_after); $s }
sub max_depth { $_[0] }
sub max_size { $_[0] }
sub indent_length { $_[0] }
sub sort_by { $_[0]{canonical} = 1; $_[0] }
sub boolean_values { $_[0] }
sub encode { _encode($_[1], $_[0]) }
sub decode { _decode($_[1], $_[0]) }
sub incr_parse { my ($s, $t) = @_; $s->{_t} .= $t if defined $t; my $r = eval { _decode($s->{_t}, $s) }; $s->{_t} = '' if defined $r; $r }
