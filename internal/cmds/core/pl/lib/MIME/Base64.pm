package MIME::Base64;
our @ISA = 'Exporter';
our @EXPORT = qw(encode_base64 decode_base64);
our @EXPORT_OK = qw(encode_base64url decode_base64url encoded_base64_length decoded_base64_length);
*encode = \&encode_base64;
*decode = \&decode_base64;
sub encode_base64url { my $e = encode_base64($_[0], ''); $e =~ s/=+\z//; $e =~ tr[+/][-_]; $e }
sub decode_base64url { my $s = $_[0]; $s =~ tr[-_][+/]; decode_base64($s) }
sub encoded_base64_length { length encode_base64(@_) }
sub decoded_base64_length { length decode_base64(@_) }
