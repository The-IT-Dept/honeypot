package Scalar::Util;
our @ISA = 'Exporter';
our @EXPORT_OK = _names();
sub isvstring { '' }
sub isdual { '' }
push @EXPORT_OK, qw(isvstring isdual set_prototype);
