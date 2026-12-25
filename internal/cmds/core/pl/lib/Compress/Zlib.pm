package Compress::Zlib;
our @ISA = 'Exporter';
our @EXPORT = qw(compress uncompress);
our @EXPORT_OK = qw(memGzip memGunzip);
push @EXPORT, @EXPORT_OK;
sub _s { ref $_[0] ? ${$_[0]} : $_[0] }
sub memGzip { _deflate(_s($_[0]), 1) }
sub memGunzip { _inflate(_s($_[0]), 1) }
sub compress { _deflate(_s($_[0]), 0) }
sub uncompress { _inflate(_s($_[0]), 0) }
