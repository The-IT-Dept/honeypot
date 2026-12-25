package Errno;
our @ISA = 'Exporter';
our @EXPORT_OK = _names();
our %EXPORT_TAGS = (POSIX => [@EXPORT_OK]);
