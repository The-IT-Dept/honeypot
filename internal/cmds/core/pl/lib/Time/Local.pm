package Time::Local;
our @ISA = 'Exporter';
our @EXPORT = qw(timegm timelocal);
our @EXPORT_OK = _names();
