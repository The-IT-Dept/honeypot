package Fcntl;
our @ISA = 'Exporter';
our @EXPORT = grep /^(F_|FD_|O_)/, _names();
our @EXPORT_OK = _names();
our %EXPORT_TAGS = (flock => [qw(LOCK_SH LOCK_EX LOCK_NB LOCK_UN)], seek => [qw(SEEK_SET SEEK_CUR SEEK_END)], mode => [grep /^S_/, @EXPORT_OK], Fcompat => []);
