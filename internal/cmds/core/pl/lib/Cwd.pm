package Cwd;
our @ISA = 'Exporter';
our @EXPORT = qw(cwd getcwd fastcwd fastgetcwd);
our @EXPORT_OK = qw(chdir abs_path fast_abs_path realpath fast_realpath);
sub chdir { CORE::chdir($_[0]) }
