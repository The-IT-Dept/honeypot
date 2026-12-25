package POSIX;
our $VERSION = '2.13';
our @ISA = 'Exporter';
our @EXPORT_OK = _names();
my %own = map { $_ => 1 } qw(abs alarm atan2 chdir chmod chown cos exit exp fork getc getpgrp gmtime kill link localtime log mkdir printf rename rmdir sin sleep sprintf sqrt stat system time umask
    unlink utime wait waitpid close nice open pipe read times write round trunc lround cbrt fmax fmin log2 isnan isinf strtol_ errno_ _names _default getppid raise_ FLT_);
our @EXPORT = grep { !$own{$_} } @EXPORT_OK;
our %EXPORT_TAGS = (
    sys_wait_h => [qw(WEXITSTATUS WIFEXITED WIFSIGNALED WIFSTOPPED WNOHANG WTERMSIG WUNTRACED)],
    signal_h => [grep /^(SIG|SA_|sig|raise)/, @EXPORT], errno_h => [grep(/^E[A-Z0-9]+$/, @EXPORT), 'errno'], fcntl_h => [grep /^(F_|FD_|O_|S_|SEEK)/, @EXPORT],
    limits_h => [grep /_(MAX|MIN|BIT)$/, @EXPORT], float_h => [grep /^(DBL|FLT)_/, @EXPORT], unistd_h => [grep /^(_exit|[RWXF]_OK|STD.*_FILENO|_SC_|access|ctermid|dup2?|get|isatty|pause|set|sysconf|ttyname)/, @EXPORT],
    stdlib_h => [qw(EXIT_FAILURE EXIT_SUCCESS RAND_MAX abort strtod strtol)], time_h => [qw(asctime clock ctime mktime strftime tzset tzname)], math_h => [qw(acos asin atan ceil cosh fabs floor fmod log10 modf pow sinh tan tanh)],
    locale_h => [grep(/^LC_/, @EXPORT), 'setlocale'], string_h => ['strstr', 'strerror'], sys_utsname_h => ['uname'], sys_stat_h => [grep(/^S_/, @EXPORT), 'mkfifo'], stdio_h => [qw(BUFSIZ EOF)], ctype_h => [qw(tolower toupper)], termios_h => [qw(ECHO ICANON TCSANOW)], stdarg_h => [],
);

sub getchar { getc STDIN }
sub perror { print STDERR @_ ? "@_: $!\n" : "$!\n" }
sub atof { $_[0] + 0 }
sub atoi { int $_[0] }
sub getenv { $ENV{$_[0]} }
sub difftime { $_[0] - $_[1] }
sub fork { CORE::fork }

package POSIX::SigSet;
sub new { my $c = shift; bless {map { $_ => 1 } @_}, $c }
sub addset { $_[0]{$_[1]} = 1; '0 but true' }
sub delset { delete $_[0]{$_[1]}; '0 but true' }
sub emptyset { %{$_[0]} = (); '0 but true' }
sub fillset { $_[0]{$_} = 1 for 1 .. 31; '0 but true' }
sub ismember { $_[0]{$_[1]} ? 1 : 0 }

package POSIX::SigAction;
sub new { my $c = shift; bless {HANDLER => $_[0], MASK => $_[1], FLAGS => $_[2] || 0, SAFE => 0}, $c }
sub handler { my $s = shift; $s->{HANDLER} = shift if @_; $s->{HANDLER} }
sub mask { my $s = shift; $s->{MASK} = shift if @_; $s->{MASK} }
sub flags { my $s = shift; $s->{FLAGS} = shift if @_; $s->{FLAGS} }
sub safe { my $s = shift; $s->{SAFE} = shift if @_; $s->{SAFE} }
