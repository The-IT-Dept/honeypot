package Env;
sub import { shift; my $to = caller; no strict 'refs'; for (@_ ? @_ : grep /^\w+$/, keys %ENV) { my $n = /^\$?(\w+)$/ ? $1 : next; *{"${to}::$n"} = \$ENV{$n}; Internals::known($to, "\$$n") } }
