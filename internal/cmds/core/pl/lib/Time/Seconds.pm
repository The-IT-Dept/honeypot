package Time::Seconds;
our @ISA = 'Exporter';
use constant {ONE_DAY => 86400, ONE_HOUR => 3600, ONE_MINUTE => 60, ONE_WEEK => 604800, ONE_MONTH => 2629744, ONE_YEAR => 31557600, ONE_FINANCIAL_MONTH => 2592000, LEAP_YEAR => 31622400, NON_LEAP_YEAR => 31536000};
our @EXPORT = qw(ONE_DAY ONE_HOUR ONE_MINUTE ONE_WEEK ONE_MONTH ONE_YEAR ONE_FINANCIAL_MONTH LEAP_YEAR NON_LEAP_YEAR);
use overload '""' => sub { ${$_[0]} }, '0+' => sub { ${$_[0]} }, '<=>' => sub { my ($a, $b, $r) = @_; my $n = "$a" <=> "$b"; $r ? -$n : $n }, '+' => sub { Time::Seconds->new("$_[0]" + "$_[1]") }, '-' => sub { Time::Seconds->new($_[2] ? "$_[1]" - "$_[0]" : "$_[0]" - "$_[1]") }, fallback => 1;
sub new { my ($c, $n) = @_; $n ||= 0; bless \$n, $c }
sub copy { Time::Seconds->new(${$_[0]}) }
sub seconds { ${$_[0]} }
sub minutes { ${$_[0]} / 60 }
sub hours { ${$_[0]} / 3600 }
sub days { ${$_[0]} / 86400 }
sub weeks { ${$_[0]} / 604800 }
sub months { ${$_[0]} / 2629744 }
sub years { ${$_[0]} / 31557600 }
sub pretty {
    my $n = ${$_[0]};
    my $s = $n < 0 ? 'minus ' : '';
    $n = abs $n;
    my @u = ([86400, 'days'], [3600, 'hours'], [60, 'minutes']);
    for (@u) { if ($n >= $_->[0]) { my $k = int $n / $_->[0]; $n %= $_->[0]; $s .= "$k $_->[1], " } elsif ($s =~ /\d/) { $s .= "0 $_->[1], " } }
    $s . "$n seconds";
}
