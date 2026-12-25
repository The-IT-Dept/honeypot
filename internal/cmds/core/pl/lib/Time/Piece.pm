package Time::Piece;
use Time::Seconds;
our $VERSION = '1.3401_01';
our @EXPORT = qw(localtime gmtime);
use overload '""' => \&cdate, 'cmp' => sub { my ($a, $b, $r) = @_; my $n = "$a" cmp "$b"; $r ? -$n : $n }, '<=>' => sub { my ($a, $b, $r) = @_; $_ = ref $_ && $_->can('epoch') ? $_->epoch : $_ for $a, $b; $r ? $b <=> $a : $a <=> $b },
    '-' => sub { my ($a, $b, $r) = @_; return $r ? $b - $a->epoch : ref $b && $b->isa('Time::Piece') ? Time::Seconds->new($a->epoch - $b->epoch) : _of($a->epoch - (ref $b ? $b->seconds : $b), $a->[10]) }, '+' => sub { my ($a, $b) = @_; _of($a->epoch + (ref $b ? $b->seconds : $b), $a->[10]) };
sub import { shift; my $to = caller; no strict 'refs'; Exporter::export_to_level('Time::Piece', 1, 'Time::Piece', @_ && $_[0] =~ /^:/ ? () : @_) }
sub _of { my ($t, $l, $c) = @_; bless [_parts($t, $l), $t, $l], $c || 'Time::Piece' }
sub new { my ($c, $t) = @_; _of(ref $t ? $t->epoch : defined $t ? $t : time, ref $c ? $c->[10] : 1, ref $c || $c) }
sub localtime { shift if @_ && !ref $_[0] && defined $_[0] && $_[0] eq __PACKAGE__; my $t = shift; $t = ref $t ? $t->epoch : defined $t ? $t : time; wantarray ? _parts($t, 1) : _of($t, 1) }
sub gmtime { shift if @_ && !ref $_[0] && defined $_[0] && $_[0] eq __PACKAGE__; my $t = shift; $t = ref $t ? $t->epoch : defined $t ? $t : time; wantarray ? _parts($t, 0) : _of($t, 0) }
sub strptime { my ($c, $s, $f) = @_; $f = '%a, %d %b %Y' unless defined $f; my $t = _strptime($s, $f); _of(ref $c && $c->[10] ? $t - _offset($t) : $t, ref $c ? $c->[10] : 0) }
sub strftime { my ($s, $f) = @_; $f = '%a, %d %b %Y %H:%M:%S %Z' unless defined $f; _strftime($f, $s->[9], $s->[10]) }
sub sec { $_[0][0] }
sub min { $_[0][1] }
sub hour { $_[0][2] }
sub mday { $_[0][3] }
sub mon { $_[0][4] + 1 }
sub _mon { $_[0][4] }
sub year { $_[0][5] + 1900 }
sub _year { $_[0][5] }
sub yy { sprintf '%02d', $_[0][5] % 100 }
sub _wday { $_[0][6] }
sub wday { $_[0][6] + 1 }
sub yday { $_[0][7] }
sub isdst { $_[0][8] }
sub epoch { $_[0][9] }
*second = \&sec; *minute = \&min; *day_of_month = \&mday; *day_of_week = \&_wday; *day_of_year = \&yday; *daylight_savings = \&isdst;
sub monname { my $s = shift; my @l = @_ ? @_ : qw(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec); $l[$s->[4]] }
*month = \&monname;
sub fullmonth { $_[0]->strftime('%B') }
sub wdayname { my $s = shift; my @l = @_ ? @_ : qw(Sun Mon Tue Wed Thu Fri Sat); $l[$s->[6]] }
*day = \&wdayname;
sub fullday { $_[0]->strftime('%A') }
sub hms { my ($s, $c) = @_; $c = ':' unless defined $c; sprintf "%02d$c%02d$c%02d", @$s[2, 1, 0] }
*time = \&hms;
sub ymd { my ($s, $c) = @_; $c = '-' unless defined $c; sprintf "%d$c%02d$c%02d", $s->year, $s->mon, $s->mday }
*date = \&ymd;
sub mdy { my ($s, $c) = @_; $c = '-' unless defined $c; sprintf "%02d$c%02d$c%d", $s->mon, $s->mday, $s->year }
sub dmy { my ($s, $c) = @_; $c = '-' unless defined $c; sprintf "%02d$c%02d$c%d", $s->mday, $s->mon, $s->year }
sub datetime { my ($s, %o) = @_; my $t = defined $o{T} ? $o{T} : 'T'; join $t, $s->ymd($o{date}), $s->hms($o{time}) }
sub cdate { my $s = shift; sprintf '%s %s %2d %s %d', $s->wdayname, $s->monname, $s->mday, $s->hms, $s->year }
sub tzoffset { Time::Seconds->new($_[0][10] ? _offset($_[0][9]) : 0) }
sub julian_day { $_[0][9] / 86400 + 2440587.5 }
sub mjd { $_[0]->julian_day - 2400000.5 }
sub week { $_[0]->strftime('%V') + 0 }
sub is_leap_year { my $y = $_[0]->year; $y % 4 == 0 && ($y % 100 != 0 || $y % 400 == 0) ? 1 : 0 }
sub month_last_day { (31, 28 + $_[0]->is_leap_year, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[$_[0][4]] }
sub add_months { my ($s, $n) = @_; require Time::Local; my $m = $s->[4] + $n; my $y = $s->year + POSIX_floor($m / 12); $m %= 12; my $t = Time::Local::timegm(@$s[0 .. 2], 1, $m, $y) + ($s->mday - 1) * 86400; _of($s->[10] ? $t - _offset($t) : $t, $s->[10]) }
sub POSIX_floor { my $i = int $_[0]; $i > $_[0] ? $i - 1 : $i }
sub add_years { $_[0]->add_months($_[1] * 12) }
sub truncate { my ($s, %o) = @_; my $f = {second => 0, minute => 1, hour => 2, day => 3}->{$o{to}}; my $t = $s->epoch; $t -= $s->sec if $f > 0; $t -= $s->min * 60 if $f > 1; $t -= $s->hour * 3600 if $f > 2; _of($t, $s->[10]) }
