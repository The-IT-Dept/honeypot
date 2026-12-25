package File::Find;
use Cwd ();
our @ISA = 'Exporter';
our @EXPORT = qw(find finddepth);
our ($name, $dir, $prune, $fullname);
sub find { my $w = shift; _all(ref $w eq 'HASH' ? $w : {wanted => $w}, @_) }
sub finddepth { my $w = shift; _all({(ref $w eq 'HASH' ? %$w : (wanted => $w)), bydepth => 1}, @_) }
sub _all {
    my ($o, @d) = @_;
    my $home = Cwd::getcwd();
    for my $top (@d) {
        my @s = $o->{follow} ? stat $top : lstat $top;
        unless (@s) { warn "Can't stat $top: $!\n"; next }
        if (-d _ || -d $top) {
            chdir $top unless $o->{no_chdir};
            _dir($o, $top, 1);
        } else {
            ($dir) = $top =~ m{^(.*)/}s;
            $dir = '.' unless defined $dir;
            $name = $top;
            chdir $dir unless $o->{no_chdir};
            (my $b = $top) =~ s{.*/}{}s;
            local $_ = $o->{no_chdir} ? $top : $b;
            $o->{wanted}->();
        }
        chdir $home unless $o->{no_chdir};
    }
}
sub _call { my ($o, $d, $n, $f) = @_; ($dir, $name, $prune) = ($d, $n, 0); local $_ = $o->{no_chdir} ? $n : $f; $o->{wanted}->() }
sub _dir {
    my ($o, $d, $top) = @_;
    if ($top && !$o->{bydepth}) { _call($o, $d, $d, '.'); return if $prune }
    my $here = $o->{no_chdir} ? $d : '.';
    if (opendir my $h, $here) {
        my @l = grep { $_ ne '.' && $_ ne '..' } readdir $h;
        closedir $h;
        $dir = $d;
        if ($o->{preprocess}) { @l = grep { $_ ne '.' && $_ ne '..' } $o->{preprocess}->(@l) }
        my $p = $d eq '/' ? '/' : "$d/";
        for my $f (@l) {
            my $n = $p . $f;
            my $at = $o->{no_chdir} ? $n : $f;
            if (-d $at && ($o->{follow} || !-l $at)) {
                unless ($o->{bydepth}) { _call($o, $d, $n, $f); next if $prune }
                if ($o->{no_chdir} || chdir $f) { _dir($o, $n, 0); chdir '..' unless $o->{no_chdir} } else { warn "Can't cd to ($p) $f: $!\n" }
                _call($o, $d, $n, $f) if $o->{bydepth};
            } else { _call($o, $d, $n, $f) }
        }
        if ($o->{postprocess}) { $dir = $d; $o->{postprocess}->() }
    } else { warn "Can't opendir($d): $!\n" }
    _call($o, $d, $d, '.') if $top && $o->{bydepth};
}
