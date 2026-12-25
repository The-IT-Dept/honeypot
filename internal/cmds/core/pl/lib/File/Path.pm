package File::Path;
our @ISA = 'Exporter';
our @EXPORT = qw(mkpath rmtree);
our @EXPORT_OK = qw(make_path remove_tree);
sub _err { my ($o, $f, $m) = @_; if ($o->{error}) { push @{${$o->{error}}}, {$f => "$!"} } else { require Carp; Carp::croak("$m $f: $!") if $m =~ /mkdir/; Carp::carp("$m $f: $!") } }
sub make_path { push @_, {} unless @_ && ref $_[-1] eq 'HASH'; goto &mkpath }
sub remove_tree { push @_, {} unless @_ && ref $_[-1] eq 'HASH'; goto &rmtree }
sub mkpath {
    my $o = @_ && ref $_[-1] eq 'HASH' ? pop : {};
    my $l = ref $_[0] eq 'ARRAY' ? shift : undef;
    my @p = $l ? @$l : @_;
    if ($l || !keys %$o && @_ > 1 && $_[1] =~ /^[01]?$/) { @p = $l ? @$l : shift; $o->{verbose} = shift; $o->{mode} = shift if @_ }
    ${$o->{error}} = [] if $o->{error};
    my $mode = defined $o->{mode} ? $o->{mode} : defined $o->{mask} ? $o->{mask} : 0777;
    my @new;
    for my $p (@p) {
        my $at = $p =~ m{^/} ? '/' : '';
        for (grep { length } split m{/}, $p) {
            $at .= $_;
            unless (-d $at) { print "mkdir $at\n" if $o->{verbose}; if (mkdir $at, $mode) { push @new, $at } elsif (!-d $at) { _err($o, $at, 'mkdir'); last } }
            $at .= '/';
        }
    }
    @new;
}
sub _rm {
    my ($o, $f, $keep) = @_;
    my $n = 0;
    if (-d $f && !-l $f) {
        if (opendir my $d, $f) { my @l = grep { $_ ne '.' && $_ ne '..' } readdir $d; closedir $d; $n += _rm($o, "$f/$_") for @l }
        return $n if $keep;
        if (rmdir $f) { $n++; push @{${$o->{result}}}, $f if $o->{result} } else { _err($o, $f, 'cannot remove directory for') }
    } elsif (unlink $f) { $n++; push @{${$o->{result}}}, $f if $o->{result} } else { _err($o, $f, 'cannot unlink file for') }
    $n;
}
sub rmtree {
    my $o = @_ && ref $_[-1] eq 'HASH' ? pop : {};
    my @p = ref $_[0] eq 'ARRAY' ? @{$_[0]} : @_;
    ${$o->{error}} = [] if $o->{error};
    ${$o->{result}} = [] if $o->{result};
    my $n = 0;
    require Cwd;
    my $here = Cwd::getcwd();
    for (@p) {
        my $f = m{^/} ? $_ : "$here/$_";
        if ("$here/" =~ m{^\Q$f\E/}) { require Carp; local $! = 0; $f =~ s{/+$}{}; Carp::carp("cannot remove path when cwd is $here for $_: "); next }
        next unless defined && length && (-e || -l); $n += _rm($o, $_, $o->{keep_root});
    }
    $n;
}
