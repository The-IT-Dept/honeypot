package threads;
# A thread is a process of its own here: it does not share its variables, but gives back what its sub returns.
my ($n, %all) = 0;
our $me = 0;
sub import { my $to = caller; no strict 'refs'; *{"${to}::async"} = sub (&;@) { unshift @_, 'threads'; goto &new } }
sub create {
    my ($c, $f, @a) = @_;
    my $want = wantarray;
    if (ref $f eq 'HASH') { my $o = $f; $f = shift @a; $want = 1 if ($o->{context} || '') eq 'list' || $o->{list} || $o->{array} }
    $f = "main::$f" unless ref $f || $f =~ /::/;
    pipe my $r, my $w or return;
    my $id = ++$n;
    my $pid = fork;
    return unless defined $pid;
    if (!$pid) {
        close $r;
        $SIG{PIPE} = 'IGNORE'; # nobody may wait for what it returns
        %all = ();
        $me = $id;
        no strict 'refs';
        my @o = eval { $want ? $f->(@a) : scalar $f->(@a) };
        print STDERR "Thread $id terminated abnormally: $@" if $@;
        require JSON::PP;
        my $t = eval { JSON::PP->new->allow_blessed->encode(\@o) };
        print $w $t if defined $t;
        close $w;
        exit 0;
    }
    close $w;
    $all{$id} = bless {id => $id, pid => $pid, r => $r, want => $want}, 'threads';
}
*new = \&create;
sub join { my $s = shift; return if $s->{gone}++; my $r = $s->{r}; local $/; my $t = <$r>; close $r; waitpid $s->{pid}, 0; delete $all{$s->{id}}; return unless defined $t && length $t; require JSON::PP; my $o = JSON::PP::decode_json($t); $s->{want} && wantarray ? @$o : $o->[-1] }
sub detach { my $s = shift; $s->{gone} = 1; close $s->{r}; delete $all{$s->{id}}; return }
sub tid { my $s = shift; ref $s ? $s->{id} : $me }
sub self { my $c = shift; $all{$me} || bless {id => $me, pid => $$}, 'threads' }
sub list { my ($c, $w) = @_; my @l = map { $all{$_} } sort { $a <=> $b } keys %all; @l = grep { $w ? $_->is_running : !$_->is_running } @l if defined $w; @l }
sub is_running { my $s = shift; kill(0, $s->{pid}) && waitpid($s->{pid}, 1) == 0 ? 1 : '' }
sub is_joinable { !$_[0]->is_running }
sub is_detached { $_[0]{gone} ? 1 : '' }
sub yield { select undef, undef, undef, 0.01 }
sub exit { shift; CORE::exit(@_ ? $_[0] : 0) }
sub kill { my ($s, $g) = @_; CORE::kill($g, $s->{pid}); $s }
sub object { $all{$_[1]} }
sub equal { $_[0]{id} == $_[1]{id} }
sub set_stack_size { 0 }
sub get_stack_size { 0 }
sub all () { undef }
sub running () { 1 }
sub joinable () { 0 }
