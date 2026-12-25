package HTTP::Tiny;
our $VERSION = '0.086';
my @own = qw(cookie_jar default_headers http_proxy https_proxy keep_alive local_address max_redirect max_size proxy no_proxy SSL_options verify_SSL timeout);
for my $n (@own) { no strict 'refs'; *$n = sub { my $s = shift; $s->{$n} = shift if @_; $s->{$n} } }
sub agent { my ($s, $a) = @_; if (@_ > 1) { $s->{agent} = defined $a && $a =~ / $/ ? $a . _agent() : $a } $s->{agent} }
sub _agent { 'HTTP-Tiny/' . $VERSION }

sub new {
    my ($c, %a) = @_;
    my $s = bless {max_redirect => 5, timeout => defined $a{timeout} ? $a{timeout} : 60, keep_alive => 1, verify_SSL => exists $a{verify_SSL} ? $a{verify_SSL} : exists $a{verify_ssl} ? $a{verify_ssl} : 1, no_proxy => [], _has_proxy => {}}, $c;
    for (@own) { $s->{$_} = $a{$_} if exists $a{$_} }
    $s->agent(exists $a{agent} ? $a{agent} : _agent());
    $s;
}
for my $m (qw(get head put post patch delete)) {
    no strict 'refs';
    *$m = sub { my ($s, $u, $a) = @_; @_ == 2 || @_ == 3 && ref $a eq 'HASH' or _usage("\$http->$m(URL, [OPTIONS])"); $s->request(uc $m, $u, $a || {}) };
}
sub _usage { require Carp; Carp::croak("Usage: $_[0]\n") }

sub post_form {
    my ($s, $u, $d, $a) = @_;
    my %h = %{$a && $a->{headers} || {}};
    delete $h{$_} for grep { lc eq 'content-type' } keys %h;
    $s->request('POST', $u, {$a ? %$a : (), content => $s->www_form_urlencode($d), headers => {%h, 'content-type' => 'application/x-www-form-urlencoded'}});
}
sub mirror {
    my ($s, $u, $f, $a) = @_;
    my %o = %{$a || {}};
    my $h = $o{headers} = {%{$o{headers} || {}}};
    if (-e $f && !grep { lc eq 'if-modified-since' } keys %$h) { require POSIX; $h->{'if-modified-since'} = POSIX::strftime('%a, %d %b %Y %H:%M:%S GMT', gmtime((stat $f)[9])) }
    my $r = $s->get($u, \%o);
    if ($r->{success}) { open my $o, '>', $f or do { require Carp; Carp::croak("Error: Could not open temporary file $f for downloading: $!\n") }; binmode $o; print $o $r->{content}; close $o }
    $r->{success} ||= $r->{status} eq '304';
    $r;
}
sub request {
    my ($s, $m, $u, $a) = @_;
    @_ == 3 || @_ == 4 && ref $a eq 'HASH' or _usage('$http->request(METHOD, URL, [OPTIONS])');
    my $r;
    my $e = $@;
    unless (eval { $r = $s->_request($m, $u, $a || {}, 0); 1 }) {
        my $w = "$@";
        $r = {url => $u, success => '', status => 599, reason => 'Internal Exception', content => $w, headers => {'content-type' => 'text/plain', 'content-length' => length $w}};
        $r->{redirects} = delete $s->{_redirects} if $s->{_redirects} && @{$s->{_redirects}};
    }
    delete $s->{_redirects};
    $@ = $e;
    $r;
}
sub _split { my $u = shift; my ($sch, $au, $p) = $u =~ m<\A([^:/?#]+)://([^/?#]*)([^#]*)> or die qq/Cannot parse URL: '$u'\n/;
    $sch = lc $sch;
    $p = "/$p" unless $p =~ m<\A/>;
    my $auth = '';
    if ((my $i = index $au, '@') != -1) { $auth = substr $au, 0, $i, ''; substr $au, 0, 1, ''; $auth =~ s/%([0-9a-fA-F]{2})/chr hex $1/eg }
    my ($h, $n) = $au =~ /\A(.*?)(?::(\d*))?\z/;
    ($sch, lc $h, $n || {http => 80, https => 443}->{$sch}, $p, $auth);
}
sub can_ssl { my $w = "IO::Socket::SSL 1.42 must be installed for https support\nNet::SSLeay 1.49 must be installed for https support\n"; wantarray ? (0, $w) : 0 }

sub _request {
    my ($s, $m, $u, $a, $n) = @_;
    my ($sch, $h, $p, $path, $auth) = _split($u);
    $sch eq 'http' || $sch eq 'https' or die "Unsupported URL scheme '$sch'\n";
    my %h;
    for my $x ($s->{default_headers}, $a->{headers}) { for (keys %{$x || {}}) { $h{lc $_} = $x->{$_} } }
    die "The 'Host' header must not be provided as header option\n" if exists $h{host};
    my $host = $p == ($sch eq 'http' ? 80 : 443) ? $h : "$h:$p";
    my $agent = delete $h{'user-agent'};
    $agent = $s->{agent} unless defined $agent;
    my $body = $a->{content};
    if (ref $body eq 'CODE') { my ($c, $x) = ($body, ''); while (defined(my $l = $c->())) { last unless length $l; $x .= $l } $body = $x }
    if (defined $body && length $body) { $h{'content-type'} ||= 'application/octet-stream'; $h{'content-length'} = length $body }
    elsif ($m eq 'POST' || $m eq 'PUT') { $h{'content-length'} = 0 }
    if (length $auth && !defined $h{authorization}) { require MIME::Base64; $h{authorization} = 'Basic ' . MIME::Base64::encode_base64($auth, '') }
    my $f = _ask($m, $u, $h, $p, $s->{timeout}, {%h, defined $agent && length $agent ? ('user-agent' => $agent) : ()}, defined $body ? $body : '');
    if ($sch eq 'https') { my (undef, $w) = $s->can_ssl; die $w }
    die "$f\n" unless ref $f;
    my %name = (te => 'TE', 'content-md5' => 'Content-MD5', etag => 'ETag', 'www-authenticate' => 'WWW-Authenticate', 'x-xss-protection' => 'X-XSS-Protection');
    my $q = "$m $path HTTP/1.1\r\nHost: $host\r\n" . "Connection: close\r\n";
    $q .= "User-Agent: $agent\r\n" if defined $agent && length $agent;
    for my $k (sort keys %h) {
        next if $k eq 'connection';
        (my $x = $name{$k} || $k) =~ s/\b(\w)/\u$1/g unless $name{$k};
        $x = $name{$k} if $name{$k};
        for my $v (ref $h{$k} eq 'ARRAY' ? @{$h{$k}} : $h{$k}) { $q .= "$x: " . (defined $v ? $v : '') . "\r\n" }
    }
    $q .= "\r\n" . (defined $body ? $body : '');
    { local $SIG{PIPE} = 'IGNORE'; syswrite $f, $q or die "Could not write to socket: '$!'\n" }
    my $r = $s->_answer($f, $m, $a);
    close $f;
    $r->{url} = $u;
    $r->{success} = substr($r->{status}, 0, 1) eq '2';
    $r->{protocol} = delete $r->{protocol};
    if ($r->{status} =~ /\A30[12378]\z/ && $r->{headers}{location} && ($m eq 'GET' || $m eq 'HEAD' || $r->{status} eq '303') && @{$s->{_redirects} || []} < $s->{max_redirect}) {
        push @{$s->{_redirects}}, $r;
        my $l = $r->{headers}{location};
        $l = "$sch:$l" if $l =~ m<\A//>;
        unless ($l =~ m<\A[a-z][a-z0-9+.-]*://>i) { my $b = "$sch://" . ($au = $host); $l = $l =~ m<\A/> ? $b . $l : do { (my $d = $path) =~ s/[^\/]*(\?.*)?\z//s; $b . $d . $l } }
        return $s->_request($r->{status} eq '303' ? ($m eq 'HEAD' ? 'HEAD' : 'GET') : $m, $l, $a, $n + 1);
    }
    $r->{redirects} = delete $s->{_redirects} if $s->{_redirects} && @{$s->{_redirects}};
    $r;
}
sub _line {
    my ($s, $f) = @_;
    my $l = <$f>;
    die "Unexpected end of stream while looking for line\n" unless defined $l;
    $l;
}
sub _heads {
    my ($s, $f) = @_;
    my (%h, $last);
    while ((my $l = $s->_line($f)) !~ /\A\x0D?\x0A\z/) {
        $l =~ s/\s+\z//;
        if ($l =~ /\A([^\s:]+)[ \t]*:[ \t]*(.*)\z/s) {
            my ($k, $v) = (lc $1, $2);
            if (!exists $h{$k}) { $h{$k} = $v } elsif (ref $h{$k}) { push @{$h{$k}}, $v } else { $h{$k} = [$h{$k}, $v] }
        }
    }
    \%h;
}
sub _answer {
    my ($s, $f, $m, $a) = @_;
    my %r;
    do {
        my $l = $s->_line($f);
        $l =~ /\A(HTTP\/(\d+\.\d+))[ \t]+([0-9]{3})(?:[ \t]+(.*?))?\x0D?\x0A/ or die "Malformed Status-Line: '" . substr($l, 0, 40) . "'\n";
        %r = (protocol => $1, status => $3, reason => defined $4 ? $4 : '');
        $r{headers} = $s->_heads($f);
    } while $r{status} =~ /\A1/;
    my $c = '';
    my $cb = $a->{data_callback};
    my $take = sub { if ($cb && $r{status} =~ /\A2/) { $cb->($_[0], \%r) } else { $c .= $_[0]; die 'Size of response body exceeds the maximum allowed of ' . $s->{max_size} . "\n" if defined $s->{max_size} && length $c > $s->{max_size} } };
    unless ($m eq 'HEAD' || $r{status} =~ /\A(?:204|304)/) {
        my $b;
        if (lc($r{headers}{'transfer-encoding'} || '') eq 'chunked') {
            while (1) {
                my $l = $s->_line($f);
                $l =~ /\A([A-Fa-f0-9]+)/ or die "Malformed chunk head: '$l'\n";
                my $n = hex $1 or last;
                while ($n > 0) { my $g = read $f, $b, $n > 32768 ? 32768 : $n; die "Unexpected end of stream\n" unless $g; $take->($b); $n -= $g }
                $s->_line($f);
            }
            $s->_heads($f);
        } elsif (defined(my $n = $r{headers}{'content-length'})) {
            while ($n > 0) { my $g = read $f, $b, $n > 32768 ? 32768 : $n; die "Unexpected end of stream\n" unless $g; $take->($b); $n -= $g }
        } else {
            $take->($b) while read $f, $b, 32768;
        }
    }
    $r{content} = $c;
    \%r;
}
sub _esc { my $v = shift; $v = '' unless defined $v; $v =~ s/([^A-Za-z0-9_.~*-])/$1 eq ' ' ? '+' : sprintf '%%%02X', ord $1/eg; $v }
sub www_form_urlencode {
    my ($s, $d) = @_;
    my @p = ref $d eq 'HASH' ? map { my $k = $_; map { ($k, $_) } ref $d->{$k} eq 'ARRAY' ? @{$d->{$k}} : $d->{$k} } sort keys %$d : @$d;
    my @o;
    while (@p) { my ($k, $v) = splice @p, 0, 2; push @o, _esc($k) . '=' . _esc($_) for ref $v eq 'ARRAY' ? @$v : $v }
    join '&', ref $d eq 'ARRAY' ? @o : sort @o;
}
