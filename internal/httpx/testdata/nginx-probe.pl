# Sends each case to a real nginx and prints what comes back, and whether the connection is still open after that.
use strict;
use warnings;
use IO::Select;
use IO::Socket::INET;
while (<STDIN>) {
    chomp;
    my ($port, $name, $req) = split /\t/;
    $req =~ s/\{a\*(\d+)\}/"a" x $1/ge;
    $req =~ s/\\(r|n|x(..))/$1 eq "r" ? "\r" : $1 eq "n" ? "\n" : chr hex $2/ge;
    my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $port) or die;
    $s->autoflush(1);
    print $s $req;
    my ($got, $end, $sel) = ("", "open", IO::Select->new($s));
    while ($sel->can_read(0.25)) {
        if (!sysread $s, my $b, 65536) { $end = "closed"; last }
        else { $got .= $b }
    }
    $got =~ s/Date: [^\r]*/Date: now/g;
    $got =~ s/\r/\\r/g;
    $got =~ s/\n/\\n/g;
    print "$name\t$end\t$got\n";
}
