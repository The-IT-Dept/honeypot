#!/usr/bin/perl
# A bot of the ShellBot kind, talking to a server in the same script.
use strict; use IO::Socket; use IO::Socket::INET; use IO::Select;
my @admins = ("boss", "second");
my $chan = '#example';
my $srv = IO::Socket::INET->new(Listen => 5, LocalAddr => '127.0.0.1', Proto => 'tcp', ReuseAddr => 1) or die "listen: $!";
my $port = $srv->sockport;
my $pid = fork;
die unless defined $pid;
if (!$pid) {
  my $c = $srv->accept or exit 3;
  $c->autoflush(1);
  my $n = <$c>; my $u = <$c>;
  print $c ":irc.example.com 001 x :Welcome\r\nPING :12345\r\n";
  my $pong = <$c>; my $join = <$c>;
  print $c ":boss!u\@h PRIVMSG $chan :!bot \@say hello there\r\n";
  print $c ":eve!u\@h PRIVMSG $chan :!bot \@say no\r\n";
  print $c ":boss!u\@h PRIVMSG $chan :\001VERSION\001\r\n";
  my $said = <$c>; my $ver = <$c>;
  print $c ":boss!u\@h PRIVMSG $chan :!bot \@quit\r\n";
  my $quit = <$c>;
  s/[\r\n]+$// for ($n, $u, $pong, $join, $said, $ver, $quit);
  open my $o, '>', 'log' or die; print $o "$_\n" for ($n, $u, $pong, $join, $said, $ver, $quit); close $o;
  exit 7;
}
close $srv;
my $sel = IO::Select->new;
my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $port, Proto => 'tcp', Timeout => 5) or die "connect: $@";
$sel->add($s);
sub sendraw { my $sock = $#_ ? shift : $s; my $l = "@_"; print $sock "$l\n"; }
sub parse {
  my $l = shift;
  if ($l =~ /^PING \:(.*)/) { sendraw("PONG :$1"); return 1 }
  if ($l =~ /^\:(.+?)\!(.+?)\@(.+?) PRIVMSG (.+?) \:(.+)/) {
    my ($pn, $user, $host, $to, $args) = ($1, $2, $3, $4, $5);
    if ($args =~ /^\001VERSION\001$/) { sendraw("NOTICE $pn :\001VERSION tiny\001"); return 1 }
    return 1 unless grep { $_ eq $pn } @admins;
    if ($args =~ /^(\Q!bot\E)\s+\@(.*)/) {
      my $cmd = $2;
      if ($cmd =~ /^say\s+(.*)/i) { sendraw($s, "PRIVMSG $to :$1") }
      elsif ($cmd =~ /^quit/) { sendraw("QUIT :bye"); return 0 }
    }
    return 1;
  }
  if ($l =~ /^\:(.+?)\s+001\s+(\S+)\s/i) { print "welcomed as $2 by $1\n"; sendraw("JOIN $chan") }
  return 1;
}
$s->autoflush(1);
sendraw("NICK x"); sendraw("USER x 127.0.0.1 localhost :x");
my $buf = ''; my $on = 1; my $lines = 0;
while ($on) {
  my @ready = $sel->can_read(5) or last;
  foreach my $fh (@ready) {
    my $nread = sysread($fh, my $msg, 4096);
    if (!$nread) { $on = 0; last }
    $buf .= $msg;
    while ($buf =~ s/^(.*?)\r?\n//) { $lines++; $on &&= parse($1) }
  }
}
print "lines $lines\n";
waitpid($pid, 0); print "child ", $? >> 8, "\n";
open L, "<log" or die; while (<L>) { s/\001/^A/g; print "$.: $_" } close(L);
