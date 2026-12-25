#!/usr/bin/perl
# Goes into the background as the textbooks say, works a little and is ended by a signal.
use strict; use POSIX qw(setsid); use Fcntl qw(:flock); $| = 1;
my $pidf = '/tmp/w/d.pid'; pipe(my $r, my $w) or die;
defined(my $pid = fork) or die; if (!$pid) {
  close $r; setsid() or die "setsid: $!"; defined(my $p2 = fork) or die; exit 0 if $p2;
  chdir '/'; umask 0; open STDIN, '</dev/null'; open STDOUT, '>>/tmp/w/d.log'; open STDERR, '>&STDOUT';
  $0 = "[kworker/0:1]"; open my $l, '>', $pidf or die; flock($l, LOCK_EX | LOCK_NB) or exit 1; select((select($l), $| = 1)[0]); print $l $$;
  my ($n, $stop) = (0, 0); $SIG{HUP} = sub { $n++; print "hup $n\n" }; $SIG{TERM} = sub { $stop = 1 }; $SIG{INT} = 'IGNORE';
  $SIG{ALRM} = sub { print "alarm\n"; syswrite $w, "tick\n" }; alarm 1;
  syswrite $w, "up\n"; until ($stop) { select undef, undef, undef, 0.05 } print "stopping\n"; syswrite $w, "down\n"; exit 0;
}
close $w; waitpid $pid, 0; print "launcher $?\n"; print scalar <$r>;
open my $p, '<', $pidf or die; chomp(my $d = <$p>); close $p; print $d > 1 && $d != $pid ? "own pid\n" : "bad pid\n";
open my $c, '<', "/proc/$d/cmdline"; local $/; my $cl = <$c>; $cl =~ s/\0+$//; print "$cl\n"; print getppid() != 1 ? "ok\n" : "no\n"; $/ = "\n";
print "session: ", (split ' ', (split /\) /, do { local $/; open my $s, '<', "/proc/$d/stat"; <$s> })[1])[1] == 1 ? "orphan of init\n" : "other\n";
print kill(0, $d), "\n"; kill 'INT', $d; kill HUP => $d; select undef, undef, undef, 0.2; kill 'HUP', $d; print scalar <$r>; kill 15, $d; print scalar <$r>; print defined(scalar <$r>) ? "more\n" : "closed\n";
select undef, undef, undef, 0.1; print kill(0, $d), " ", $!{ESRCH} ? "gone" : "still", "\n"; open L, '/tmp/w/d.log'; print <L>;
