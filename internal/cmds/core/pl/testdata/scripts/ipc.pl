use strict; use IPC::Open2; use IPC::Open3; use Symbol 'gensym'; $| = 1;
my $pid = open2(my $o, my $i, 'tr a-z A-Z'); print $i "shout\n"; close $i; print scalar <$o>; waitpid $pid, 0; print "rc $?\n";
$pid = open3(my $in, my $out, my $err = gensym, 'sh', '-c', 'echo out; echo err >&2; read x; echo "got $x"; exit 3'); print $in "line\n"; close $in; my @o = <$out>; my @e = <$err>; waitpid $pid, 0; print @o, "E ", @e, $? >> 8, "\n";
open(my $p, '-|', 'echo', 'a b', '$HOME') or die; print <$p>; close $p; open($p, "echo piped; exit 2 |") or die; print while <$p>; close $p; print "close: ", $? >> 8, "\n";
open($p, "| cat -n") or die; print $p "x\ny\n"; close $p; open($p, '|-', 'sed', 's/a/b/') or die; print {$p} "aaa\n"; close $p;
my $k = open($p, '-|') // die; if (!$k) { print "from the child\n"; exit 4 } print <$p>; close $p; print $? >> 8, "\n";
$k = open($p, '|-') // die; if (!$k) { while (<STDIN>) { print "child got: $_" } exit 0 } print $p "down\n"; close $p;
my @l = `printf 'a\nb\n'`; print scalar(@l), $l[1]; my $s = qx'echo $HOME'; print length($s) > 1 ? "home\n" : "none\n"; { local $/; my $all = `printf '1\n2\n'`; print length $all, "\n" }
open(my $save, '>&', \*STDOUT) or die; close STDOUT; open(STDOUT, '>', 'cap') or die; print "hidden\n"; system 'echo hidden too'; close STDOUT; open(STDOUT, '>&', $save) or die; print "visible\n"; open my $c, '<', 'cap'; print "cap: $_" while <$c>;
open(STDERR, '>&STDOUT'); print STDERR "joined\n"; warn "w\n"; system 'echo sys >&2'; my ($r, $w); pipe $r, $w; if (!fork) { close $r; open STDOUT, '>&', $w; exec 'echo', 'through', 'pipe'; } close $w; print <$r>; wait; print "$?\n"; print `cat nosuch 2>&1`; print $? >> 8, "\n";
