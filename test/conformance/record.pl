# Runs inside a container: one JSON object for each case, with its script, stdout, stderr and status.
use strict; use warnings; my @out;
# Bytes over 0x7e are written as \u00XX: each character of a decoded string is one byte.
sub q { my $s = shift; $s =~ s/([^ -~]|["\\])/sprintf '\u%04x', ord $1/ge; qq("$s") }
for my $f (sort glob '/c/cases/*.txt') {
  open my $h, '<:raw', $f or die; local $/; my $all = <$h>;
  for my $c (split /^=== /m, $all) {
    next unless $c =~ s/^(\S+)\n//; my $name = $1;
    system 'rm -rf /w; mkdir /w'; chdir '/w';
    my $pid = fork;
    if (!$pid) {
      open STDIN, '<', '/dev/null'; open STDOUT, '>:raw', '/o'; open STDERR, '>:raw', '/e';
      %ENV = (HOME => '/root', USER => 'root', LOGNAME => 'root', SHELL => '/bin/bash', PWD => '/w', LANG => 'C.UTF-8',
        PATH => '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin');
      exec 'timeout', '20', 'bash', '-c', $c or die;
    }
    waitpid $pid, 0; my $st = $? >> 8;
    my ($o, $e) = map { open my $x, '<:raw', $_ or die; local $/; my $v = <$x>; defined $v ? $v : '' } '/o', '/e';
    push @out, sprintf '{"file":%s,"name":%s,"script":%s,"stdout":%s,"stderr":%s,"status":%d}', map({ &q($_) } $f =~ s{.*/}{}r, $name, $c, $o, $e), $st;
  }
}
print "[\n", join(",\n", @out), "\n]\n";
