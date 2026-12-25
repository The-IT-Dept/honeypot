#!/usr/bin/perl
# Walks a tree for things that look like secrets.
use strict; use warnings; use File::Find; use File::Spec; use Cwd;
mkdir $_ for qw(h h/a h/a/.ssh h/b); my %want = ('h/a/.ssh/id_rsa' => "-----BEGIN KEY-----\nabc\n", 'h/a/wp-config.php' => "define('DB_PASSWORD', 'example');\n\$x = \"api_key=12345678\";\n", 'h/b/notes.txt' => "nothing\n", 'h/b/.env' => "AWS_KEY=AAAA\n#c\nPORT=1\n");
while (my ($f, $c) = each %want) { open my $h, '>', $f or die "$f: $!"; print {$h} $c; close $h }
my @hits; my $top = getcwd;
find({ wanted => sub { return unless -f; my $n = $File::Find::name; push @hits, "file $n" if /^(id_[rd]sa|\.env|wp-config\.php)$/;
  open(my $h, '<', $_) or return; while (my $l = <$h>) { chomp $l; push @hits, "$n:$.: $1=$2" if $l =~ /(?<![a-z])((?:api|aws)_key|DB_PASSWORD)\W+(\w+)/i } close $h }, no_chdir => 0 }, 'h');
print "$_\n" for sort @hits; print getcwd eq $top ? "back\n" : "astray\n";
my @seen; finddepth(sub { push @seen, $File::Find::name }, 'h'); print scalar(@seen), " $seen[-1]\n";
opendir(my $d, 'h/a') or die; my @e = sort grep { !/^\.\.?$/ } readdir $d; closedir $d; print "@e\n";
print File::Spec->catfile('h', 'a', 'x'), " ", File::Spec->rel2abs('h') eq "$top/h" ? "abs" : "?", " ", join('|', File::Spec->splitdir('/a/b/c')), "\n";
my @pw = getpwnam('root'); print "$pw[0] $pw[2] $pw[7] $pw[8]\n"; print scalar(getpwuid(0)), " ", (getpwuid 0)[7], "\n";
my $n = 0; while (my @u = getpwent) { $n++ if $u[2] == 0 } endpwent; print "$n root\n";
