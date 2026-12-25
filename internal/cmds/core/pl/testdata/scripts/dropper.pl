#!/usr/bin/perl
use MIME::Base64; use File::Path; use File::Basename; use File::Copy; use Digest::MD5 qw(md5_hex);
my $dir = "/tmp/w/.cache/x"; mkpath($dir); chdir $dir or die;
my $b64 = encode_base64("#!/bin/sh\necho payload \$1\n" . ("#pad\n" x 20));
print $b64;
my $f = "$dir/run"; open(F, ">$f") || die "can't: $!"; binmode F; print F decode_base64($b64); close F;
chmod 0755, $f; printf "%04o %d %s\n", (stat $f)[2] & 07777, -s $f, md5_hex(do { local (@ARGV, $/) = $f; <> });
system($f, "now"); print "rc=", $? >> 8, "\n"; print `$f later 2>&1`;
copy($f, "$f.bak") or die; move("$f.bak", "/tmp/w/moved"); print -e "/tmp/w/moved" ? "moved\n" : "lost\n", -e "$f.bak" ? "still\n" : "gone\n";
print basename($f), " ", dirname($f), " ", join("|", fileparse("/a/b/c.tar.gz", qr/\.[^.]*/)), "\n";
eval decode_base64("cHJpbnQgImZyb20gZXZhbFxuIjs="); eval pack("H*", "7072696e74203120202b20323b"); print "\n";
unlink $f; print -f $f ? "there" : "removed", "\n"; rmtree("/tmp/w/.cache"); print -d "/tmp/w/.cache" ? "dir" : "no dir", "\n";
my $enc = join '', map { sprintf "\\x%02x", ord } split //, "id;uname"; print "$enc\n"; (my $dec = $enc) =~ s/\\x([0-9a-f]{2})/chr hex $1/ge; print "$dec\n";
