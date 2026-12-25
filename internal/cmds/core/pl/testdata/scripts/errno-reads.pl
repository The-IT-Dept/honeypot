sub s_ { print "$_[0]=", $!+0, " "; $! = 5 } open Q, ">q"; print Q "a\nb\n"; close Q;
open F, "q"; $!=5; read F,$a,2; s_("read2"); read F,$a,2; s_("read2"); read F,$a,2; s_("read0"); read F,$a,2; s_("read0");
open F, "q"; $!=5; read F,$a,99; s_("read99"); read F,$a,2; s_("read0"); print "\n";
open F, "q"; $!=5; sysread F,$a,2; s_("sys2"); sysread F,$a,2; s_("sys2"); sysread F,$a,2; s_("sys0"); sysread F,$a,2; s_("sys0"); print "\n";
open F, "q"; $!=5; <F>; s_("l"); <F>; s_("l"); eof F; s_("eof"); eof(F); s_("eof");<F>; s_("l");<F>; s_("l"); print "\n";
open F, "q"; $!=5; <F>; <F>; <F>; s_("l3");<F>; s_("l"); seek F,0,0; s_("seek"); getc F; s_("getc"); getc F; getc F; getc F; s_("getc4"); getc F; s_("getc0"); print "\n";
open F, "q"; $!=5; { local $/; $_=<F>; s_("slurp"); $_=<F>; s_("slurp2"); } close F; s_("close"); print "\n";
pipe R, W; $!=5; syswrite W, "xy"; s_("syswrite"); close W; <R>; s_("piperead"); <R>; s_("pipe eof"); print "\n";
open F, "q"; $!=5; while (<F>) { } s_("while"); open F, "/dev/null"; $!=5; <F>; s_("null"); print "\n"; 
