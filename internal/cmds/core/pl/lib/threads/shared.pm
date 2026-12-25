package threads::shared;
our @ISA = 'Exporter';
our @EXPORT = qw(share shared_clone is_shared cond_wait cond_timedwait cond_signal cond_broadcast shared_clone);
sub share (\[$@%]) { $_[0] }
sub shared_clone { $_[0] }
sub is_shared { 1 }
sub cond_wait { }
sub cond_timedwait { 1 }
sub cond_signal { }
sub cond_broadcast { }
