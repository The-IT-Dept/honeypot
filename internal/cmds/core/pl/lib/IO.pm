package IO;
sub import { shift; for (@_ ? @_ : qw(Handle Seekable File Pipe Socket Dir)) { require "IO/$_.pm" } }
