package SelectSaver;
sub new { my ($c, $h) = @_; bless [select $h], $c }
