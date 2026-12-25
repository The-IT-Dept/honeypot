package English;
sub import {
    my $to = caller;
    no strict 'refs';
    *{"${to}::$_->[0]"} = $_->[1] for ['ARG', *_], ['MATCH', \$&], ['PREMATCH', \$`], ['POSTMATCH', \$'], ['INPUT_LINE_NUMBER', \$.], ['NR', \$.], ['INPUT_RECORD_SEPARATOR', \$/], ['RS', \$/], ['OUTPUT_AUTOFLUSH', \$|], ['OUTPUT_FIELD_SEPARATOR', \$,], ['OFS', \$,], ['OUTPUT_RECORD_SEPARATOR', \$\], ['ORS', \$\],
        ['LIST_SEPARATOR', \$"], ['CHILD_ERROR', \$?], ['OS_ERROR', \$!], ['ERRNO', \$!], ['EVAL_ERROR', \$@], ['PROCESS_ID', \$$], ['PID', \$$], ['REAL_USER_ID', \$<], ['UID', \$<], ['EFFECTIVE_USER_ID', \$>], ['EUID', \$>], ['REAL_GROUP_ID', \$(], ['GID', \$(], ['EFFECTIVE_GROUP_ID', \$)], ['EGID', \$)],
        ['PROGRAM_NAME', \$0], ['PERL_VERSION', \$^V], ['OSNAME', \$^O], ['BASETIME', \$^T], ['EXECUTABLE_NAME', \$^X], ['WARNING', \$^W];
    Internals::known($to, map { '$' . $_ } qw(ARG MATCH PREMATCH POSTMATCH INPUT_LINE_NUMBER NR INPUT_RECORD_SEPARATOR RS OUTPUT_AUTOFLUSH OUTPUT_FIELD_SEPARATOR OFS OUTPUT_RECORD_SEPARATOR ORS LIST_SEPARATOR CHILD_ERROR OS_ERROR ERRNO EVAL_ERROR PROCESS_ID PID REAL_USER_ID UID EFFECTIVE_USER_ID EUID REAL_GROUP_ID GID EFFECTIVE_GROUP_ID EGID PROGRAM_NAME PERL_VERSION OSNAME BASETIME EXECUTABLE_NAME WARNING));
    Internals::known($to, '@ARG');
}
