package py

// attributes has the names some modules have, so that asking for one they do not have is the error it should be.
var attributes = map[string]string{
	"base64": " MAXBINSIZE MAXLINESIZE _85encode _A85END _A85START _B32_DECODE_DOCSTRING _B32_DECODE_MAP01_DOCSTRING _B32_ENCODE_DOCSTRING _a85chars _a85chars2 _b32alphabet _b32decode " +
		"_b32encode _b32hexalphabet _b32rev _b32tab2 _b85alphabet _b85chars _b85chars2 _b85dec _bytes_from_decode_data _input_type_check _urlsafe_decode_translation " +
		"_urlsafe_encode_translation a85decode a85encode b16decode b16encode b32decode b32encode b32hexdecode b32hexencode b64decode b64encode b85decode b85encode binascii " +
		"bytes_types decode decodebytes encode encodebytes main re standard_b64decode standard_b64encode struct test urlsafe_b64decode urlsafe_b64encode ",
	"binascii": " Error Incomplete a2b_base64 a2b_hex a2b_qp a2b_uu b2a_base64 b2a_hex b2a_qp b2a_uu crc32 crc_hqx hexlify unhexlify ",
	"collections": " ChainMap Counter OrderedDict UserDict UserList UserString _Link _OrderedDictItemsView _OrderedDictKeysView _OrderedDictValuesView _chain _collections_abc _count_elements " +
		"_eq _iskeyword _itemgetter _proxy _recursive_repr _repeat _starmap _sys _tuplegetter defaultdict deque namedtuple ",
	"copy": " Error _copy_dispatch _copy_immutable _deepcopy_atomic _deepcopy_dict _deepcopy_dispatch _deepcopy_list _deepcopy_method _deepcopy_tuple _keep_alive _reconstruct copy " +
		"deepcopy dispatch_table error ",
	"datetime": " MAXYEAR MINYEAR UTC date datetime datetime_CAPI sys time timedelta timezone tzinfo ",
	"functools": " GenericAlias RLock WRAPPER_ASSIGNMENTS WRAPPER_UPDATES _CacheInfo _HashedSeq _NOT_FOUND _c3_merge _c3_mro _compose_mro _convert _find_impl _ge_from_gt _ge_from_le " +
		"_ge_from_lt _gt_from_ge _gt_from_le _gt_from_lt _initial_missing _le_from_ge _le_from_gt _le_from_lt _lru_cache_wrapper _lt_from_ge _lt_from_gt _lt_from_le _make_key " +
		"_unwrap_partial cache cached_property cmp_to_key get_cache_token lru_cache namedtuple partial partialmethod recursive_repr reduce singledispatch singledispatchmethod " +
		"total_ordering update_wrapper wraps ",
	"getpass": " GetPassWarning _raw_input contextlib fallback_getpass getpass getuser io os sys termios unix_getpass warnings win_getpass ",
	"glob": " _dir_open_flags _glob0 _glob1 _glob2 _iglob _isdir _ishidden _isrecursive _iterdir _join _lexists _listdir _rlistdir contextlib escape fnmatch glob glob0 glob1 has_magic " +
		"iglob itertools magic_check magic_check_bytes os re stat sys ",
	"hashlib": " _hashlib algorithms_available algorithms_guaranteed blake2b blake2s file_digest md5 new pbkdf2_hmac scrypt sha1 sha224 sha256 sha384 sha3_224 sha3_256 sha3_384 sha3_512 " +
		"sha512 shake_128 shake_256 ",
	"itertools": " _grouper _tee _tee_dataobject accumulate batched chain combinations combinations_with_replacement compress count cycle dropwhile filterfalse groupby islice pairwise " +
		"permutations product repeat starmap takewhile tee zip_longest ",
	"json": " JSONDecodeError JSONDecoder JSONEncoder _default_decoder _default_encoder codecs decoder detect_encoding dump dumps encoder load loads scanner ",
	"math": " acos acosh asin asinh atan atan2 atanh cbrt ceil comb copysign cos cosh degrees dist e erf erfc exp exp2 expm1 fabs factorial floor fmod frexp fsum gamma gcd hypot inf " +
		"isclose isfinite isinf isnan isqrt lcm ldexp lgamma log log10 log1p log2 modf nan nextafter perm pi pow prod radians remainder sin sinh sqrt sumprod tan tanh tau trunc " +
		"ulp ",
	"os": " CLD_CONTINUED CLD_DUMPED CLD_EXITED CLD_KILLED CLD_STOPPED CLD_TRAPPED CLONE_NEWNET CLONE_NEWNS CLONE_NEWPID CLONE_NEWUSER DirEntry EX_CANTCREAT EX_CONFIG EX_DATAERR " +
		"EX_IOERR EX_NOHOST EX_NOINPUT EX_NOPERM EX_NOUSER EX_OK EX_OSERR EX_OSFILE EX_PROTOCOL EX_SOFTWARE EX_TEMPFAIL EX_UNAVAILABLE EX_USAGE F_LOCK F_OK F_TEST F_TLOCK F_ULOCK " +
		"GRND_NONBLOCK GenericAlias MFD_CLOEXEC Mapping MutableMapping NGROUPS_MAX O_ACCMODE O_APPEND O_ASYNC O_CLOEXEC O_CREAT O_DIRECT O_DIRECTORY O_DSYNC O_EVTONLY O_EXCL " +
		"O_EXEC O_EXLOCK O_FSYNC O_NDELAY O_NOATIME O_NOCTTY O_NOFOLLOW O_NOFOLLOW_ANY O_NONBLOCK O_PATH O_RDONLY O_RDWR O_SEARCH O_SHLOCK O_SYMLINK O_SYNC O_TMPFILE O_TRUNC " +
		"O_WRONLY POSIX_SPAWN_CLOSE POSIX_SPAWN_DUP2 POSIX_SPAWN_OPEN PRIO_PGRP PRIO_PROCESS PRIO_USER P_ALL P_NOWAIT P_NOWAITO P_PGID P_PID P_PIDFD P_WAIT PathLike RTLD_GLOBAL " +
		"RTLD_LAZY RTLD_LOCAL RTLD_NODELETE RTLD_NOLOAD RTLD_NOW R_OK SCHED_FIFO SCHED_OTHER SCHED_RR SEEK_CUR SEEK_DATA SEEK_END SEEK_HOLE SEEK_SET ST_NOSUID ST_RDONLY TMP_MAX " +
		"WCONTINUED WCOREDUMP WEXITED WEXITSTATUS WIFCONTINUED WIFEXITED WIFSIGNALED WIFSTOPPED WNOHANG WNOWAIT WSTOPPED WSTOPSIG WTERMSIG WUNTRACED W_OK X_OK _Environ " +
		"_check_methods _execvpe _exists _exit _fspath _fwalk _get_exports_list _spawnvef _walk _wrap_close abc abort access altsep chdir chflags chmod chown chroot close " +
		"closerange confstr confstr_names copy_file_range cpu_count ctermid curdir defpath device_encoding devnull dup dup2 environ environb error eventfd execl execle execlp " +
		"execlpe execv execve execvp execvpe extsep fallocate fchdir fchmod fchown fdatasync fdopen fdwalk fork forkpty fpathconf fsdecode fsencode fspath fstat fstatvfs fsync " +
		"ftruncate fwalk get_blocking get_exec_path get_inheritable get_terminal_size getcwd getcwdb getegid getenv getenvb geteuid getgid getgrouplist getgroups getloadavg " +
		"getlogin getpgid getpgrp getpid getppid getpriority getrandom getresgid getresuid getsid getuid getxattr grantpt initgroups isatty kill killpg lchflags lchmod lchown " +
		"linesep link listdir listxattr lockf login_tty lseek lstat major makedev makedirs memfd_create minor mkdir mkfifo mknod name nice open openpty pardir path pathconf " +
		"pathconf_names pathsep pidfd_open pipe pipe2 plock popen posix_fadvise posix_fallocate posix_openpt posix_spawn posix_spawnp pread preadv ptsname putenv pwrite pwritev " +
		"read readlink readv register_at_fork remove removedirs removexattr rename renames replace rmdir scandir sched_get_priority_max sched_get_priority_min sched_getaffinity " +
		"sched_setaffinity sched_yield sendfile sep set_blocking set_inheritable setegid seteuid setgid setgroups setns setpgid setpgrp setpriority setregid setresgid setresuid " +
		"setreuid setsid setuid setxattr spawnl spawnle spawnlp spawnlpe spawnv spawnve spawnvp spawnvpe splice st stat stat_result statvfs statvfs_result strerror " +
		"supports_bytes_environ supports_dir_fd supports_effective_ids supports_fd supports_follow_symlinks symlink sync sys sysconf sysconf_names system tcgetpgrp tcsetpgrp " +
		"terminal_size times times_result truncate ttyname umask uname uname_result unlink unlockpt unsetenv unshare urandom utime wait wait3 wait4 waitpid waitstatus_to_exitcode " +
		"walk write writev ",
	"platform": " _Processor _WIN32_CLIENT_RELEASES _WIN32_SERVER_RELEASES _comparable_version _component_re _default_architecture _follow_symlinks _get_machine_win32 " +
		"_ironpython26_sys_version_parser _ironpython_sys_version_parser _java_getprop _libc_search _mac_ver_xml _node _norm_version _os_release_cache _os_release_candidates " +
		"_os_release_line _os_release_unescape _parse_os_release _platform _platform_cache _pypy_sys_version_parser _sys_version _sys_version_cache _sys_version_parser " +
		"_syscmd_file _syscmd_ver _uname_cache _unknown_as_blank _ver_output _ver_stages architecture collections freedesktop_os_release functools itertools java_ver libc_ver " +
		"mac_ver machine node os platform processor python_branch python_build python_compiler python_implementation python_revision python_version python_version_tuple re release " +
		"sys system system_alias uname uname_result version win32_edition win32_is_iot win32_ver ",
	"pty": " CHILD STDERR_FILENO STDIN_FILENO STDOUT_FILENO _copy _open_terminal _read close fork master_open openpty os select setraw slave_open spawn sys tcgetattr tcsetattr tty " +
		"waitpid ",
	"random": " BPF LOG4 NV_MAGICCONST RECIP_BPF Random SG_MAGICCONST SystemRandom TWOPI _ONE _Sequence _Set _accumulate _acos _bisect _ceil _cos _e _exp _floor _index _inst _isfinite " +
		"_log _os _pi _random _repeat _sha512 _sin _sqrt _test _test_generator _urandom _warn betavariate binomialvariate choice choices expovariate gammavariate gauss getrandbits " +
		"getstate lognormvariate normalvariate paretovariate randbytes randint random randrange sample seed setstate shuffle triangular uniform vonmisesvariate weibullvariate ",
	"re": " A ASCII DEBUG DOTALL I IGNORECASE L LOCALE M MULTILINE Match NOFLAG Pattern RegexFlag S Scanner T TEMPLATE U UNICODE VERBOSE X _MAXCACHE _cache _casefix _compile " +
		"_compile_repl _compiler _constants _expand _parser _pickle _special_chars_map _subx compile copyreg enum error escape findall finditer fullmatch functools match purge " +
		"search split sub subn template ",
	"shutil": " COPY_BUFSIZE Error ExecError ReadError RegistryError SameFileError SpecialFileError _ARCHIVE_FORMATS _BZ2_SUPPORTED _GiveupOnFastCopy _HAS_FCOPYFILE _LZMA_SUPPORTED " +
		"_UNPACK_FORMATS _USE_CP_SENDFILE _WINDOWS _WIN_DEFAULT_PATHEXT _ZLIB_SUPPORTED _access_check _basename _check_unpack_options _copyfileobj_readinto _copytree _copyxattr " +
		"_destinsrc _ensure_directory _fastcopy_fcopyfile _fastcopy_sendfile _find_unpack_format _get_gid _get_uid _is_immutable _islink _make_tarball _make_zipfile " +
		"_ntuple_diskusage _rmtree_isdir _rmtree_islink _rmtree_safe_fd _rmtree_unsafe _samefile _stat _unpack_tarfile _unpack_zipfile _use_fd_functions chown collections copy " +
		"copy2 copyfile copyfileobj copymode copystat copytree disk_usage errno fnmatch get_archive_formats get_terminal_size get_unpack_formats ignore_patterns make_archive move " +
		"nt os posix register_archive_format register_unpack_format rmtree stat sys unpack_archive unregister_archive_format unregister_unpack_format which ",
	"string": " Formatter Template _ChainMap _re _sentinel_dict _string ascii_letters ascii_lowercase ascii_uppercase capwords digits hexdigits octdigits printable punctuation whitespace ",
	"struct": " Struct _clearcache calcsize error iter_unpack pack pack_into unpack unpack_from ",
	"subprocess": " CalledProcessError CompletedProcess DEVNULL PIPE Popen STDOUT SubprocessError TimeoutExpired _PIPE_BUF _PopenSelector _USE_POSIX_SPAWN _USE_VFORK _WIFSTOPPED _WNOHANG " +
		"_WSTOPSIG _active _args_from_interpreter_flags _can_fork_exec _cleanup _fork_exec _mswindows _optim_args_from_interpreter_flags _text_encoding _time _use_posix_spawn " +
		"_waitpid _waitstatus_to_exitcode builtins call check_call check_output contextlib errno fcntl getoutput getstatusoutput io list2cmdline locale os run select selectors " +
		"signal sys threading time types warnings ",
	"sys": " _MEIPASS _base_executable _clear_type_cache _current_exceptions _current_frames _debugmallocstats _framework _getframe _getquickenedcount _git _home _stdlib_dir _xoptions " +
		"abiflags activate_stack_trampoline addaudithook api_version argv audit base_exec_prefix base_prefix breakpointhook builtin_module_names byteorder call_tracing copyright " +
		"deactivate_stack_trampoline displayhook dont_write_bytecode exc_info excepthook exception exec_prefix executable exit flags float_info float_repr_style get_asyncgen_hooks " +
		"get_coroutine_origin_tracking_depth get_int_max_str_digits getallocatedblocks getdefaultencoding getdlopenflags getfilesystemencodeerrors getfilesystemencoding getprofile " +
		"getrecursionlimit getrefcount getsizeof getswitchinterval gettrace getunicodeinternedsize hash_info hexversion implementation int_info intern is_finalizing " +
		"is_stack_trampoline_active last_exc maxsize maxunicode meta_path modules monitoring orig_argv path path_hooks path_importer_cache platform platlibdir prefix " +
		"pycache_prefix set_asyncgen_hooks set_coroutine_origin_tracking_depth set_int_max_str_digits setdlopenflags setprofile setrecursionlimit setswitchinterval settrace stderr " +
		"stdin stdlib_module_names stdout thread_info unraisablehook version version_info warnoptions ",
	"tempfile": " NamedTemporaryFile SpooledTemporaryFile TMP_MAX TemporaryDirectory TemporaryFile _O_TMPFILE_WORKS _Random _RandomNameSequence _TemporaryFileCloser _TemporaryFileWrapper " +
		"_allocate_lock _bin_openflags _candidate_tempdir_list _dont_follow_symlinks _errno _exists _functools _get_candidate_names _get_default_tempdir _gettempdir " +
		"_infer_return_type _io _mkstemp_inner _name_sequence _once_lock _os _resetperms _sanitize_params _shutil _stat _sys _text_openflags _thread _types _warnings _weakref " +
		"gettempdir gettempdirb gettempprefix gettempprefixb mkdtemp mkstemp mktemp tempdir template ",
	"threading": " Barrier BoundedSemaphore BrokenBarrierError Condition Event ExceptHookArgs Lock RLock Semaphore TIMEOUT_MAX Thread ThreadError Timer WeakSet _CRLock _DummyThread " +
		"_HAVE_THREAD_NATIVE_ID _MainThread _PyRLock _RLock _SHUTTING_DOWN _active _active_limbo_lock _after_fork _allocate_lock _count _counter _dangling _deque _enumerate " +
		"_islice _limbo _main_thread _maintain_shutdown_locks _make_invoke_excepthook _newname _os _profile_hook _register_atexit _set_sentinel _shutdown _shutdown_locks " +
		"_shutdown_locks_lock _start_new_thread _sys _threading_atexits _time _trace_hook activeCount active_count currentThread current_thread enumerate excepthook functools " +
		"get_ident get_native_id getprofile gettrace local main_thread setprofile setprofile_all_threads settrace settrace_all_threads stack_size ",
	"time": " CLOCK_BOOTTIME CLOCK_MONOTONIC CLOCK_MONOTONIC_RAW CLOCK_PROCESS_CPUTIME_ID CLOCK_REALTIME CLOCK_TAI CLOCK_THREAD_CPUTIME_ID CLOCK_UPTIME_RAW _STRUCT_TM_ITEMS altzone " +
		"asctime clock_getres clock_gettime clock_gettime_ns clock_settime clock_settime_ns ctime daylight get_clock_info gmtime localtime mktime monotonic monotonic_ns " +
		"perf_counter perf_counter_ns process_time process_time_ns pthread_getcpuclockid sleep strftime strptime struct_time thread_time thread_time_ns time time_ns timezone " +
		"tzname tzset ",
	"uuid": " Enum NAMESPACE_DNS NAMESPACE_OID NAMESPACE_URL NAMESPACE_X500 RESERVED_FUTURE RESERVED_MICROSOFT RESERVED_NCS RFC_4122 SafeUUID UUID _AIX _GETTERS _LINUX _MAC_DELIM " +
		"_MAC_OMITS_LEADING_ZEROES _OS_GETTERS _UuidCreate _arp_getnode _find_mac_near_keyword _find_mac_under_heading _generate_time_safe _get_command_stdout " +
		"_has_uuid_generate_time_safe _ifconfig_getnode _ip_getnode _ipconfig_getnode _is_universal _lanscan_getnode _last_timestamp _load_system_functions _netbios_getnode " +
		"_netstat_getnode _node _parse_mac _random_getnode _simple_enum _unix_getnode _uuid _windll_getnode bytes_ getnode int_ os sys uuid1 uuid3 uuid4 uuid5 ",
	"zlib": " DEFLATED DEF_BUF_SIZE DEF_MEM_LEVEL MAX_WBITS ZLIB_RUNTIME_VERSION ZLIB_VERSION Z_BEST_COMPRESSION Z_BEST_SPEED Z_BLOCK Z_DEFAULT_COMPRESSION Z_DEFAULT_STRATEGY " +
		"Z_FILTERED Z_FINISH Z_FIXED Z_FULL_FLUSH Z_HUFFMAN_ONLY Z_NO_COMPRESSION Z_NO_FLUSH Z_PARTIAL_FLUSH Z_RLE Z_SYNC_FLUSH Z_TREES adler32 compress compressobj crc32 " +
		"decompress decompressobj error ",
}
