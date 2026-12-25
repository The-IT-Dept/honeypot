package php

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // PHP's md5
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // PHP's sha1
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"hash/crc32"
	"html"
	"io"
	"math"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/httpx"
)

// numbers are the constants a script may name.
var numbers = map[string]int64{
	"E_ALL": 32767, "E_ERROR": 1, "E_WARNING": 2, "E_PARSE": 4, "E_NOTICE": 8, "E_STRICT": 2048, "E_DEPRECATED": 8192, "E_USER_ERROR": 256,
	"ENT_QUOTES": 3, "ENT_COMPAT": 2, "ENT_NOQUOTES": 0, "ENT_HTML5": 48, "ENT_IGNORE": 4, "ENT_SUBSTITUTE": 8,
	"JSON_PRETTY_PRINT": 128, "JSON_UNESCAPED_SLASHES": 64, "JSON_UNESCAPED_UNICODE": 256, "JSON_PARTIAL_OUTPUT_ON_ERROR": 512, "JSON_INVALID_UTF8_SUBSTITUTE": 2097152, "JSON_THROW_ON_ERROR": 4194304, "JSON_ERROR_NONE": 0,
	"OPENSSL_RAW_DATA": 1, "OPENSSL_ZERO_PADDING": 2, "FILE_APPEND": 8, "LOCK_EX": 2, "LOCK_SH": 1, "LOCK_UN": 3, "FILE_IGNORE_NEW_LINES": 2, "FILE_SKIP_EMPTY_LINES": 4, "FILE_USE_INCLUDE_PATH": 1,
	"COUNT_RECURSIVE": 1, "UPLOAD_ERR_OK": 0, "SEEK_SET": 0, "SEEK_CUR": 1, "SEEK_END": 2, "STR_PAD_RIGHT": 1, "STR_PAD_LEFT": 0, "STR_PAD_BOTH": 2, "SORT_REGULAR": 0, "SORT_NUMERIC": 1, "SORT_STRING": 2, "PATHINFO_DIRNAME": 1, "PATHINFO_BASENAME": 2, "PATHINFO_EXTENSION": 4, "PATHINFO_FILENAME": 8,
	"PREG_SPLIT_NO_EMPTY": 1, "PREG_PATTERN_ORDER": 1, "PREG_SET_ORDER": 2, "GLOB_ONLYDIR": 8192, "GLOB_BRACE": 1024, "SIGKILL": 9, "PHP_MAJOR_VERSION": 8, "PHP_MINOR_VERSION": 3, "PHP_VERSION_ID": 80306, "PHP_FLOAT_DIG": 15, "ARRAY_FILTER_USE_KEY": 2, "ARRAY_FILTER_USE_BOTH": 1,
	"CURLOPT_URL": 10002, "CURLOPT_RETURNTRANSFER": 19913, "CURLOPT_FOLLOWLOCATION": 52, "CURLOPT_SSL_VERIFYPEER": 64, "CURLOPT_SSL_VERIFYHOST": 81, "CURLOPT_TIMEOUT": 13, "CURLOPT_CONNECTTIMEOUT": 78, "CURLOPT_USERAGENT": 10018, "CURLOPT_HEADER": 42, "CURLOPT_POST": 47, "CURLOPT_POSTFIELDS": 10015, "CURLOPT_HTTPHEADER": 10023, "CURLOPT_FILE": 10001, "CURLOPT_CUSTOMREQUEST": 10036, "CURLOPT_HTTPGET": 80, "CURLOPT_SAFE_UPLOAD": -1, "CURLINFO_HTTP_CODE": 2097154, "CURLINFO_RESPONSE_CODE": 2097154,
	"STREAM_CLIENT_CONNECT": 4, "AF_INET": 2, "SOCK_STREAM": 1, "SOL_TCP": 6, "PHP_OUTPUT_HANDLER_STDFLAGS": 112,
}

// references says which arguments of a function come as places to write to, by their numbers.
var references = map[string]string{"exec": "12", "system": "1", "passthru": "1", "preg_match": "2", "preg_match_all": "2", "proc_open": "2", "fsockopen": "23", "pfsockopen": "23", "stream_socket_client": "12", "parse_str": "1", "str_replace": "3", "str_ireplace": "3", "settype": "0",
	"sort": "0", "rsort": "0", "usort": "0", "uasort": "0", "uksort": "0", "ksort": "0", "krsort": "0", "asort": "0", "arsort": "0", "natsort": "0", "natcasesort": "0", "shuffle": "0", "array_push": "0", "array_pop": "0", "array_shift": "0", "array_unshift": "0", "array_splice": "0", "array_walk": "0",
	"end": "0", "reset": "0", "next": "0", "prev": "0", "current": "0", "key": "0", "array_multisort": "0"}

type args []any

func (a args) any(i int) any {
	if i < len(a) {
		return plain(a[i])
	}
	return nil
}
func (a args) str(i int) string { return str(a.any(i)) }
func (a args) int(i int, or int64) int64 {
	if i < len(a) && a.any(i) != nil {
		return integer(a.any(i))
	}
	return or
}
func (a args) arr(i int) *Array {
	if v, ok := a.any(i).(*Array); ok {
		return v
	}
	return &Array{}
}
func (a args) set(i int, v any) {
	if i < len(a) {
		if s, ok := a[i].(*slot); ok {
			s.set(v)
		}
	}
}

type builtinFunc = func(m *vm, a args) any

// functions are those a script may call, but for the few in special that need its variables.
var functions map[string]builtinFunc

func init() {
	functions = map[string]builtinFunc{}
	for _, l := range []map[string]builtinFunc{outputFuncs, stringFuncs, codeFuncs, arrayFuncs, systemFuncs, fileFuncs} {
		for n, f := range l {
			functions[n] = f
		}
	}
	for n, as := range map[string]string{"sizeof": "count", "join": "implode", "chop": "rtrim", "is_integer": "is_int", "is_long": "is_int", "is_double": "is_float", "fputs": "fwrite", "is_writeable": "is_writable", "show_source": "highlight_file", "posix_getuid": "getmyuid", "posix_geteuid": "getmyuid", "posix_getgid": "getmyuid", "posix_getegid": "getmyuid", "getmygid": "getmyuid",
		"ini_alter": "ini_set", "key_exists": "array_key_exists", "mt_rand": "rand", "random_int": "rand", "posix_getpid": "getmypid", "diskfreespace": "disk_free_space", "stream_get_contents": "fpassthrough", "pos": "current", "mb_strlen": "mb_len", "mb_strtolower": "strtolower", "mb_strtoupper": "strtoupper", "pfsockopen": "fsockopen", "stream_socket_client": "fsockopen"} {
		functions[n] = functions[as]
	}
	for _, n := range strings.Fields("error_reporting set_time_limit ignore_user_abort flush fflush flock usleep sleep session_write_close set_error_handler set_exception_handler restore_error_handler clearstatcache date_default_timezone_set mb_internal_encoding setlocale gc_collect_cycles opcache_reset libxml_disable_entity_loader stream_set_blocking stream_set_timeout session_destroy session_id session_name fastcgi_finish_request error_log header_remove umask curl_close proc_terminate apache_setenv spl_autoload_register iconv_set_encoding chown chgrp") {
		functions[n] = func(*vm, args) any { return true }
	}
	for _, n := range strings.Fields("mail dl error_get_last headers_sent connection_aborted curl_error socket_create pcntl_fork pcntl_exec apcu_fetch") {
		functions[n] = func(*vm, args) any { return false }
	}
}

// text1 is a function of one string whose result is as long, or shorter: it is paid for first.
func text1(f func(string) string) builtinFunc {
	return func(m *vm, a args) any { return f(m.text(m.str(a.any(0)))) }
}

// lower is for names, whose case does not matter. No name that means anything is longer.
func lower(s string) string { return strings.ToLower(s[:min(len(s), 300)]) }

// start is as much of a number or a date as there can be. The error for one that is none has a copy of it.
func start(s string) string { return s[:min(len(s), 300)] }

// lend charges what is gone at the end of the function that calls it.
func (m *vm) lend(n int) func() {
	if m.Hold.Charge(int64(n)) != nil {
		panic(fatal{"Out of memory"})
	}
	return func() { m.Hold.Release(int64(n)) }
}

// feed writes s to w without a second copy of it.
func (m *vm) feed(w io.Writer, s string) {
	var b [4096]byte
	for ; s != ""; s = s[min(len(s), len(b)):] {
		n := copy(b[:], s)
		m.over(n)
		_, _ = w.Write(b[:n])
	}
}

// longer is one whose result may be several times as long: f writes it a piece at a time.
func longer(f func(t *budget.Text, s string)) builtinFunc {
	return func(m *vm, a args) any {
		t := m.build()
		f(t, m.str(a.any(0)))
		return m.text(t.String())
	}
}

// swapped is longer for a function that replaces some characters.
func swapped(pairs ...string) builtinFunc {
	r := strings.NewReplacer(pairs...)
	return longer(func(t *budget.Text, s string) { _, _ = r.WriteString(t, s) })
}

// pieces is longer for a function that does the same to every byte.
func pieces(f func(string) string) builtinFunc {
	return longer(func(t *budget.Text, s string) {
		for ; s != ""; s = s[min(len(s), 4096):] {
			_, _ = t.WriteString(f(s[:min(len(s), 4096)]))
		}
	})
}

var outputFuncs = map[string]builtinFunc{
	"print_r": func(m *vm, a args) any {
		b := m.build()
		m.printR(b, a.any(0), 0)
		if truth(a.any(1)) {
			return m.text(b.String())
		}
		m.print(b.String())
		return true
	},
	"var_dump": func(m *vm, a args) any {
		for i := range a {
			b := m.build()
			m.dump(b, a.any(i), 0)
			m.print(b.String())
		}
		return nil
	},
	"var_export": func(m *vm, a args) any {
		b := m.build()
		m.export(b, a.any(0), 0)
		if truth(a.any(1)) {
			return m.text(b.String())
		}
		m.print(b.String())
		return nil
	},
	"printf": func(m *vm, a args) any {
		s := m.format(a.str(0), a[min(1, len(a)):])
		m.print(s)
		return int64(len(s))
	},
	"sprintf":  func(m *vm, a args) any { return m.format(a.str(0), a[min(1, len(a)):]) },
	"vsprintf": func(m *vm, a args) any { return m.format(a.str(0), a.arr(1).values()) },
	"ob_start": func(m *vm, _ args) any {
		if len(m.out) > maxCalls {
			return false
		}
		m.out = append(m.out, &strings.Builder{})
		return true
	},
	"ob_get_contents": func(m *vm, _ args) any {
		if len(m.out) == 1 {
			return false
		}
		return m.text(m.out[len(m.out)-1].String())
	},
	"ob_get_clean":           func(m *vm, _ args) any { return m.drop() },
	"ob_end_clean":           func(m *vm, _ args) any { return m.drop() != false },
	"ob_get_level":           func(m *vm, _ args) any { return int64(len(m.out) - 1) },
	"ob_get_length":          func(m *vm, _ args) any { return int64(m.out[len(m.out)-1].Len()) },
	"ob_implicit_flush":      func(*vm, args) any { return nil },
	"output_add_rewrite_var": func(*vm, args) any { return false },
	"ob_end_flush":           func(m *vm, _ args) any { return m.spill() },
	"ob_flush":               func(m *vm, _ args) any { return m.spill() && functions["ob_start"](m, nil) == true },
	"ob_get_flush":           func(m *vm, _ args) any { s := m.out[len(m.out)-1].String(); m.spill(); return m.text(s) },
	"ob_clean":               func(m *vm, _ args) any { return m.drop() != false && functions["ob_start"](m, nil) == true },
	"phpinfo":                func(m *vm, _ args) any { m.print(m.Info()); return true },
	"header": func(m *vm, a args) any {
		h := strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(a.str(0)))
		if k, v, ok := strings.Cut(h, ":"); ok && len(m.res.Header) < 32 {
			m.res.Header = append(m.res.Header, [2]string{strings.TrimSpace(k), strings.TrimSpace(v)})
			if strings.EqualFold(k, "Location") && m.res.Status == 200 {
				m.res.Status = 302
			}
		} else if strings.HasPrefix(h, "HTTP/") {
			functions["http_response_code"](m, args{strings.Fields(h + " 200")[1]})
		}
		if c := a.int(2, 0); c > 0 {
			functions["http_response_code"](m, args{c})
		}
		return nil
	},
	"http_response_code": func(m *vm, a args) any {
		was := int64(m.res.Status)
		if c := a.int(0, 0); c >= 200 && c < 600 {
			m.res.Status = int(c)
		}
		return was
	},
}

// drop ends the innermost buffer and gives what was in it.
func (m *vm) drop() any {
	if len(m.out) == 1 {
		return false
	}
	s := m.out[len(m.out)-1].String()
	m.out = m.out[:len(m.out)-1]
	return m.text(s)
}

func (m *vm) spill() bool {
	if len(m.out) == 1 {
		return false
	}
	m.flush()
	return true
}

func (m *vm) printR(b *budget.Text, v any, depth int) {
	var a *Array
	switch v := v.(type) {
	case *Array:
		a = v
		b.WriteString("Array\n")
	case *object:
		a = v.props
		b.WriteString(v.class.name + " Object\n")
	default:
		b.WriteString(m.str(v))
		return
	}
	if depth > 16 || b.Len() > maxOut {
		b.WriteString(" *RECURSION*")
		return
	}
	pad := strings.Repeat(" ", depth*8)
	b.WriteString(pad + "(\n")
	a.each(func(k, v any) bool {
		m.step(1)
		b.WriteString(pad + "    [")
		b.WriteString(str(k))
		b.WriteString("] => ")
		m.printR(b, v, depth+1)
		b.WriteString("\n")
		return b.Len() < maxOut
	})
	b.WriteString(pad + ")\n")
}

func (m *vm) dump(b *budget.Text, v any, depth int) {
	pad := strings.Repeat("  ", depth)
	var a *Array
	b.WriteString(pad)
	switch v := v.(type) {
	case nil:
		b.WriteString("NULL\n")
	case bool:
		fmt.Fprintf(b, "bool(%t)\n", v)
	case int64:
		fmt.Fprintf(b, "int(%d)\n", v)
	case float64:
		b.WriteString("float(" + exact(v) + ")\n")
	case string:
		fmt.Fprintf(b, "string(%d) \"%s\"\n", len(v), v)
	case *Array:
		a = v
		fmt.Fprintf(b, "array(%d) {\n", a.len())
	case *object:
		a = v.props
		fmt.Fprintf(b, "object(%s)#%d (%d) {\n", v.class.name, v.id, a.len())
	case *stream:
		fmt.Fprintf(b, "resource(%d) of type (stream)\n", v.id)
	default:
		b.WriteString("object(Closure)#3 (0) {\n" + pad + "}\n")
	}
	if a == nil {
		return
	}
	if depth < 16 {
		a.each(func(k, v any) bool {
			m.step(1)
			if s, ok := k.(string); ok {
				k = `"` + s + `"`
			}
			fmt.Fprintf(b, "%s  [%v]=>\n", pad, k)
			m.dump(b, v, depth+1)
			return b.Len() < maxOut
		})
	}
	b.WriteString(pad + "}\n")
}

var quoteMarks = strings.NewReplacer(`\`, `\\`, `'`, `\'`)

func (m *vm) export(b *budget.Text, v any, depth int) {
	switch v := v.(type) {
	case nil:
		b.WriteString("NULL")
	case bool:
		_, _ = fmt.Fprint(b, v)
	case string:
		_ = b.WriteByte('\'')
		_, _ = quoteMarks.WriteString(b, v)
		_ = b.WriteByte('\'')
	case *Array:
		pad := strings.Repeat("  ", depth)
		b.WriteString("array (\n")
		if depth < 16 {
			v.each(func(k, v any) bool {
				m.step(1)
				b.WriteString(pad + "  ")
				m.export(b, k, 0)
				b.WriteString(" => ")
				if _, ok := v.(*Array); ok {
					b.WriteString("\n" + pad + "  ")
				}
				m.export(b, v, depth+1)
				b.WriteString(",\n")
				return b.Len() < maxOut
			})
		}
		b.WriteString(pad + ")")
	case float64:
		b.WriteString(exact(v))
	default:
		b.WriteString(m.str(v))
	}
}

// format is sprintf.
func (m *vm) format(f string, a []any) string {
	b := m.build()
	next := 0
	for f != "" {
		m.step(1)
		i := strings.IndexByte(f, '%')
		if i < 0 || i+1 == len(f) {
			break
		}
		b.WriteString(f[:i])
		if f = f[i+1:]; f[0] == '%' {
			b.WriteByte('%')
			f = f[1:]
			continue
		}
		at := -1
		if n := span(f, isDigit); n > 0 && n < len(f) && f[n] == '$' {
			at, _ = strconv.Atoi(f[:n])
			f = f[n+1:]
			at--
		}
		left, plus, pad := false, false, byte(' ')
	flags:
		for f != "" {
			switch {
			case f[0] == '-':
				left = true
			case f[0] == '+':
				plus = true
			case f[0] == '0' || f[0] == ' ':
				pad = f[0]
			case f[0] == '\'' && len(f) > 1:
				f = f[1:]
				pad = f[0]
			default:
				break flags
			}
			f = f[1:]
		}
		n := span(f, isDigit)
		width, _ := strconv.Atoi(f[:min(n, 5)])
		f = f[n:]
		precision := -1
		if strings.HasPrefix(f, ".") {
			n = 1 + span(f[1:], isDigit)
			precision, _ = strconv.Atoi(f[1:min(n, 4)])
			f = f[n:]
		}
		f = strings.TrimPrefix(f, "l")
		if f == "" {
			break
		}
		if at < 0 {
			at = next
			next++
		}
		if at >= len(a) {
			m.throw("ArgumentCountError", fmt.Sprintf("%d arguments are required, %d given", at+2, len(a)+1))
		}
		v, s := plain(a[at]), ""
		switch f[0] {
		case 'd', 'i':
			if s = strconv.FormatInt(integer(v), 10); plus && integer(v) >= 0 {
				s = "+" + s
			}
		case 'u':
			s = strconv.FormatUint(uint64(integer(v)), 10)
		case 'x':
			s = strconv.FormatUint(uint64(integer(v)), 16)
		case 'X':
			s = strings.ToUpper(strconv.FormatUint(uint64(integer(v)), 16))
		case 'o':
			s = strconv.FormatUint(uint64(integer(v)), 8)
		case 'b':
			s = strconv.FormatUint(uint64(integer(v)), 2)
		case 'c':
			s = string([]byte{byte(integer(v))})
		case 'f', 'F', 'e', 'g', 'G':
			if precision < 0 {
				precision = 6
			}
			s = strconv.FormatFloat(float(v), f[0]|0x20, min(precision, 53), 64)
		case 's':
			if s = m.str(v); precision >= 0 && precision < len(s) {
				s = s[:precision]
			}
		}
		f = f[1:]
		if fill := min(width, 65536) - len(s); fill > 0 {
			switch {
			case left && pad == '0':
				s += strings.Repeat(" ", fill)
			case left:
				s += strings.Repeat(string(pad), fill)
			case pad == '0' && s != "" && (s[0] == '-' || s[0] == '+'):
				s = s[:1] + strings.Repeat("0", fill) + s[1:]
			default:
				s = strings.Repeat(string(pad), fill) + s
			}
		}
		b.WriteString(s)
	}
	b.WriteString(f)
	return m.text(b.String())
}

const blanks = " \t\n\r\x00\x0b"

func trimmer(left, right bool) builtinFunc {
	return func(m *vm, a args) any {
		set := blanks
		if len(a) > 1 {
			set = a.str(1)
		}
		var out [256]bool
		for i := 0; i < len(set); i++ {
			if i+3 < len(set) && set[i+1:i+3] == ".." && set[i+3] >= set[i] {
				for c := int(set[i]); c <= int(set[i+3]); c++ {
					out[c] = true
				}
				i += 3
				continue
			}
			out[set[i]] = true
		}
		s := m.str(a.any(0))
		for left && s != "" && out[s[0]] {
			s = s[1:]
		}
		for right && s != "" && out[s[len(s)-1]] {
			s = s[:len(s)-1]
		}
		return m.text(s)
	}
}

func position(fold, last bool) builtinFunc {
	return func(m *vm, a args) any {
		s, t := a.str(0), a.str(1)
		if fold {
			defer m.lend(len(s) + len(t))()
			s, t = strings.ToLower(s), strings.ToLower(t)
		}
		from := a.int(2, 0)
		if from < 0 {
			from += int64(len(s))
		}
		if from < 0 || from > int64(len(s)) {
			return false
		}
		i := strings.Index(s[from:], t)
		if last {
			i = strings.LastIndex(s[from:], t)
		}
		if i < 0 {
			return false
		}
		return int64(i) + from
	}
}

// cut is substr: a start and a length, either of which may count from the end.
func cut(s string, from int64, a args, i int) string {
	n := int64(len(s))
	if from < 0 {
		from = max(0, from+n)
	}
	from = min(from, n)
	to := n
	if i < len(a) && a.any(i) != nil {
		if l := a.int(i, 0); l < 0 {
			to = max(from, n+l)
		} else {
			to = min(n, from+min(l, n))
		}
	}
	return s[from:to]
}

func replacer(fold bool) builtinFunc {
	return func(m *vm, a args) any {
		var count int64
		one := func(s string) string {
			pairs := []any{a.any(0)}
			if l, ok := a.any(0).(*Array); ok {
				pairs = l.values()
			}
			with, many := a.any(1).(*Array)
			var to []any
			if many {
				to = with.values()
			}
			for i, f := range pairs {
				old, r := m.str(f), ""
				m.step(1)
				m.over(4 * len(s)) // counting, replacing and copying
				if !many {
					r = a.str(1)
				} else if i < len(to) {
					r = m.str(to[i])
				}
				if old == "" {
					continue
				}
				n := strings.Count(s, old)
				if fold {
					m.charge(2 * len(s))
					t := strings.ToLower(s)
					n = strings.Count(t, strings.ToLower(old))
					if n > 0 && len(t) == len(s) {
						b := m.build()
						low := strings.ToLower(old)
						for j := strings.Index(t, low); j >= 0; j = strings.Index(t, low) {
							_, _ = b.WriteString(s[:j])
							_, _ = b.WriteString(r)
							s, t = s[j+len(old):], t[j+len(old):]
						}
						_, _ = b.WriteString(s)
						s = b.String()
					}
				} else if size := len(s) + n*(len(r)-len(old)); size > maxString {
					panic(fatal{"Allowed memory size of 134217728 bytes exhausted"})
				} else {
					m.charge(size + 16)
					if n > 0 {
						s = strings.ReplaceAll(s, old, r)
					}
				}
				count += int64(n)
			}
			return s
		}
		var out any
		if l, ok := a.any(2).(*Array); ok {
			b := &Array{}
			l.each(func(k, v any) bool { b.Set(k, one(m.str(v))); m.charge(64); return true })
			out = b
		} else {
			out = one(m.str(a.any(2)))
		}
		a.set(3, count)
		return out
	}
}

var stringFuncs = map[string]builtinFunc{
	"strlen": func(m *vm, a args) any { return int64(len(m.str(a.any(0)))) },
	"mb_len": func(_ *vm, a args) any { return int64(utf8.RuneCountInString(a.str(0))) },
	"trim":   trimmer(true, true), "ltrim": trimmer(true, false), "rtrim": trimmer(false, true),
	"strtolower": text1(func(s string) string { return folded(s, 'A') }), "strtoupper": text1(func(s string) string { return folded(s, 'a') }),
	"ucfirst": text1(func(s string) string { return strings.ToUpper(s[:min(1, len(s))]) + s[min(1, len(s)):] }),
	"lcfirst": text1(func(s string) string { return strings.ToLower(s[:min(1, len(s))]) + s[min(1, len(s)):] }),
	"ucwords": text1(func(s string) string {
		b := []byte(s)
		for i := range b {
			if (i == 0 || strings.IndexByte(blanks, b[i-1]) >= 0) && b[i] >= 'a' && b[i] <= 'z' {
				b[i] -= 32
			}
		}
		return string(b)
	}),
	"strrev": text1(func(s string) string { b := []byte(s); slices.Reverse(b); return string(b) }),
	"str_rot13": text1(func(s string) string {
		b := []byte(s)
		for i, c := range b {
			switch {
			case c >= 'a' && c <= 'z':
				b[i] = 'a' + (c-'a'+13)%26
			case c >= 'A' && c <= 'Z':
				b[i] = 'A' + (c-'A'+13)%26
			}
		}
		return string(b)
	}),
	"stripslashes": text1(func(s string) string {
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if s[i] == '\\' {
				if i++; i == len(s) {
					break
				}
			}
			b.WriteByte(s[i])
		}
		return b.String()
	}),
	"addslashes":         swapped(`\`, `\\`, `'`, `\'`, `"`, `\"`, "\x00", `\0`),
	"nl2br":              swapped("\n", "<br />\n"),
	"strip_tags":         text1(stripTags),
	"htmlspecialchars":   swapped(htmlMarks...),
	"htmlentities":       swapped(htmlMarks...),
	"html_entity_decode": text1(html.UnescapeString), "htmlspecialchars_decode": text1(html.UnescapeString),
	"substr":    func(m *vm, a args) any { return m.text(cut(m.str(a.any(0)), a.int(1, 0), a, 2)) },
	"mb_substr": func(m *vm, a args) any { return m.text(cut(m.str(a.any(0)), a.int(1, 0), a, 2)) },
	"strpos":    position(false, false), "stripos": position(true, false), "strrpos": position(false, true), "strripos": position(true, true), "mb_strpos": position(false, false),
	"strstr": func(m *vm, a args) any {
		i := strings.Index(a.str(0), a.str(1))
		switch {
		case i < 0:
			return false
		case truth(a.any(2)):
			return m.text(a.str(0)[:i])
		}
		return m.text(a.str(0)[i:])
	},
	"strrchr": func(m *vm, a args) any {
		if i := strings.LastIndex(a.str(0), a.str(1)[:min(1, len(a.str(1)))]); i >= 0 {
			return m.text(a.str(0)[i:])
		}
		return false
	},
	"str_contains":    func(_ *vm, a args) any { return strings.Contains(a.str(0), a.str(1)) },
	"str_starts_with": func(_ *vm, a args) any { return strings.HasPrefix(a.str(0), a.str(1)) },
	"str_ends_with":   func(_ *vm, a args) any { return strings.HasSuffix(a.str(0), a.str(1)) },
	"substr_count": func(_ *vm, a args) any {
		if a.str(1) == "" {
			return false
		}
		return int64(strings.Count(a.str(0), a.str(1)))
	},
	"str_replace": replacer(false), "str_ireplace": replacer(true),
	"substr_replace": func(m *vm, a args) any {
		s := a.str(0)
		mid := cut(s, a.int(2, 0), a, 3)
		from := a.int(2, 0)
		if from < 0 {
			from = max(0, from+int64(len(s)))
		}
		from = min(from, int64(len(s)))
		return m.text(s[:from] + a.str(1) + s[from+int64(len(mid)):])
	},
	"str_repeat": func(m *vm, a args) any {
		s, n := a.str(0), a.int(1, 0)
		if n < 0 || s != "" && n > int64(maxString/len(s)) {
			panic(fatal{"Allowed memory size of 134217728 bytes exhausted"})
		}
		if s == "" {
			return ""
		}
		m.charge(len(s) * int(n))
		return strings.Repeat(s, int(n))
	},
	"str_pad": func(m *vm, a args) any {
		s, n, with := a.str(0), int(min(a.int(1, 0), maxString)), " "
		if len(a) > 2 {
			with = a.str(2)
		}
		if n -= len(s); n <= 0 || with == "" {
			return s
		}
		left, right := 0, n
		switch a.int(3, 1) {
		case 0:
			left, right = n, 0
		case 2:
			left, right = n/2, n-n/2
		}
		b := m.build()
		fill := func(n int) {
			b.Repeat(with, n/len(with))
			_, _ = b.WriteString(with[:n%len(with)])
		}
		fill(left)
		_, _ = b.WriteString(s)
		fill(right)
		return m.text(b.String())
	},
	"strtr": func(m *vm, a args) any {
		if t, ok := a.any(1).(*Array); ok {
			var l []string
			t.each(func(k, v any) bool {
				if str(k) != "" {
					l = append(l, str(k), m.str(v))
				}
				return true
			})
			for i := 0; i+1 < len(l); i += 2 { // the longest first
				for j := i; j > 0 && len(l[j]) > len(l[j-2]); j -= 2 {
					m.step(1)
					l[j], l[j-2], l[j+1], l[j-1] = l[j-2], l[j], l[j-1], l[j+1]
				}
			}
			b := m.build()
			_, _ = strings.NewReplacer(l...).WriteString(b, a.str(0))
			return m.text(b.String())
		}
		defer m.lend(len(a.str(0)))()
		from, to, b := a.str(1), a.str(2), []byte(a.str(0))
		var as [256]byte
		for i := range as {
			as[i] = byte(i)
		}
		for i := range min(len(from), len(to)) {
			as[from[i]] = to[i]
		}
		for i, c := range b {
			b[i] = as[c]
		}
		return m.text(string(b))
	},
	"explode": func(m *vm, a args) any {
		if a.str(0) == "" {
			m.throw("ValueError", "explode(): Argument #1 ($separator) cannot be empty")
		}
		n := a.int(2, math.MaxInt32)
		// strings.Split would make place for as many as there might be.
		s, sep, out := a.str(1), a.str(0), &Array{}
		if n < 0 {
			n = max(0, int64(strings.Count(s, sep))+1+max(n, -math.MaxInt32))
			if n == 0 {
				return out
			}
			n++ // which has the rest
		}
		for n = max(n, 1); ; n-- {
			i := strings.Index(s, sep)
			m.step(1)
			m.charge(80)
			if n == 1 || i < 0 {
				break
			}
			m.over(i)
			out.push(s[:i])
			s = s[i+len(sep):]
		}
		if a.int(2, 1) >= 0 {
			out.push(s)
		}
		return out
	},
	"implode": func(m *vm, a args) any {
		sep, l := a.str(0), a.any(1)
		if v, ok := a.any(0).(*Array); ok {
			sep = ""
			if l = v; len(a) > 1 {
				sep = a.str(1)
			}
		}
		arr, _ := l.(*Array)
		if arr == nil {
			return ""
		}
		b := m.build()
		for i, v := range arr.values() {
			m.step(1)
			if i > 0 {
				_, _ = b.WriteString(sep)
			}
			_, _ = b.WriteString(m.str(v))
		}
		return m.text(b.String())
	},
	"str_split": func(m *vm, a args) any {
		s, n := a.str(0), int(max(1, min(a.int(1, 1), maxString)))
		out := &Array{}
		for m.charge(80); len(s) > n; s = s[n:] {
			m.step(1)
			m.charge(80)
			out.push(s[:n])
		}
		out.push(s)
		return out
	},
	"strcmp": func(_ *vm, a args) any { return int64(strings.Compare(a.str(0), a.str(1))) },
	"strcasecmp": func(m *vm, a args) any {
		defer m.lend(len(a.str(0)) + len(a.str(1)))()
		return int64(strings.Compare(strings.ToLower(a.str(0)), strings.ToLower(a.str(1))))
	},
	"strncmp":     func(_ *vm, a args) any { return int64(strings.Compare(cut(a.str(0), 0, a, 2), cut(a.str(1), 0, a, 2))) },
	"hash_equals": func(_ *vm, a args) any { return a.str(0) == a.str(1) },
	"chr":         func(_ *vm, a args) any { return string([]byte{byte(a.int(0, 0))}) },
	"ord": func(_ *vm, a args) any {
		if s := a.str(0); s != "" {
			return int64(s[0])
		}
		return int64(0)
	},
	"number_format": func(m *vm, a args) any {
		places := int(max(0, min(a.int(1, 0), 50)))
		s := strconv.FormatFloat(rounded(float(a.any(0)), places), 'f', places, 64)
		whole, part, dot := strings.Cut(s, ".")
		point, comma := ".", ","
		if len(a) > 2 {
			point = a.str(2)
		}
		if len(a) > 3 {
			comma = a.str(3)
		}
		neg := strings.HasPrefix(whole, "-")
		whole = strings.TrimPrefix(whole, "-")
		b := m.build()
		if neg {
			_ = b.WriteByte('-')
		}
		for i := range len(whole) {
			if i > 0 && (len(whole)-i)%3 == 0 {
				_, _ = b.WriteString(comma)
			}
			_ = b.WriteByte(whole[i])
		}
		if dot {
			_, _ = b.WriteString(point)
			_, _ = b.WriteString(part)
		}
		return m.text(b.String())
	},
	"uniqid": func(m *vm, a args) any {
		t := m.Now()
		return m.text(a.str(0)) + fmt.Sprintf("%08x%05x", t.Unix(), t.Nanosecond()/1000)
	},
	"escapeshellarg": longer(func(t *budget.Text, s string) {
		_ = t.WriteByte('\'')
		_, _ = shellMarks.WriteString(t, s)
		_ = t.WriteByte('\'')
	}),
	"escapeshellcmd":      text1(func(s string) string { return s }),
	"mb_convert_encoding": func(_ *vm, a args) any { return a.any(0) },
	"mb_detect_encoding":  func(*vm, args) any { return "UTF-8" },
	"mb_check_encoding":   func(_ *vm, a args) any { return utf8.ValidString(a.str(0)) },
	"iconv":               func(_ *vm, a args) any { return a.any(2) },
	"utf8_encode":         text1(func(s string) string { return s }), "utf8_decode": text1(func(s string) string { return s }),
	"ctype_digit": func(_ *vm, a args) any { s := a.str(0); return s != "" && span(s, isDigit) == len(s) },
	"ctype_alnum": func(_ *vm, a args) any {
		s := a.str(0)
		return s != "" && span(s, func(c byte) bool { return isName(c) && c != '_' && c < 0x80 }) == len(s)
	},
	"preg_match": pregMatch, "preg_match_all": pregMatchAll, "preg_replace": pregReplace, "preg_replace_callback": pregReplace, "preg_split": pregSplit,
	"preg_quote": longer(func(t *budget.Text, s string) {
		for i := range len(s) {
			if strings.IndexByte(`.\+*?[^]$(){}=!<>|:-#/`, s[i]) >= 0 {
				_ = t.WriteByte('\\')
			}
			_ = t.WriteByte(s[i])
		}
	}),
}

var htmlMarks = []string{"&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#039;"}

// folded turns the letters of the case that begins with first into the other. Only ASCII has cases here.
func folded(s string, first byte) string {
	b := []byte(s)
	for i, c := range b {
		if c >= first && c < first+26 {
			b[i] = c ^ 0x20
		}
	}
	return string(b)
}

func stripTags(s string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '<')
		if i < 0 {
			return b.String() + s
		}
		b.WriteString(s[:i])
		j := strings.IndexByte(s[i:], '>')
		if j < 0 {
			return b.String()
		}
		s = s[i+j+1:]
	}
}

func (m *vm) list(l []string) *Array {
	m.step(len(l))
	m.charge(len(l) * 80)
	a := &Array{}
	for _, s := range l {
		a.push(s)
	}
	return a
}

func inflate(open func(io.Reader) (io.Reader, error)) builtinFunc {
	return func(m *vm, a args) any {
		r, err := open(strings.NewReader(a.str(0)))
		if err != nil {
			return false
		}
		b := m.build()
		if n, err := io.Copy(b, io.LimitReader(r, maxString)); err != nil && n == 0 {
			return false
		}
		return m.text(b.String())
	}
}

func deflate(open func(io.Writer) io.WriteCloser) builtinFunc {
	return func(m *vm, a args) any {
		b := m.build()
		w := open(b)
		m.feed(w, a.str(0))
		_ = w.Close()
		return m.text(b.String())
	}
}

var hashes = map[string]func() hash.Hash{"md5": md5.New, "sha1": sha1.New, "sha256": sha256.New, "sha512": sha512.New, "sha384": sha512.New384, "sha224": sha256.New224,
	"crc32b": func() hash.Hash { return crc32.NewIEEE() }}

func digest(name string) builtinFunc {
	return func(m *vm, a args) any { return m.sum(name, "", a.str(0), truth(a.any(1))) }
}

func (m *vm) sum(name, secret, s string, raw bool) any {
	f := hashes[lower(name)]
	if f == nil {
		return false
	}
	h := f()
	if secret != "" {
		h = hmac.New(f, []byte(secret))
	}
	m.feed(h, s)
	m.step(len(s) / 64)
	if raw {
		return string(h.Sum(nil))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// aesCrypt is openssl_encrypt and openssl_decrypt with the ciphers shell managers use.
func aesCrypt(decrypt bool) builtinFunc {
	return func(m *vm, a args) any {
		name, how := lower(a.str(1)), a.int(3, 0)
		size := 0
		for _, n := range []int{128, 192, 256} {
			if strings.HasPrefix(name, "aes-"+strconv.Itoa(n)) || name == "aes"+strconv.Itoa(n) {
				size = n / 8
			}
		}
		if size == 0 {
			return false
		}
		c, err := aes.NewCipher(fixed(a.str(2), size))
		if err != nil {
			return false
		}
		m.charge(len(a.str(0)) * 2)
		data, iv := []byte(a.str(0)), fixed(a.str(4), 16)
		if decrypt && how&1 == 0 {
			if data, err = decode64(string(data)); err != nil {
				return false
			}
		}
		ecb, ctr := strings.HasSuffix(name, "ecb"), strings.HasSuffix(name, "ctr")
		if !decrypt && !ctr && how&2 == 0 {
			n := 16 - len(data)%16
			data = append(data, bytes.Repeat([]byte{byte(n)}, n)...)
		}
		if !ctr && len(data)%16 != 0 || len(data) == 0 {
			return false
		}
		out := make([]byte, len(data))
		switch {
		case ctr:
			cipher.NewCTR(c, iv).XORKeyStream(out, data)
		case ecb:
			for i := 0; i < len(data); i += 16 {
				if decrypt {
					c.Decrypt(out[i:], data[i:])
				} else {
					c.Encrypt(out[i:], data[i:])
				}
			}
		case decrypt:
			cipher.NewCBCDecrypter(c, iv).CryptBlocks(out, data)
		default:
			cipher.NewCBCEncrypter(c, iv).CryptBlocks(out, data)
		}
		if decrypt && !ctr && how&2 == 0 {
			n := int(out[len(out)-1])
			if n == 0 || n > 16 || !bytes.Equal(out[len(out)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
				return false
			}
			out = out[:len(out)-n]
		}
		if !decrypt && how&1 == 0 {
			return m.text(base64.StdEncoding.EncodeToString(out))
		}
		return m.text(string(out))
	}
}

// fixed is the first n bytes of s, with zeros behind them if there are fewer.
func fixed(s string, n int) []byte {
	b := make([]byte, n)
	copy(b, s)
	return b
}

// decode64 is as forgiving as PHP: it skips what is not of the alphabet, and wants no padding.
func decode64(s string) ([]byte, error) {
	b := make([]byte, 0, len(s))
	for i := range len(s) {
		if c := s[i]; c < 0x80 && isName(c) && c != '_' || c == '+' || c == '/' {
			b = append(b, c)
		}
	}
	if len(b)%4 == 1 {
		b = b[:len(b)-1]
	}
	return base64.RawStdEncoding.DecodeString(string(b))
}

var codeFuncs = map[string]builtinFunc{
	"md5": digest("md5"), "sha1": digest("sha1"),
	"hash":       func(m *vm, a args) any { return m.sum(a.str(0), "", a.str(1), truth(a.any(2))) },
	"hash_hmac":  func(m *vm, a args) any { return m.sum(a.str(0), a.str(2), a.str(1), truth(a.any(3))) },
	"hash_algos": func(m *vm, _ args) any { return m.list(sorted(hashes)) },
	"md5_file": func(m *vm, a args) any {
		if b, ok := m.load(a.str(0)); ok {
			return m.sum("md5", "", string(b), false)
		}
		return false
	},
	"crc32": func(m *vm, a args) any { h := crc32.NewIEEE(); m.feed(h, a.str(0)); return int64(h.Sum32()) },
	"base64_encode": longer(func(t *budget.Text, s string) {
		for ; s != ""; s = s[min(len(s), 3072):] {
			_, _ = t.WriteString(base64.StdEncoding.EncodeToString([]byte(s[:min(len(s), 3072)])))
		}
	}),
	"base64_decode": text1(func(s string) string { b, _ := decode64(s); return string(b) }),
	"bin2hex":       pieces(func(s string) string { return hex.EncodeToString([]byte(s)) }),
	"hex2bin": func(m *vm, a args) any {
		m.charge(len(a.str(0)))
		b, err := hex.DecodeString(a.str(0))
		if err != nil {
			return false
		}
		return string(b)
	},
	"dechex": func(_ *vm, a args) any { return strconv.FormatUint(uint64(a.int(0, 0)), 16) },
	"decbin": func(_ *vm, a args) any { return strconv.FormatUint(uint64(a.int(0, 0)), 2) },
	"decoct": func(_ *vm, a args) any { return strconv.FormatUint(uint64(a.int(0, 0)), 8) },
	"hexdec": func(_ *vm, a args) any { n, _ := strconv.ParseInt(start(a.str(0)), 16, 64); return n },
	"octdec": func(_ *vm, a args) any { n, _ := strconv.ParseInt(start(a.str(0)), 8, 64); return n },
	"bindec": func(_ *vm, a args) any { n, _ := strconv.ParseInt(start(a.str(0)), 2, 64); return n },
	"base_convert": func(_ *vm, a args) any {
		from, to := a.int(1, 10), a.int(2, 10)
		if from < 2 || from > 36 || to < 2 || to > 36 {
			return false
		}
		n, _ := strconv.ParseUint(lower(a.str(0)), int(from), 64)
		return strconv.FormatUint(n, int(to))
	},
	"urlencode":    pieces(url.QueryEscape),
	"rawurlencode": pieces(func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }),
	"urldecode":    text1(httpx.Unescape), "rawurldecode": text1(percent),
	"gzinflate":       inflate(func(r io.Reader) (io.Reader, error) { return flate.NewReader(r), nil }),
	"gzuncompress":    inflate(func(r io.Reader) (io.Reader, error) { return zlib.NewReader(r) }),
	"gzdecode":        inflate(func(r io.Reader) (io.Reader, error) { return gzip.NewReader(r) }),
	"gzdeflate":       deflate(func(w io.Writer) io.WriteCloser { f, _ := flate.NewWriter(w, 6); return f }),
	"gzcompress":      deflate(func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) }),
	"gzencode":        deflate(func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) }),
	"openssl_encrypt": aesCrypt(false), "openssl_decrypt": aesCrypt(true),
	"openssl_random_pseudo_bytes": randomBytes, "random_bytes": randomBytes,
	"json_encode": func(m *vm, a args) any {
		b := m.build()
		m.json(b, a.any(0), a.int(1, 0), 0)
		return m.text(b.String())
	},
	"json_decode":     jsonDecode,
	"json_last_error": func(*vm, args) any { return int64(0) },
	"serialize": func(m *vm, a args) any {
		b := m.build()
		m.serialize(b, a.any(0), 0)
		return m.text(b.String())
	},
	"unserialize": func(m *vm, a args) any {
		u := &reader{m: m, s: a.str(0)}
		if v, ok := u.value(0); ok {
			return v
		}
		return false
	},
	"parse_url": func(_ *vm, a args) any {
		u, err := url.Parse(a.str(0))
		if err != nil {
			return false
		}
		out := &Array{}
		for _, p := range [][2]string{{"scheme", u.Scheme}, {"host", u.Hostname()}, {"port", u.Port()}, {"user", u.User.Username()}, {"path", u.Path}, {"query", u.RawQuery}, {"fragment", u.Fragment}} {
			if p[1] != "" {
				out.Set(p[0], p[1])
			}
		}
		return out
	},
	"parse_str": func(m *vm, a args) any { m.charge(len(a.str(0)) * 4); a.set(1, Query(a.str(0))); return nil },
	"http_build_query": func(m *vm, a args) any {
		b := m.build()
		a.arr(0).each(func(k, v any) bool {
			m.step(1)
			if b.Len() > 0 {
				_ = b.WriteByte('&')
			}
			for i, s := range []string{str(k), m.str(v)} {
				if i > 0 {
					_ = b.WriteByte('=')
				}
				for ; s != ""; s = s[min(len(s), 4096):] {
					_, _ = b.WriteString(url.QueryEscape(s[:min(len(s), 4096)]))
				}
			}
			return true
		})
		return m.text(b.String())
	},
	"pack": pack,
}

func randomBytes(m *vm, a args) any {
	b := make([]byte, max(0, min(a.int(0, 0), 1<<16)))
	_, _ = rand.Read(b)
	return m.text(string(b))
}

// pack knows the letters exploits use.
func pack(m *vm, a args) any {
	var b []byte
	f, i := a.str(0), 1
	for f != "" {
		m.step(1)
		c := f[0]
		n, count := span(f[1:], isDigit), 1
		if n > 0 {
			count, _ = strconv.Atoi(f[1 : 1+n])
		} else if strings.HasPrefix(f[1:], "*") {
			n, count = 1, -1
		}
		f = f[1+n:]
		switch c {
		case 'H', 'A', 'a':
			s := a.str(i)
			i++
			if c == 'H' {
				m.charge(len(s) / 2)
				h, _ := hex.DecodeString(s[:len(s)&^1])
				s = string(h)
				count = (count + 1) / 2
				if n > 0 && count == 0 {
					count = len(s)
				}
			} else if count < 0 {
				count = len(s)
			}
			pad := byte(0)
			if c == 'A' {
				pad = ' '
			}
			m.charge(min(count, maxString))
			for j := range min(count, maxString) {
				if j < len(s) {
					b = append(b, s[j])
				} else {
					b = append(b, pad)
				}
			}
		default:
			size, big := map[byte]int{'C': 1, 'c': 1, 'n': 2, 'v': 2, 'N': 4, 'V': 4, 'J': 8, 'P': 8, 'Q': 8, 'L': 4, 'S': 2}[c], c == 'n' || c == 'N' || c == 'J'
			if size == 0 {
				return false
			}
			for ; count != 0 && i < len(a); count-- {
				v := uint64(a.int(i, 0))
				for j := range size {
					if big {
						b = append(b, byte(v>>(8*(size-1-j))))
					} else {
						b = append(b, byte(v>>(8*j)))
					}
				}
				i++
			}
		}
	}
	return m.text(string(b))
}

// percent decodes %XX and leaves a + alone.
func percent(s string) string { return httpx.Unescape(strings.ReplaceAll(s, "+", "%2B")) }

// Query reads a query string or a form as PHP does: the names may have brackets, and make arrays.
func Query(s string) *Array {
	out := &Array{}
	for n, pair := range strings.Split(s, "&") {
		if n == 1000 {
			break
		}
		if k, v, _ := strings.Cut(pair, "="); k != "" {
			out.field(httpx.Unescape(k), httpx.Unescape(v))
		}
	}
	return out
}

// field files a value under a name such as a[b][].
func (a *Array) field(name string, v any) {
	first, rest, _ := strings.Cut(name, "[")
	first = strings.NewReplacer(".", "_", " ", "_").Replace(first)
	if first == "" {
		return
	}
	if !strings.Contains(rest, "]") {
		a.Set(first, v)
		return
	}
	at := a
	var k any = first
	for depth := 0; strings.Contains(rest, "]") && depth < 16; depth++ {
		var in *Array
		if k != nil {
			old, _ := at.get(k)
			in, _ = old.(*Array)
		}
		if in == nil {
			in = &Array{}
			if k == nil {
				at.push(in)
			} else {
				at.Set(k, in)
			}
		}
		at = in
		var sub string
		sub, rest, _ = strings.Cut(rest, "]")
		if k = sub; sub == "" {
			k = nil
		}
		rest = strings.TrimPrefix(rest, "[")
	}
	if k == nil {
		at.push(v)
	} else {
		at.Set(k, v)
	}
}

func sorter(less func(m *vm, a args, ki, vi, kj, vj any) int, keep bool) builtinFunc {
	return func(m *vm, a args) any {
		arr := a.arr(0)
		l := pairs(arr)
		m.charge(len(l) * 64)
		sort.SliceStable(l, func(i, j int) bool {
			m.step(1)
			return less(m, a, l[i].k, l[i].v, l[j].k, l[j].v) < 0
		})
		out := &Array{}
		for _, p := range l {
			if keep {
				out.Set(p.k, p.v)
			} else {
				out.push(p.v)
			}
		}
		a.set(0, out)
		return true
	}
}

func byValue(sign int) func(*vm, args, any, any, any, any) int {
	return func(m *vm, _ args, _, v, _, w any) int { c, _ := m.compare(v, w, 0); return c * sign }
}

func byKey(sign int) func(*vm, args, any, any, any, any) int {
	return func(m *vm, _ args, k, _, l, _ any) int { c, _ := m.compare(k, l, 0); return c * sign }
}

func bySay(m *vm, a args, _, v, _, w any) int { return int(integer(m.apply(a.any(1), v, w))) }

type pair struct{ k, v any }

func pairs(a *Array) (l []pair) {
	a.each(func(k, v any) bool { l = append(l, pair{k, v}); return true })
	return l
}

func values(l []any) (p []pair) {
	for _, v := range l {
		p = append(p, pair{v: plain(v)})
	}
	return p
}

// ends takes from, or adds to, one end of an array, whose numbers begin anew after that. Names stay.
func ends(f func(a args, l []pair) (rest []pair, out any)) builtinFunc {
	return func(m *vm, a args) any {
		arr := a.arr(0)
		l := pairs(arr)
		m.step(len(l) / 4)
		m.charge(len(l) * 8)
		rest, out := f(a, l)
		b := &Array{}
		for _, p := range rest {
			if s, ok := p.k.(string); ok {
				b.Set(s, share(p.v))
			} else {
				b.push(share(p.v))
			}
		}
		if arr.shared { // the old one stays
			m.charge(len(l) * 64)
		}
		a.set(0, b)
		return out
	}
}

func take(l []pair, i int) ([]pair, any) {
	if len(l) == 0 {
		return nil, nil
	}
	if i < 0 {
		return l[:len(l)-1], l[len(l)-1].v
	}
	return l[1:], l[0].v
}

func cursor(move func(a *Array, i int) int, wantKey bool) builtinFunc {
	return func(m *vm, a args) any {
		arr := a.arr(0)
		l := pairs(arr)
		m.step(len(l) / 8)
		arr.cursor = move(arr, arr.cursor)
		switch in := arr.cursor >= 0 && arr.cursor < len(l); {
		case wantKey && in:
			return l[arr.cursor].k
		case wantKey:
			return nil
		case in:
			return l[arr.cursor].v
		}
		return false
	}
}

func is(f func(any) bool) builtinFunc { return func(_ *vm, a args) any { return f(a.any(0)) } }

func filter(keep func(m *vm, a args, k, v any) bool) builtinFunc {
	return func(m *vm, a args) any {
		out := &Array{}
		a.arr(0).each(func(k, v any) bool {
			m.step(1)
			if keep(m, a, k, v) {
				out.Set(k, share(v))
				m.charge(64)
			}
			return true
		})
		return out
	}
}

func (m *vm) has(l *Array, v any) (found bool) {
	s := str(v)
	l.each(func(_, w any) bool { m.step(1); m.over(min(len(s), size(w))); found = s == str(w); return !found })
	return found
}

var arrayFuncs = map[string]builtinFunc{
	"count": func(m *vm, a args) any {
		if v, ok := a.any(0).(*Array); ok {
			return int64(v.len())
		}
		m.throw("TypeError", "count(): Argument #1 ($value) must be of type Countable|array, "+lower(typeName(a.any(0)))+" given")
		return nil
	},
	"in_array": func(m *vm, a args) any {
		found := false
		a.arr(1).each(func(_, v any) bool {
			m.step(1)
			if found = m.equal(a.any(0), v); truth(a.any(2)) {
				found = m.same(a.any(0), v, 0)
			}
			return !found
		})
		return found
	},
	"array_search": func(m *vm, a args) (at any) {
		at = false
		a.arr(1).each(func(k, v any) bool {
			m.step(1)
			if m.equal(a.any(0), v) {
				at = k
			}
			return at == false
		})
		return at
	},
	"array_key_exists": func(_ *vm, a args) any { _, ok := a.arr(1).get(a.any(0)); return ok },
	"array_keys": func(m *vm, a args) any {
		out := &Array{}
		a.arr(0).each(func(k, _ any) bool { m.step(1); m.charge(48); out.push(k); return true })
		return out
	},
	"array_values": func(m *vm, a args) any {
		m.charge(a.arr(0).len() * 48)
		out := &Array{}
		for _, v := range a.arr(0).values() {
			out.push(share(v))
		}
		return out
	},
	"array_merge": func(m *vm, a args) any {
		out := &Array{}
		for i := range a {
			m.dup(a.arr(i)).each(func(k, v any) bool {
				if _, ok := k.(string); ok {
					out.Set(k, v)
				} else {
					out.push(v)
				}
				return true
			})
		}
		return out
	},
	"array_combine": func(m *vm, a args) any {
		out, v := &Array{}, a.arr(1).values()
		for i, k := range a.arr(0).values() {
			m.charge(64)
			if i < len(v) {
				out.Set(k, v[i])
			}
		}
		return out
	},
	"array_flip": func(m *vm, a args) any {
		out := &Array{}
		a.arr(0).each(func(k, v any) bool { m.charge(64); out.Set(v, k); return true })
		return out
	},
	"array_reverse": func(m *vm, a args) any {
		l := a.arr(0).values()
		m.charge(len(l) * 48)
		slices.Reverse(l)
		out := &Array{}
		for _, v := range l {
			out.push(share(v))
		}
		return out
	},
	"array_unique": func(m *vm, a args) any {
		seen, out := map[string]bool{}, &Array{}
		a.arr(0).each(func(k, v any) bool {
			m.charge(64)
			if s := m.str(v); !seen[s] {
				seen[s] = true
				out.Set(k, share(v))
			}
			return true
		})
		return out
	},
	"array_slice": func(m *vm, a args) any {
		l := a.arr(0).values()
		at := cut(strings.Repeat("x", len(l)), a.int(1, 0), a, 2)
		from := a.int(1, 0)
		if from < 0 {
			from = max(0, from+int64(len(l)))
		}
		from = min(from, int64(len(l)))
		m.charge(len(at) * 48)
		out := &Array{}
		for _, v := range l[from : from+int64(len(at))] {
			out.push(share(v))
		}
		return out
	},
	"array_map": func(m *vm, a args) any {
		out := &Array{}
		var more [][]any
		for i := 2; i < len(a); i++ {
			more = append(more, a.arr(i).values())
		}
		n := 0
		a.arr(1).each(func(k, v any) bool {
			l := []any{v}
			for _, x := range more {
				if n < len(x) {
					l = append(l, x[n])
				} else {
					l = append(l, nil)
				}
			}
			n++
			m.charge(64)
			out.Set(k, share(m.apply(a.any(0), l...)))
			return true
		})
		return out
	},
	"array_filter": filter(func(m *vm, a args, k, v any) bool {
		switch {
		case len(a) < 2 || a.any(1) == nil:
			return truth(v)
		case a.int(2, 0) == 2:
			return truth(m.apply(a.any(1), k))
		case a.int(2, 0) == 1:
			return truth(m.apply(a.any(1), v, k))
		}
		return truth(m.apply(a.any(1), v))
	}),
	"array_diff":      filter(func(m *vm, a args, _, v any) bool { return !m.has(a.arr(1), v) }),
	"array_intersect": filter(func(m *vm, a args, _, v any) bool { return m.has(a.arr(1), v) }),
	"array_diff_key":  filter(func(_ *vm, a args, k, _ any) bool { _, ok := a.arr(1).get(k); return !ok }),
	"array_reduce": func(m *vm, a args) any {
		acc := a.any(2)
		a.arr(0).each(func(_, v any) bool { acc = m.apply(a.any(1), acc, v); return true })
		return acc
	},
	"array_walk": func(m *vm, a args) any {
		a.arr(0).each(func(k, v any) bool {
			if len(a) > 2 {
				m.apply(a.any(1), v, k, a.any(2))
			} else {
				m.apply(a.any(1), v, k)
			}
			return true
		})
		return true
	},
	"array_sum": func(m *vm, a args) any {
		var sum any = int64(0)
		a.arr(0).each(func(_, v any) bool { m.step(1); sum = m.binary("+", sum, num(v)); return true })
		return sum
	},
	"array_fill": func(m *vm, a args) any {
		n := a.int(1, 0)
		if n > maxSteps/4 {
			panic(fatal{"Allowed memory size of 134217728 bytes exhausted"})
		}
		out := &Array{}
		m.charge(int(max(0, n)) * 64)
		for i := range max(0, n) {
			out.Set(a.int(0, 0)+i, share(a.any(2)))
		}
		return out
	},
	"array_chunk": func(m *vm, a args) any {
		out, n := &Array{}, int(max(1, min(a.int(1, 1), maxSteps)))
		for l := a.arr(0).values(); len(l) > 0; l = l[min(n, len(l)):] {
			m.charge(128 + 48*min(n, len(l)))
			out.push(NewArray(l[:min(n, len(l))]...))
		}
		return out
	},
	"array_column": func(m *vm, a args) any {
		out := &Array{}
		a.arr(0).each(func(_, v any) bool {
			if r, ok := v.(*Array); ok {
				if x, ok := r.get(a.any(1)); ok {
					m.charge(64)
					out.push(share(x))
				}
			}
			return true
		})
		return out
	},
	"array_rand": func(m *vm, a args) any {
		l := pairs(a.arr(0))
		if len(l) == 0 {
			m.throw("ValueError", "array_rand(): Argument #1 ($array) cannot be empty")
		}
		return l[m.rand(int64(len(l)))].k
	},
	"array_push": ends(func(a args, l []pair) ([]pair, any) {
		l = append(l, values(a[min(1, len(a)):])...)
		return l, int64(len(l))
	}),
	"array_unshift": ends(func(a args, l []pair) ([]pair, any) {
		l = append(values(a[min(1, len(a)):]), l...)
		return l, int64(len(l))
	}),
	"array_pop":   ends(func(_ args, l []pair) ([]pair, any) { return take(l, -1) }),
	"array_shift": ends(func(_ args, l []pair) ([]pair, any) { return take(l, 0) }),
	"sort":        sorter(byValue(1), false), "rsort": sorter(byValue(-1), false), "asort": sorter(byValue(1), true), "arsort": sorter(byValue(-1), true), "natsort": sorter(byValue(1), true), "natcasesort": sorter(byValue(1), true),
	"ksort": sorter(byKey(1), true), "krsort": sorter(byKey(-1), true), "usort": sorter(bySay, false), "uasort": sorter(bySay, true),
	"uksort":  sorter(func(m *vm, a args, k, _, l, _ any) int { return int(integer(m.apply(a.any(1), k, l))) }, true),
	"shuffle": sorter(func(m *vm, _ args, _, _, _, _ any) int { return int(m.rand(2)) - 1 }, false),
	"range": func(m *vm, a args) any {
		out := &Array{}
		s, t := a.str(0), a.str(1)
		letters := len(s) == 1 && len(t) == 1 && !isDigit(s[0]) && !isDigit(t[0])
		from, to, by := a.int(0, 0), a.int(1, 0), max(a.int(2, 1), -a.int(2, 1), 1)
		if letters {
			from, to = int64(s[0]), int64(t[0])
		}
		if from > to {
			by = -by
		}
		for i := from; by > 0 && i <= to || by < 0 && i >= to; i += by {
			m.step(1)
			m.charge(64)
			if letters {
				out.push(string([]byte{byte(i)}))
			} else {
				out.push(i)
			}
		}
		return out
	},
	"min": extreme(-1), "max": extreme(1),
	"reset": cursor(func(*Array, int) int { return 0 }, false), "end": cursor(func(a *Array, _ int) int { return a.len() - 1 }, false),
	"next": cursor(func(a *Array, i int) int { return min(i+1, a.len()) }, false), "prev": cursor(func(_ *Array, i int) int { return max(i-1, -1) }, false),
	"current": cursor(func(_ *Array, i int) int { return i }, false), "key": cursor(func(_ *Array, i int) int { return i }, true),

	"is_array": is(func(v any) bool { _, ok := v.(*Array); return ok }), "is_string": is(func(v any) bool { _, ok := v.(string); return ok }),
	"is_int": is(func(v any) bool { _, ok := v.(int64); return ok }), "is_float": is(func(v any) bool { _, ok := v.(float64); return ok }),
	"is_bool": is(func(v any) bool { _, ok := v.(bool); return ok }), "is_null": is(func(v any) bool { return v == nil }),
	"is_object": is(func(v any) bool { return typeName(v) == "object" }), "is_resource": is(func(v any) bool { return typeName(v) == "resource" }),
	"is_scalar": is(func(v any) bool { return strings.Contains("boolean integer double string", typeName(v)) }),
	"is_numeric": is(func(v any) bool {
		if s, ok := v.(string); ok {
			_, whole := numeric(s)
			return whole
		}
		return typeName(v) == "integer" || typeName(v) == "double"
	}),
	"gettype":  func(_ *vm, a args) any { return typeName(a.any(0)) },
	"settype":  func(m *vm, a args) any { a.set(0, m.cast(casts[lower(a.str(1))], a.any(0))); return true },
	"intval":   func(_ *vm, a args) any { return a.int(0, 0) },
	"floatval": func(_ *vm, a args) any { return float(a.any(0)) }, "strval": func(m *vm, a args) any { return m.str(a.any(0)) }, "boolval": func(_ *vm, a args) any { return truth(a.any(0)) },
	"abs": func(_ *vm, a args) any {
		if n, ok := num(a.any(0)).(int64); ok {
			return max(n, -n)
		}
		return math.Abs(float(a.any(0)))
	},
	"floor": func(_ *vm, a args) any { return math.Floor(float(a.any(0))) }, "ceil": func(_ *vm, a args) any { return math.Ceil(float(a.any(0))) },
	"round": func(_ *vm, a args) any { return rounded(float(a.any(0)), int(max(-20, min(a.int(1, 0), 20)))) },
	"sqrt":  func(_ *vm, a args) any { return math.Sqrt(float(a.any(0))) }, "pi": func(*vm, args) any { return math.Pi },
	"pow": func(m *vm, a args) any { return arithmetic(m, "**", num(a.any(0)), num(a.any(1))) },
	"log": func(_ *vm, a args) any { return math.Log(float(a.any(0))) },
	"intdiv": func(m *vm, a args) any {
		if a.int(1, 0) == 0 {
			m.throw("DivisionByZeroError", "Division by zero")
		}
		return a.int(0, 0) / a.int(1, 1)
	},
	"rand": func(m *vm, a args) any {
		lo, hi := a.int(0, 0), a.int(1, math.MaxInt32)
		if hi < lo || hi-lo < 0 {
			return lo
		}
		return lo + m.rand(max(1, hi-lo+1))
	},
	"mt_srand": seedRandom, "srand": seedRandom, "mt_getrandmax": func(*vm, args) any { return int64(math.MaxInt32) }, "getrandmax": func(*vm, args) any { return int64(math.MaxInt32) },
}

func rounded(v float64, places int) float64 {
	p := math.Pow10(places)
	if r := math.Round(v*p) / p; !math.IsNaN(r) && !math.IsInf(r, 0) {
		return r
	}
	return v
}

func seedRandom(m *vm, a args) any { m.random = uint64(a.int(0, m.Now().Unix())); return nil }

func (m *vm) rand(n int64) int64 {
	m.random = m.random*6364136223846793005 + 1442695040888963407
	return int64(m.random>>1) % n
}

func plains(a args) []any {
	l := make([]any, len(a))
	for i := range a {
		l[i] = plain(a[i])
	}
	return l
}

func extreme(sign int) builtinFunc {
	return func(m *vm, a args) any {
		l := plains(a)
		if v, ok := a.any(0).(*Array); ok && len(a) == 1 {
			l = v.values()
		}
		if len(l) == 0 {
			m.throw("ValueError", "Argument #1 ($value) must contain at least one element")
		}
		best := l[0]
		for _, v := range l[1:] {
			m.step(1)
			if c, _ := m.compare(v, best, 0); c*sign > 0 {
				best = v
			}
		}
		return best
	}
}

func sorted[V any](m map[string]V) []string {
	l := make([]string, 0, len(m))
	for k := range m {
		l = append(l, k)
	}
	sort.Strings(l)
	return l
}

// dates are the letters of date(), as Go writes them.
var dates = map[byte]string{'d': "02", 'D': "Mon", 'j': "2", 'l': "Monday", 'm': "01", 'M': "Jan", 'n': "1", 'F': "January", 'Y': "2006", 'y': "06", 'a': "pm", 'A': "PM", 'g': "3", 'h': "03", 'H': "15", 'i': "04", 's': "05", 'e': "MST", 'T': "MST", 'P': "-07:00", 'O': "-0700", 'c': time.RFC3339, 'r': time.RFC1123Z}

func date(m *vm, a args) any {
	t := m.Now().UTC()
	if len(a) > 1 {
		t = time.Unix(a.int(1, 0), 0).UTC()
	}
	b := m.build() // a letter may stand for a whole date
	f := a.str(0)
	for i := 0; i < len(f); i++ {
		switch g := dates[f[i]]; {
		case f[i] == '\\' && i+1 < len(f):
			i++
			_ = b.WriteByte(f[i])
		case f[i] == 'U':
			_, _ = b.WriteString(strconv.FormatInt(t.Unix(), 10))
		case f[i] == 'G':
			_, _ = b.WriteString(strconv.Itoa(t.Hour()))
		case f[i] == 'N' || f[i] == 'w':
			_, _ = b.WriteString(strconv.Itoa(int(t.Weekday())))
		case g != "":
			_, _ = b.WriteString(t.Format(g))
		default:
			_ = b.WriteByte(f[i])
		}
	}
	return m.text(b.String())
}
