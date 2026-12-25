package unix

import (
	"errors"
	"strconv"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// errnos are Linux's numbers: this may run on something else.
var errnos = map[syscall.Errno]int64{
	syscall.EPERM: 1, syscall.ENOENT: 2, syscall.ESRCH: 3, syscall.EINTR: 4, syscall.EIO: 5, syscall.ENXIO: 6, syscall.E2BIG: 7, syscall.ENOEXEC: 8, syscall.EBADF: 9, syscall.ECHILD: 10, syscall.EAGAIN: 11,
	syscall.ENOMEM: 12, syscall.EACCES: 13, syscall.EFAULT: 14, syscall.EBUSY: 16, syscall.EEXIST: 17, syscall.EXDEV: 18, syscall.ENODEV: 19, syscall.ENOTDIR: 20, syscall.EISDIR: 21, syscall.EINVAL: 22, syscall.ENFILE: 23,
	syscall.EMFILE: 24, syscall.ENOTTY: 25, syscall.ETXTBSY: 26, syscall.EFBIG: 27, syscall.ENOSPC: 28, syscall.ESPIPE: 29, syscall.EROFS: 30, syscall.EMLINK: 31, syscall.EPIPE: 32, syscall.ENAMETOOLONG: 36, syscall.ENOTEMPTY: 39,
	syscall.ELOOP: 40, syscall.ENOTSOCK: 88, syscall.EDESTADDRREQ: 89, syscall.EMSGSIZE: 90, syscall.EPROTONOSUPPORT: 93, syscall.EOPNOTSUPP: 95, syscall.EAFNOSUPPORT: 97, syscall.EADDRINUSE: 98, syscall.EADDRNOTAVAIL: 99,
	syscall.ENETUNREACH: 101, syscall.ECONNABORTED: 103, syscall.ECONNRESET: 104, syscall.EISCONN: 106, syscall.ENOTCONN: 107, syscall.ETIMEDOUT: 110, syscall.ECONNREFUSED: 111, syscall.EHOSTUNREACH: 113, syscall.EALREADY: 114, syscall.EINPROGRESS: 115,
	syscall.ENOSYS: 38,
}

// errTexts are what strerror says.
var errTexts = map[int64]string{
	0: "Success", 1: "Operation not permitted", 2: "No such file or directory", 3: "No such process", 4: "Interrupted system call", 5: "Input/output error", 6: "No such device or address", 7: "Argument list too long",
	8: "Exec format error", 9: "Bad file descriptor", 10: "No child processes", 11: "Resource temporarily unavailable", 12: "Cannot allocate memory", 13: "Permission denied", 14: "Bad address", 15: "Block device required", 16: "Device or resource busy",
	17: "File exists", 18: "Invalid cross-device link", 19: "No such device", 20: "Not a directory", 21: "Is a directory", 22: "Invalid argument", 23: "Too many open files in system", 24: "Too many open files", 25: "Inappropriate ioctl for device",
	26: "Text file busy", 27: "File too large", 28: "No space left on device", 29: "Illegal seek", 30: "Read-only file system", 31: "Too many links", 32: "Broken pipe", 33: "Numerical argument out of domain", 34: "Numerical result out of range",
	35: "Resource deadlock avoided", 36: "File name too long", 37: "No locks available", 38: "Function not implemented", 39: "Directory not empty", 40: "Too many levels of symbolic links", 61: "No data available", 71: "Protocol error", 75: "Value too large for defined data type", 84: "Invalid or incomplete multibyte or wide character", 88: "Socket operation on non-socket", 89: "Destination address required", 90: "Message too long",
	91: "Protocol wrong type for socket", 92: "Protocol not available", 93: "Protocol not supported", 95: "Operation not supported", 97: "Address family not supported by protocol", 98: "Address already in use", 99: "Cannot assign requested address",
	100: "Network is down", 101: "Network is unreachable", 103: "Software caused connection abort", 104: "Connection reset by peer", 105: "No buffer space available", 106: "Transport endpoint is already connected", 107: "Transport endpoint is not connected",
	108: "Cannot send after transport endpoint shutdown", 110: "Connection timed out", 111: "Connection refused", 112: "Host is down", 113: "No route to host", 114: "Operation already in progress", 115: "Operation now in progress",
}

// Strerror is strerror(3).
func Strerror(n int64) string {
	if s, ok := errTexts[n]; ok {
		return s
	}
	return "Unknown error " + strconv.FormatInt(n, 10)
}

// Number is what errno is for an error.
func Number(err error) int64 {
	var e syscall.Errno
	if errors.As(err, &e) {
		if n, ok := errnos[e]; ok {
			return n
		}
		if vfs.Errno(e) == "Device or resource busy" {
			return 16
		}
	}
	return 5
}

// SignalTexts are what strsignal says.
var SignalTexts = map[int64]string{
	1: "Hangup", 2: "Interrupt", 3: "Quit", 4: "Illegal instruction", 5: "Trace/breakpoint trap", 6: "Aborted", 7: "Bus error", 8: "Floating point exception", 9: "Killed", 10: "User defined signal 1", 11: "Segmentation fault", 12: "User defined signal 2", 13: "Broken pipe", 14: "Alarm clock", 15: "Terminated", 16: "Stack fault", 17: "Child exited", 18: "Continued", 19: "Stopped (signal)", 20: "Stopped", 21: "Stopped (tty input)", 22: "Stopped (tty output)", 23: "Urgent I/O condition", 24: "CPU time limit exceeded", 25: "File size limit exceeded", 26: "Virtual timer expired", 27: "Profiling timer expired", 28: "Window changed", 29: "I/O possible", 30: "Power failure", 31: "Bad system call",
}
