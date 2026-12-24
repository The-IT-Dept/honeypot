package adb

import "io/fs"

// fileMode is the permissions in a mode that a client sent.
func fileMode(m uint64) fs.FileMode { return fs.FileMode(m & 0o777) }

// unixMode is st_mode.
func unixMode(m fs.FileMode) uint32 {
	switch u := uint32(m.Perm()); {
	case m.IsDir():
		return u | 0o040000
	case m&fs.ModeSymlink != 0:
		return u | 0o120000
	case m&fs.ModeCharDevice != 0:
		return u | 0o020000
	default:
		return u | 0o100000
	}
}
