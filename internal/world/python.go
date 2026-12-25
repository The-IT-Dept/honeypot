package world

import (
	"maps"
	"slices"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/py/lib"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// dynload are the modules of Python that are not Python, by size, as the package has them.
var dynload = map[string]int64{
	"_asyncio": 82184, "_bz2": 32112, "_codecs_cn": 154184, "_codecs_hk": 162408, "_codecs_iso2022": 39528, "_codecs_jp": 277064, "_codecs_kr": 141896, "_codecs_tw": 117320, "_contextvars": 14560,
	"_crypt": 14744, "_ctypes": 137968, "_ctypes_test": 31352, "_curses": 128584, "_curses_panel": 24168, "_dbm": 23880, "_decimal": 372904, "_hashlib": 64368, "_json": 48952,
	"_lsprof": 32032, "_lzma": 49256, "_multibytecodec": 54664, "_multiprocessing": 24280, "_posixshmem": 15080, "_queue": 23816, "_sqlite3": 144792, "_ssl": 225520, "_testbuffer": 54216,
	"_testcapi": 356136, "_testclinic": 68936, "_testimportmultiple": 14664, "_testinternalcapi": 37128, "_testmultiphase": 35752, "_testsinglephase": 15456, "_xxinterpchannels": 36360, "_xxsubinterpreters": 23672, "_xxtestfuzz": 23144,
	"_zoneinfo": 53352, "audioop": 64896, "mmap": 32600, "ossaudiodev": 33576, "readline": 40640, "resource": 19432, "termios": 35520, "xxlimited": 15200, "xxlimited_35": 15104,
	"xxsubtype": 16056,
}

// python lays out the library of Python and the packages that Ubuntu has of it, whose real files the interpreter has.
func (b *builder) python() {
	at := InstalledOTA(b.m).Add(-40 * time.Hour)
	file := func(p string, size int64, gen func(time.Time) []byte) {
		b.t.Add(p, &vfs.Node{Mode: 0o644, MTime: at, Size: size, Gen: gen})
	}
	lib.Each(func(name, p string, size int64) {
		if size == 0 {
			b.t.File(p, 0o644, at, "")
			return
		}
		file(p, size, func(time.Time) []byte { s, _ := lib.File(name); return []byte(s) })
	})
	const dist = "/usr/lib/python3/dist-packages/"
	b.t.File(dist+"pynvml.py", 0o644, at, "__version__ = \"13.580.82\"\n")
	b.t.File(dist+"nvidia_ml_py-13.580.82.dist-info/METADATA", 0o644, at, "Metadata-Version: 2.1\nName: nvidia-ml-py\nVersion: 13.580.82\nSummary: Python Bindings for the NVIDIA Management Library\nLicense: BSD\n")
	b.t.File(dist+"cryptography/__init__.py", 0o644, at, "__version__ = \"41.0.7\"\n")
	b.t.File(dist+"cryptography-41.0.7.dist-info/METADATA", 0o644, at, "Metadata-Version: 2.1\nName: cryptography\nVersion: 41.0.7\nSummary: cryptography is a package which provides cryptographic recipes and primitives to Python developers.\nLicense: Apache-2.0 OR BSD-3-Clause\n")
	for _, name := range slices.Sorted(maps.Keys(dynload)) {
		full := name + ".cpython-312-x86_64-linux-gnu.so"
		b.t.Add("/usr/lib/python3.12/lib-dynload/"+full, &vfs.Node{Mode: 0o644, MTime: at, Size: dynload[name], Data: ELF(b.m.Seed, full, dynload[name])})
	}
}
