package mysql

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"

	"github.com/the-it-dept/honeypot/internal/services/data/sqldb"
)

func floating(w [8]byte, size uint64) sqldb.Value {
	f := math.Float64frombits(binary.LittleEndian.Uint64(w[:]))
	if size == 4 {
		f = float64(math.Float32frombits(binary.LittleEndian.Uint32(w[:])))
	}
	return sqldb.Value{S: strconv.FormatFloat(f, 'g', -1, 64), T: sqldb.Float}
}

func whole(w [8]byte, size uint64, unsigned bool) sqldb.Value {
	v := binary.LittleEndian.Uint64(w[:])
	if unsigned {
		return sqldb.Value{S: strconv.FormatUint(v, 10), T: sqldb.Int}
	}
	shift := 64 - 8*size
	return sqldb.Value{S: strconv.FormatInt(int64(v<<shift)>>shift, 10), T: sqldb.Int}
}

func date(b []byte) sqldb.Value {
	if len(b) < 4 {
		return sqldb.Value{S: "0000-00-00", T: sqldb.Time}
	}
	s := fmt.Sprintf("%04d-%02d-%02d", binary.LittleEndian.Uint16(b), b[2], b[3])
	if len(b) >= 7 {
		s += fmt.Sprintf(" %02d:%02d:%02d", b[4], b[5], b[6])
	}
	return sqldb.Value{S: s, T: sqldb.Time}
}
