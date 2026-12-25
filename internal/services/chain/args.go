package chain

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"

	"github.com/the-it-dept/honeypot/internal/coin"
)

// trouble is an error with its number.
type trouble struct {
	code int
	text string
	data any
}

func (t *trouble) Error() string { return t.text }

func fault(s string) *trouble { return &trouble{code: -32000, text: s} }
func wrong(s string) *trouble { return &trouble{code: -32602, text: s} }

const (
	latest   = -1 - iota // instead of a number
	pending              // the next block
	earliest             // the first
	safe
	finalized
)

var tags = map[string]int64{"latest": latest, "pending": pending, "earliest": earliest, "safe": safe, "finalized": finalized}

// place is a block by its number or its hash.
type place struct {
	n    int64
	hash *hash
}

// goType is how geth's decoder calls the types that it cannot fill.
var goType = map[byte]string{'a': "common.Address", 'h': "common.Hash", 'q': "hexutil.Uint64", 'd': "hexutil.Bytes", 't': "bool", 's': "string", 'o': "ethapi.TransactionArgs", 'n': "int"}

// hexText reads hexadecimal as geth's types do, with its words for what is wrong.
func hexText(s string, kind byte) ([]byte, error) {
	in := func(what string) error {
		return fmt.Errorf("json: cannot unmarshal %s into Go value of type %s", what, goType[kind])
	}
	h, ok := strings.CutPrefix(s, "0x")
	if !ok {
		h, ok = strings.CutPrefix(s, "0X")
	}
	want := map[byte]int{'a': 40, 'h': 64}[kind]
	switch {
	case s == "" && want == 0:
		return nil, nil
	case s == "":
		return nil, in("empty hex string")
	case !ok:
		return nil, in("hex string without 0x prefix")
	case len(h)%2 != 0:
		return nil, in("hex string of odd length")
	case want != 0 && len(h) != want:
		return nil, fmt.Errorf("hex string has length %d, want %d for %s", len(h), want, goType[kind])
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return nil, in("invalid hex string")
	}
	return b, nil
}

// hexNumber reads a quantity. It has no zeros in front, as a data string has.
func hexNumber(s string) (*big.Int, error) {
	h, ok := strings.CutPrefix(s, "0x")
	switch {
	case s == "":
		return nil, fmt.Errorf("empty hex string")
	case !ok:
		return nil, fmt.Errorf("hex string without 0x prefix")
	case h == "":
		return nil, fmt.Errorf("hex string \"0x\"")
	case len(h) > 1 && h[0] == '0':
		return nil, fmt.Errorf("hex number with leading zero digits")
	case len(h) > 64:
		return nil, fmt.Errorf("hex number > 256 bits")
	}
	n, ok := new(big.Int).SetString(h, 16)
	if !ok || n.Sign() < 0 || strings.ContainsAny(h, "+-_") {
		return nil, fmt.Errorf("invalid hex string")
	}
	return n, nil
}

func blockNumber(s string) (int64, error) {
	if n, ok := tags[s]; ok {
		return n, nil
	}
	n, err := hexNumber(s)
	if err != nil {
		return 0, err
	}
	if !n.IsInt64() {
		return 0, fmt.Errorf("block number larger than int64")
	}
	return n.Int64(), nil
}

// read fills one argument.
func readArg(kind byte, raw json.RawMessage) (any, error) {
	var s string
	text := json.Unmarshal(raw, &s) == nil
	other := func() error {
		return fmt.Errorf("json: cannot unmarshal non-string into Go value of type %s", goType[kind])
	}
	switch kind {
	case 'a', 'h', 'd':
		if !text {
			return nil, other()
		}
		b, err := hexText(s, kind)
		switch {
		case err != nil:
			return nil, err
		case kind == 'a':
			return coin.Address(b), nil
		case kind == 'h':
			return hash(b), nil
		}
		return b, nil
	case 'q':
		if !text {
			return nil, other()
		}
		n, err := hexNumber(s)
		if err != nil {
			return nil, fmt.Errorf("json: cannot unmarshal %w into Go value of type hexutil.Uint64", err)
		}
		return n, nil
	case 'b', 'B':
		if !text {
			var o struct {
				BlockNumber *string `json:"blockNumber"`
				BlockHash   *string `json:"blockHash"`
			}
			if kind == 'B' && json.Unmarshal(raw, &o) == nil {
				switch {
				case o.BlockNumber != nil && o.BlockHash != nil:
					return nil, fmt.Errorf("cannot specify both BlockHash and BlockNumber, choose one or the other")
				case o.BlockHash != nil:
					b, err := hexText(*o.BlockHash, 'h')
					if err != nil {
						return nil, err
					}
					h := hash(b)
					return place{hash: &h}, nil
				case o.BlockNumber != nil:
					n, err := blockNumber(*o.BlockNumber)
					return place{n: n}, err
				}
				return nil, fmt.Errorf("must specify either BlockHash or BlockNumber")
			}
			s = strings.TrimSpace(string(raw)) // a bare number
		}
		if kind == 'B' && len(s) == 66 {
			b, err := hexText(s, 'h')
			if err != nil {
				return nil, err
			}
			h := hash(b)
			return place{hash: &h}, nil
		}
		n, err := blockNumber(s)
		return place{n: n}, err
	case 't':
		var b bool
		if json.Unmarshal(raw, &b) != nil {
			return nil, fmt.Errorf("json: cannot unmarshal %s into Go value of type bool", jsonKind(raw))
		}
		return b, nil
	case 's':
		if !text {
			return nil, fmt.Errorf("json: cannot unmarshal %s into Go value of type string", jsonKind(raw))
		}
		return s, nil
	case 'o':
		return readCall(raw)
	case 'f':
		return readCriteria(raw)
	}
	return raw, nil
}

func jsonKind(raw json.RawMessage) string {
	switch b := bytes.TrimSpace(raw); {
	case len(b) == 0:
		return "nothing"
	case b[0] == '"':
		return "string"
	case b[0] == '{':
		return "object"
	case b[0] == '[':
		return "array"
	case b[0] == 't' || b[0] == 'f':
		return "bool"
	}
	return "number"
}

// message is a call or a transaction before it is signed.
type message struct {
	From, To             *coin.Address
	Gas, Nonce           *big.Int
	GasPrice, Tip, Fee   *big.Int
	Value, Chain         *big.Int
	Data                 []byte
	Blobs, Authorization bool
}

func readCall(raw json.RawMessage) (*message, error) {
	var o map[string]json.RawMessage
	if json.Unmarshal(raw, &o) != nil {
		return nil, fmt.Errorf("json: cannot unmarshal %s into Go value of type ethapi.TransactionArgs", jsonKind(raw))
	}
	m := &message{}
	in := func(k string, err error) error {
		if s, ok := strings.CutPrefix(err.Error(), "json: cannot unmarshal "); ok {
			what, of, _ := strings.Cut(s, " into Go value of type ")
			return fmt.Errorf("json: cannot unmarshal %s into Go struct field TransactionArgs.%s of type %s", what, k, of)
		}
		return err
	}
	for k, to := range map[string]**coin.Address{"from": &m.From, "to": &m.To} {
		if v := o[k]; v != nil && string(v) != "null" && string(v) != `""` {
			x, err := readArg('a', v)
			if err != nil {
				return nil, in(k, err)
			}
			a, _ := x.(coin.Address)
			*to = &a
		}
	}
	for k, to := range map[string]**big.Int{"gas": &m.Gas, "nonce": &m.Nonce, "gasPrice": &m.GasPrice, "maxPriorityFeePerGas": &m.Tip, "maxFeePerGas": &m.Fee, "value": &m.Value, "chainId": &m.Chain} {
		if v := o[k]; v != nil && string(v) != "null" {
			x, err := readArg('q', v)
			if err != nil {
				return nil, in(k, err)
			}
			*to, _ = x.(*big.Int)
			if (k == "gas" || k == "nonce") && (*to).BitLen() > 64 {
				return nil, in(k, fmt.Errorf("json: cannot unmarshal hex number > 64 bits into Go value of type hexutil.Uint64"))
			}
		}
	}
	for _, k := range []string{"data", "input"} { // the second wins
		if v := o[k]; v != nil && string(v) != "null" {
			x, err := readArg('d', v)
			if err != nil {
				return nil, in(k, err)
			}
			d, _ := x.([]byte)
			if k == "input" && m.Data != nil && !bytes.Equal(m.Data, d) {
				return nil, fmt.Errorf(`both "data" and "input" are set and not equal. Please use "input" to pass transaction call data`)
			}
			m.Data = d
		}
	}
	m.Blobs, m.Authorization = o["blobVersionedHashes"] != nil, o["authorizationList"] != nil
	return m, nil
}

// criteria say which entries of the log somebody wants.
type criteria struct {
	from, to *place
	block    *hash
	at       []coin.Address
	topics   [][]hash
}

// size is about what they take in memory.
func (c *criteria) size() int {
	n := 512 + len(c.at)*len(coin.Address{})
	for _, l := range c.topics {
		n += 24 + len(l)*len(hash{})
	}
	return 2 * n
}

func readCriteria(raw json.RawMessage) (criteria, error) {
	var c criteria
	var o struct {
		FromBlock, ToBlock *string
		BlockHash          *string
		Address            json.RawMessage
		Topics             []json.RawMessage
	}
	if json.Unmarshal(raw, &o) != nil {
		return c, fmt.Errorf("json: cannot unmarshal %s into Go value of type filters.input", jsonKind(raw))
	}
	if o.BlockHash != nil {
		if o.FromBlock != nil || o.ToBlock != nil {
			return c, fmt.Errorf("cannot specify both BlockHash and FromBlock/ToBlock, choose one or the other")
		}
		b, err := hexText(*o.BlockHash, 'h')
		if err != nil {
			return c, err
		}
		h := hash(b)
		c.block = &h
	}
	for _, x := range []struct {
		s  *string
		to **place
	}{{o.FromBlock, &c.from}, {o.ToBlock, &c.to}} {
		if x.s != nil {
			n, err := blockNumber(*x.s)
			if err != nil {
				return c, err
			}
			*x.to = &place{n: n}
		}
	}
	each := func(raw json.RawMessage, kind byte, what string, add func(any)) error {
		var l []json.RawMessage
		if len(raw) == 0 || string(raw) == "null" {
			return nil
		}
		if json.Unmarshal(raw, &l) != nil {
			l = []json.RawMessage{raw}
		}
		if len(l) > 1000 {
			return fmt.Errorf("exceed max addresses or topics per search position")
		}
		for i, v := range l {
			x, err := readArg(kind, v)
			if err != nil {
				return fmt.Errorf("invalid %s at index %d: %w", what, i, err)
			}
			add(x)
		}
		return nil
	}
	if err := each(o.Address, 'a', "address", func(x any) { a, _ := x.(coin.Address); c.at = append(c.at, a) }); err != nil {
		return c, err
	}
	if len(o.Topics) > 4 {
		return c, fmt.Errorf("exceed max topics")
	}
	for _, t := range o.Topics {
		var l []hash
		if err := each(t, 'h', "topic", func(x any) { h, _ := x.(hash); l = append(l, h) }); err != nil {
			return c, err
		}
		c.topics = append(c.topics, l)
	}
	return c, nil
}

// wants reports whether an entry of the log is one of them.
func (c *criteria) wants(x *note) bool {
	if len(c.at) > 0 {
		ok := false
		for _, a := range c.at {
			ok = ok || a == x.at
		}
		if !ok {
			return false
		}
	}
	if len(c.topics) > len(x.topics) {
		return false
	}
	for i, l := range c.topics {
		ok := len(l) == 0
		for _, h := range l {
			ok = ok || h == x.topics[i]
		}
		if !ok {
			return false
		}
	}
	return true
}
