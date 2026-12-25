package shell

const (
	maxArg  = 128 << 10 // one argument or variable with its NUL, as in Linux
	maxArgs = 2 << 20   // all of them, with their pointers: a quarter of the stack
)

// tooLong reports whether the kernel would start no program with these arguments and this environment. It also keeps
// programs from being asked to put one long text into another.
func (r *runner) tooLong(args []string) bool {
	total := 0
	long := func(s string) bool { total += len(s) + 9; return len(s) >= maxArg || total > maxArgs }
	for _, a := range args {
		if long(a) {
			return true
		}
	}
	if r.sh.lim.vars.Load() < maxArg {
		return false
	}
	env := r.given
	if env == nil {
		env = r.environList()
	}
	for _, kv := range env {
		if long(kv) {
			return true
		}
	}
	return false
}

// weight is what long lists of arguments take while the program has them, which may be for as long as it sleeps. It is 0
// for the ordinary ones.
func weight(args []string) int64 {
	n := int64(0)
	for _, a := range args {
		n += int64(len(a)) + 48 // the list is there three times
	}
	if n < 8<<10 {
		return 0
	}
	return n
}
