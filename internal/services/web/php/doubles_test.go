package php

import (
	"context"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// TestDoubles has values that are made of themselves, again and again: whatever is not counted once is not counted sixty
// times, and is twice as large each time.
func TestDoubles(t *testing.T) {
	for _, e := range []string{"json_encode([$x,$x])", "json_encode($x)", "json_encode(['a'=>$x,'b'=>$x])", "serialize([$x,$x])", "var_export([$x,$x],true)", "print_r([$x,$x],true)", "[$x,$x]", "array_merge([$x],[$x,$x])", "addslashes($x)", "addslashes($x.'\\\\')", "$x.$x", `"$x$x"`, "implode(',',[$x,$x])", "str_replace('\"','\"\"',$x)", "preg_replace('/./','$0$0',$x)", "htmlspecialchars($x)", "urlencode($x.'%')", "base64_encode($x.$x)", "bin2hex($x)", "sprintf('%s%s',$x,$x)", "str_repeat($x,2)", "strrev($x).$x", "(object)['a'=>$x,'b'=>$x]", "array_map(function($y)use($x){return $x;},[1,2])", "escapeshellarg($x)", "quotemeta($x.'.')", "nl2br($x.\"\\n\\n\")", "strtr($x,['\"'=>'\"\"'])", "unserialize(serialize([$x,$x]))", "json_decode(json_encode([$x,$x]))"} {
		for _, first := range []string{`'"'`, "[[]]"} {
			src := "<?php $x=" + first + "; for($i=0;$i<90;$i++){ $x=" + e + "; } echo strlen(json_encode($x));"
			bomb.Run(t, src, func(ctx context.Context) { bombed(ctx, src) })
		}
	}
}
