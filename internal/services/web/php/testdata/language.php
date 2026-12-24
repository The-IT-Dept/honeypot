before <?php
// values and operators
echo 1+2*3, " ", 7/2, " ", 6/2, " ", 7%3, " ", 2**10, " ", 10-4-3, " ", "5"+"5.5", "\n";
echo "a"."b" . 1.2, "|", 'x\ny\'', "|", "t\tx\x41\101\u{e9}", "\n";
var_dump(1 == "1", "abc" == 0, null == false, "1" === 1, [] == false, "a" <=> "b", 1.0, 1e100, 0.1+0.2, PHP_INT_MAX + 1);
$a = 5; $a += 3; $a .= "x"; echo $a, "\n";
$i = 1; echo $i++ + ++$i, " ", $i--, " ", $i, "\n";
$s = "abc"; echo $s[0], $s[-1], "\n";
$z = "az"; $z++; echo $z, "\n";
echo true ? "yes" : "no", " ", null ?? "dflt", " ", 0 ?: "elvis", "\n";
$n = "world"; $arr = ["k" => "v", 3 => ["deep" => "d"]]; $o = new stdClass; $o->p = "prop"; $o->q = $arr;
echo "hi $n {$n}s ${n} $arr[k] {$arr['k']} {$arr[3]['deep']} $o->p {$o->q['k']} \$n \{$n}\n";
echo <<<EOT
heredoc $n
  indented {$arr['k']}
EOT;
echo "\n", <<<'EOT'
nowdoc $n
EOT;
echo "\n";
// control
for ($i = 0; $i < 5; $i++) { if ($i == 1) continue; if ($i == 4) break; echo $i; } echo "\n";
$i = 0; while (true) { while (true) { if (++$i > 3) break 2; } } echo $i, "\n";
do { echo $i--; } while ($i > 0); echo "\n";
foreach (["a" => 1, "b" => 2, 3] as $k => $v) echo "$k=$v,"; echo "\n";
foreach ([1,2] as $v): echo $v; endforeach; if (0): echo "x"; elseif (1): echo "y"; else: echo "z"; endif; echo "\n";
switch ("2") { case 1: echo "one"; case 2: echo "two"; case 3: echo "three"; break; default: echo "none"; } echo "\n";
$x = [1,2,3]; foreach ($x as &$r) { $r *= 2; } unset($r); echo implode(",", $x), "\n";
[$p, [, $q]] = [1, [2, 3]]; list('a' => $w) = ['a' => 9]; echo $p, $q, $w, "\n";
echo match(true) { 1 > 2 => "no", default => "matched" }, "\n";
// arrays are values
$b = $x; $b[] = 7; $b['s'] = 'str'; echo count($x), count($b), "\n"; $nest = ['a' => ['b' => 1]]; $copy = $nest; $copy['a']['b'] = 2; echo $nest['a']['b'], $copy['a']['b'], "\n";
$e = []; $e['x']['y'][] = 1; $e['x']['y'][] = 2; echo json_encode($e), "\n"; unset($e['x']['y'][0]); echo json_encode($e), "\n";
$str = "hello"; $str[0] = 'J'; echo $str, "\n";
// functions
function add($a, $b = 10, ...$more) { return $a + $b + array_sum($more); } echo add(1), add(1, 2), add(1, 2, 3, 4), "\n";
function inc(&$v) { $v++; } $n = 1; inc($n); $h = ['c' => 5]; inc($h['c']); echo $n, $h['c'], "\n";
function gen() { static $c = 0; return ++$c; } gen(); gen(); echo gen(), "\n";
function g() { global $n; $n = 50; return $GLOBALS['n'] + 1; } echo g(), "\n";
$mul = function ($x) use ($n) { return $x * $n; }; echo $mul(2), "\n"; $f = fn($x) => $x + $n; echo $f(1), "\n";
$name = 'str'.'rev'; echo $name('abc'), "\n"; echo call_user_func_array('max', [1, 5, 3]), "\n";
echo implode(",", array_map(fn($x) => $x * 2, [1, 2, 3])), "\n"; usort($x, function ($a, $b) { return $b - $a; }); echo implode(",", $x), "\n";
// classes
class A { public $v = 1; const C = 'cc'; public static $s = 5; function __construct($v = 2) { $this->v = $v; } function get() { return $this->v; } static function make() { return new static(7); } function __toString() { return "A(" . $this->v . ")"; } }
class B extends A { function get() { return parent::get() * 10; } function __invoke($p) { return "inv$p"; } function __call($n, $a) { return "$n:" . implode(",", $a); } }
$b = new B(3); echo $b->get(), B::C, A::$s, $b, $b(4), $b->nope(1, 2), " ", get_class(B::make()), "\n"; A::$s = 6; echo B::$s, "\n"; $m = 'get'; echo $b->$m(), call_user_func([$b, 'get']), "\n";
var_dump($b instanceof A); $c = $b; $c->v = 9; echo $b->v; $d = clone $b; $d->v = 1; echo $b->v, "\n";
// exceptions
function thrower() { throw new InvalidArgumentException("bad", 3); }
try { thrower(); } catch (RuntimeException $e) { echo "no"; } catch (LogicException | TypeError $e) { echo get_class($e), $e->getMessage(), $e->getCode(); } finally { echo " fin"; } echo "\n";
try { nofunc(); } catch (Error $e) { echo $e->getMessage(), "\n"; } try { echo 1 % 0; } catch (DivisionByZeroError $e) { echo $e->getMessage(), "\n"; }
$v = ['x' => null, 'y' => 0]; var_dump(isset($v['x']), isset($v['y']), isset($v['z']['w']), empty($v['y']), isset($undef));
echo intdiv(7, 2), PHP_EOL; echo (int)"12abc", (string)1.5, (bool)"0" ? 't' : 'f', "\n"; print("printed\n"); echo -3 % 2, " ", ~5, " ", 5 & 3, 5 | 3, 5 ^ 3, 1 << 3, " ", "a" ^ "B", "\n";
if (1) { function late() { return "late"; } } echo late(), "\n"; eval('echo "evaled $n\n"; $n = 77;'); echo $n, "\n"; $varname = 'dyn'; $$varname = 'dynamic'; echo $dyn, "\n"; define('DEF', 'defd'); echo DEF, "\n";
exit("bye\n"); ?>
