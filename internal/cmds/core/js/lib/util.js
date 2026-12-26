'use strict';
const custom = Symbol.for('nodejs.util.promisify.custom');
const inspect = (v, o, ...a) => { if (typeof o === 'boolean') o = { showHidden: o, depth: a[0], colors: a[1] }; return internal.inspect(v, o); };
inspect.custom = Symbol.for('nodejs.util.inspect.custom');
inspect.defaultOptions = { showHidden: false, depth: 2, colors: false, customInspect: true, showProxy: false, maxArrayLength: 100, maxStringLength: 10000, breakLength: 128, compact: 3, sorted: false, getters: false, numericSeparator: false };
inspect.colors = { reset: [0, 0], bold: [1, 22], dim: [2, 22], italic: [3, 23], underline: [4, 24], blink: [5, 25], inverse: [7, 27], hidden: [8, 28], strikethrough: [9, 29], black: [30, 39], red: [31, 39], green: [32, 39], yellow: [33, 39], blue: [34, 39], magenta: [35, 39], cyan: [36, 39], white: [37, 39], gray: [90, 39], grey: [90, 39], redBright: [91, 39], greenBright: [92, 39], yellowBright: [93, 39], blueBright: [94, 39], magentaBright: [95, 39], cyanBright: [96, 39], whiteBright: [97, 39] };
inspect.styles = { special: 'cyan', number: 'yellow', bigint: 'yellow', boolean: 'yellow', undefined: 'grey', null: 'bold', string: 'green', symbol: 'green', date: 'magenta', regexp: 'red', module: 'underline' };
function promisify(f) {
  if (typeof f !== 'function') throw internal.invalid('"original"', 'of type function', f);
  if (f[custom]) return f[custom];
  return Object.defineProperty(Object.defineProperties(function (...a) { return new Promise((ok, bad) => f.call(this, ...a, (e, ...r) => e ? bad(e) : ok(r[0]))); }, Object.getOwnPropertyDescriptors(f)), custom, { value: undefined, configurable: true, writable: true });
}
promisify.custom = custom;
const callbackify = (f) => function (...a) { const cb = a.pop(); f.apply(this, a).then((v) => process.nextTick(cb, null, v), (e) => process.nextTick(cb, e || new Error('Promise was rejected with falsy value'))); };
function inherits(c, s) {
  if (c === undefined || c === null) throw internal.invalid('"ctor"', 'of type function', c);
  if (s === undefined || s === null) throw internal.invalid('"superCtor"', 'of type function', s);
  if (s.prototype === undefined) throw internal.coded(new TypeError('The "superCtor.prototype" property must be of type object. Received undefined'), 'ERR_INVALID_ARG_TYPE');
  Object.defineProperty(c, 'super_', { value: s, writable: true, configurable: true });
  Object.setPrototypeOf(c.prototype, s.prototype);
}
const deprecate = (f, msg, code) => { let told = false; return function (...a) { if (!told) { told = true; process.emitWarning(msg, 'DeprecationWarning', code); } return new.target ? Reflect.construct(f, a, new.target) : f.apply(this, a); }; };
const debuglog = (s) => { const on = new RegExp('(^|,)' + s + '(,|$)', 'i').test(process.env.NODE_DEBUG || ''); const f = (...a) => { if (on) process.stderr.write(s.toUpperCase() + ' ' + process.pid + ': ' + internal.format(a) + '\n'); }; f.enabled = on; return f; };
const kind = internal.kind, is = (...l) => (v) => l.includes(kind(v));
const types = {
  isPromise: is('Promise'), isMap: is('Map'), isSet: is('Set'), isWeakMap: is('WeakMap'), isWeakSet: is('WeakSet'), isDate: is('Date'), isRegExp: is('RegExp'), isNativeError: is('Error'), isArrayBuffer: is('ArrayBuffer'), isAnyArrayBuffer: is('ArrayBuffer'), isSharedArrayBuffer: () => false, isDataView: is('DataView'),
  isAsyncFunction: is('AsyncFunction'), isGeneratorFunction: is('GeneratorFunction'), isGeneratorObject: is('Generator'), isArrayBufferView: (v) => ArrayBuffer.isView(v), isTypedArray: (v) => ArrayBuffer.isView(v) && kind(v) !== 'DataView', isUint8Array: is('Uint8Array'), isProxy: () => false, isExternal: () => false, isModuleNamespaceObject: is('Module'),
  isNumberObject: is('Number'), isStringObject: is('String'), isBooleanObject: is('Boolean'), isBoxedPrimitive: is('Number', 'String', 'Boolean', 'Symbol', 'BigInt'), isKeyObject: () => false, isCryptoKey: () => false, isArgumentsObject: (v) => Object.prototype.toString.call(v) === '[object Arguments]',
};
for (const n of ['Int8Array', 'Uint8ClampedArray', 'Int16Array', 'Uint16Array', 'Int32Array', 'Uint32Array', 'Float32Array', 'Float64Array', 'BigInt64Array', 'BigUint64Array']) types['is' + n] = is(n);
const strip = (s) => String(s).replace(/[\x1b\x9b][[\]()#;?]*(?:(?:(?:;[-a-zA-Z\d/#&.:=?%@~_]+)*|[a-zA-Z\d]+(?:;[-a-zA-Z\d/#&.:=?%@~_]*)*)?\x07|(?:\d{1,4}(?:;\d{0,4})*)?[\dA-PR-TZcf-nq-uy=><~])/g, '');
function parseArgs({ args = process.argv.slice(process.argv[1] === undefined ? 1 : 2), options = {}, strict = true, allowPositionals = !strict } = {}) {
  const values = Object.create(null), positionals = [];
  const bad = (m, c) => internal.coded(new TypeError(m), c);
  const set = (n, v) => { const o = options[n]; if (o && o.multiple) (values[n] ||= []).push(v); else values[n] = v; };
  const l = args.slice();
  while (l.length) {
    const a = l.shift();
    if (a === '--') { positionals.push(...l); break; }
    const m = /^--([^=]+)(?:=([^]*))?$/.exec(a);
    if (m) {
      const [, n, v] = m, o = options[n];
      if (!o && strict) throw bad(`Unknown option '--${n}'` + (allowPositionals ? `. To specify a positional argument starting with a '-', place it at the end of the command after '--', as in '-- "--${n}"` : ''), 'ERR_PARSE_ARGS_UNKNOWN_OPTION');
      if (o && o.type === 'string') { const x = v ?? l.shift(); if (x === undefined) throw bad(`Option '${o.short ? '-' + o.short + ', ' : ''}--${n} <value>' argument missing`, 'ERR_PARSE_ARGS_INVALID_OPTION_VALUE'); set(n, x); } else if (v !== undefined && o) throw bad(`Option '${o.short ? '-' + o.short + ', ' : ''}--${n}' does not take an argument`, 'ERR_PARSE_ARGS_INVALID_OPTION_VALUE'); else set(n, v ?? true);
    } else if (/^-[^-]/.test(a)) {
      for (let i = 1; i < a.length; i++) {
        const n = Object.keys(options).find((k) => options[k].short === a[i]);
        if (!n) { if (strict) throw bad(`Unknown option '-${a[i]}'`, 'ERR_PARSE_ARGS_UNKNOWN_OPTION'); set(a[i], true); continue; }
        if (options[n].type === 'string') { set(n, a.slice(i + 1) || l.shift()); break; }
        set(n, true);
      }
    } else { if (!allowPositionals) throw bad(`Unexpected argument '${a}'. This command does not take positional arguments`, 'ERR_PARSE_ARGS_UNEXPECTED_POSITIONAL'); positionals.push(a); }
  }
  for (const [n, o] of Object.entries(options)) if (o.default !== undefined && values[n] === undefined) values[n] = o.default;
  return { values, positionals };
}
function parseEnv(s) {
  const o = {}, re = /^\s*(?:export\s+)?([\w.-]+)\s*=[ \t]*('[^']*'|"(?:\\"|[^"])*"|`[^`]*`|[^#\r\n]*)?.*$/gm;
  for (let m; (m = re.exec(s));) { let v = (m[2] || '').trim(); const q = v[0]; if (/^(['"`])[^]*\1$/.test(v)) { v = v.slice(1, -1); if (q === '"') v = v.replace(/\\n/g, '\n'); } o[m[1]] = v; }
  return o;
}
const styleText = (f, s) => { for (const x of [].concat(f)) { const c = inspect.colors[x]; if (!c) throw internal.coded(new TypeError("The argument 'format' must be one of: " + Object.keys(inspect.colors).map((k) => "'" + k + "'").join(', ') + '. Received ' + inspect(x)), 'ERR_INVALID_ARG_VALUE'); s = '\x1b[' + c[0] + 'm' + s + '\x1b[' + c[1] + 'm'; } return s; };
module.exports = {
  callbackify, debug: debuglog, debuglog, deprecate, format: (...a) => internal.format(a), styleText, formatWithOptions: (o, ...a) => internal.format(a, o && o.colors), getSystemErrorName: (n) => internal.errnoName(n), getSystemErrorMessage: (n) => internal.errnoText(n),
  inherits, inspect, isArray: Array.isArray, isDeepStrictEqual: (a, b) => internal.deepEqual(a, b, true), promisify, stripVTControlCharacters: strip, toUSVString: (s) => String(s).toWellFormed(), types, parseEnv, parseArgs, TextDecoder, TextEncoder,
  aborted: (s) => new Promise((ok) => s.aborted ? ok() : s.addEventListener('abort', () => ok())), _extend: (a, b) => b && typeof b === 'object' ? Object.assign(a, b) : a,
};
if (internal.major < 23) Object.assign(module.exports, {
  isBoolean: (v) => typeof v === 'boolean', isBuffer: Buffer.isBuffer, isNull: (v) => v === null, isNullOrUndefined: (v) => v == null, isNumber: (v) => typeof v === 'number', isString: (v) => typeof v === 'string', isSymbol: (v) => typeof v === 'symbol', isUndefined: (v) => v === undefined,
  isRegExp: types.isRegExp, isObject: (v) => v !== null && typeof v === 'object', isDate: types.isDate, isError: (v) => v instanceof Error, isFunction: (v) => typeof v === 'function', isPrimitive: (v) => v === null || typeof v !== 'object' && typeof v !== 'function',
  log: (...a) => console.log('%s - %s', new Date().toString().slice(4, 24), internal.format(a)),
});
