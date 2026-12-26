'use strict';
const file = (o) => typeof o === 'string' ? o : o && o.filename;
const ms = (o) => o && o.timeout;
const boxes = new WeakSet();
const within = (c) => { if (!boxes.has(c)) throw internal.invalid('"contextifiedObject"', 'an vm.Context', c); return c; };
const createContext = (o = {}) => { boxes.add(o); return o; };
class Script {
  #s; #o;
  constructor(s, o) { this.#s = String(s); this.#o = o; new Function(this.#s.replace(/\b(await|return)\b/g, '$1')); }
  runInThisContext(o) { return internal.evaluate(this.#s, file(this.#o), ms(o)); }
  runInContext(c, o) { return internal.evaluateIn(this.#s, within(c), file(this.#o), ms(o)); }
  runInNewContext(c = {}, o) { return internal.evaluateIn(this.#s, c, file(this.#o), ms(o)); }
}
module.exports = {
  Script, createContext, createScript: (s, o) => new Script(s, o), runInContext: (s, c, o) => internal.evaluateIn(String(s), within(c), file(o), ms(o)), runInNewContext: (s, c = {}, o) => internal.evaluateIn(String(s), c, file(o), ms(o)), runInThisContext: (s, o) => internal.evaluate(String(s), file(o), ms(o)),
  isContext: (o) => boxes.has(o), compileFunction: (s, p = [], o) => internal.evaluate('(function (' + p.join(', ') + ') {' + s + '\n})', file(o)), constants: {},
};
