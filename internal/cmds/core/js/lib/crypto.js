'use strict';
const { Transform } = require('stream');
const kHandle = Symbol('kHandle'), kState = Symbol('kState'), kFinalized = Symbol('kFinalized');
class Handle {}
const hidden = (o, k, v) => { Object.defineProperty(o, k, { value: v, enumerable: false, configurable: true, writable: true }); return v; };
const inner = new WeakMap();
const data = (v, e, name = 'data', all = '') => { if (typeof v === 'string') return Buffer.from(v, e); if (ArrayBuffer.isView(v)) return Buffer.from(v.buffer, v.byteOffset, v.byteLength); if (v instanceof ArrayBuffer) return Buffer.from(v); throw internal.invalid('"' + name + '"', 'of type string or an instance of ' + all + 'Buffer, TypedArray, or DataView', v); };
const out = (b, e) => e && e !== 'buffer' ? b.toString(e) : b;
const coded = internal.coded;
const plain = (e, code) => { e.code = code; return e; };
class KeyObject {
  #b; constructor(t, b) { this.type = t; this.#b = b; }
  export(o) { return o && o.format === 'jwk' ? { kty: 'oct', k: this.#b.toString('base64url') } : Buffer.from(this.#b); } get symmetricKeySize() { return this.#b.length; } equals(k) { return this.#b.equals(k.export()); }
}
const keyOf = (k, name = 'key') => { if (k instanceof KeyObject) return k.export(); if (k === null || k === undefined || typeof k !== 'string' && !ArrayBuffer.isView(k) && !(k instanceof ArrayBuffer)) throw internal.invalid('"' + name + '"', 'of type string or an instance of ArrayBuffer, Buffer, TypedArray, DataView, KeyObject, or CryptoKey', k); return data(k); };
class Hash extends Transform {
  constructor(alg, h, o) { super(); this._options = o; const x = new Handle(); this[kHandle] = x; inner.set(this, h); this[kState] = { [kFinalized]: false }; }
  update(d, e) { if (this[kState][kFinalized]) throw coded(new Error('Digest already called'), 'ERR_CRYPTO_HASH_FINALIZED'); internal.hashAdd(inner.get(this), data(d, e)); return this; }
  digest(e) { if (this[kState][kFinalized]) throw coded(new Error('Digest already called'), 'ERR_CRYPTO_HASH_FINALIZED'); this[kState][kFinalized] = true; return out(internal.hashSum(inner.get(this)), e); }
  copy() { if (this[kState][kFinalized]) throw coded(new Error('Digest already called'), 'ERR_CRYPTO_HASH_FINALIZED'); return new Hash('', internal.hashCopy(inner.get(this)), this._options); }
  _transform(b, e, cb) { this.update(b); cb(); } _flush(cb) { cb(null, this.digest()); }
  [Symbol.for('nodejs.util.inspect.custom')](d, o) { return 'Hash {\n  _options: ' + internal.inspect(this._options) + ',\n  [Symbol(kHandle)]: Hash {},\n  [Symbol(kState)]: { [Symbol(kFinalized)]: ' + this[kState][kFinalized] + ' }\n}'; }
}
class Hmac extends Hash {
  digest(e) { if (this[kState][kFinalized]) return out(Buffer.alloc(0), e); return super.digest(e); }
  [Symbol.for('nodejs.util.inspect.custom')]() { return super[Symbol.for('nodejs.util.inspect.custom')]().replace(/Hash \{/g, 'Hmac {'); }
}
function createHash(alg, o) {
  if (typeof alg !== 'string') throw internal.invalid('"algorithm"', 'of type string', alg);
  const h = internal.hashNew(alg);
  if (h === null) throw internal.major < 22 ? Object.assign(new Error('Digest method not supported'), {}) : new Error('Digest method not supported');
  return new Hash(alg, h, o);
}
function createHmac(alg, key, o) {
  if (typeof alg !== 'string') throw internal.invalid('"hmac"', 'of type string', alg);
  const h = internal.hashNew(alg, keyOf(key));
  if (h === null) throw plain(new Error('Invalid digest: ' + alg), 'ERR_CRYPTO_INVALID_DIGEST');
  return new Hmac(alg, h, o);
}
const BAD = { 'Unknown cipher': [Error, 'ERR_CRYPTO_UNKNOWN_CIPHER'], 'Invalid key length': [RangeError, 'ERR_CRYPTO_INVALID_KEYLEN'], 'Invalid initialization vector': [TypeError, 'ERR_CRYPTO_INVALID_IV'] };
const handle = (alg, key, iv, seal) => {
  if (typeof alg !== 'string') throw internal.invalid('"cipher"', 'of type string', alg);
  key = keyOf(key);
  if (iv !== null && typeof iv !== 'string' && !ArrayBuffer.isView(iv) && !(iv instanceof ArrayBuffer)) throw internal.invalid('"iv"', 'of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView', iv);
  const c = internal.cipherNew(alg, key, iv === null ? null : data(iv), seal);
  if (typeof c === 'string') { const [C, code] = BAD[c]; throw plain(new C(c), code); }
  return c;
};
const ossl = (s) => { const e = new Error(s), i = s.lastIndexOf(':'); if (!s.startsWith('error:')) return e; e.library = 'Provider routines'; e.reason = s.slice(i + 1); e.code = 'ERR_OSSL_' + e.reason.toUpperCase().replace(/ /g, '_'); return e; };
class CipherBase extends Transform {
  constructor(h, seal) { super(); inner.set(this, h); hidden(this, '_seal', seal); hidden(this, '_dec', null); }
  update(d, i, o) { const b = internal.cipherAdd(inner.get(this), data(d, i)); return this._text(b, o); }
  _text(b, o, end) { if (!o || o === 'buffer') return b; this._dec ||= new (require('string_decoder').StringDecoder)(o); return end ? this._dec.write(b) + this._dec.end() : this._dec.write(b); }
  final(o) { const r = internal.cipherEnd(inner.get(this)); if (typeof r === 'string') throw r === 'Unsupported state' ? coded(new Error(r), 'ERR_CRYPTO_INVALID_STATE') : ossl(r); return this._text(r, o, true); }
  setAutoPadding(p = true) { internal.cipherPad(inner.get(this), p); return this; }
  setAAD(b) { internal.cipherAAD(inner.get(this), data(b)); return this; }
  _transform(b, e, cb) { cb(null, this.update(b)); } _flush(cb) { let r; try { r = this.final(); } catch (e) { cb(e); return; } cb(null, r); }
}
class Cipheriv extends CipherBase { getAuthTag() { const t = internal.cipherTag(inner.get(this)); if (t === null) throw coded(new Error('Invalid state for operation getAuthTag'), 'ERR_CRYPTO_INVALID_STATE'); return t; } }
class Decipheriv extends CipherBase { setAuthTag(b, e) { b = data(b, e); if (!internal.cipherTag(inner.get(this), b)) throw coded(new TypeError('Invalid authentication tag length: ' + b.length), 'ERR_CRYPTO_INVALID_AUTH_TAG'); return this; } }
function createCipheriv(alg, key, iv, o) { return new Cipheriv(handle(alg, key, iv, true), true); }
function createDecipheriv(alg, key, iv, o) { return new Decipheriv(handle(alg, key, iv, false), false); }
function pbkdf2Sync(p, s, n, len, d) {
  if (typeof d !== 'string') throw internal.invalid('"digest"', 'of type string', d);
  const r = internal.pbkdf2(data(p, 'utf8', 'password', 'ArrayBuffer, '), data(s, 'utf8', 'salt', 'ArrayBuffer, '), n, len, d);
  if (r === null) throw plain(new TypeError('Invalid digest: ' + d), 'ERR_CRYPTO_INVALID_DIGEST');
  return r;
}
function scryptSync(p, s, len, o = {}) {
  const N = o.N ?? o.cost ?? 16384, r = o.r ?? o.blockSize ?? 8, q = o.p ?? o.parallelization ?? 1, x = internal.scrypt(data(p, 'utf8', 'password', 'ArrayBuffer, '), data(s, 'utf8', 'salt', 'ArrayBuffer, '), N, r, q, len, o.maxmem ?? 33554432);
  if (typeof x === 'string') throw coded(new RangeError(x), 'ERR_CRYPTO_INVALID_SCRYPT_PARAMS');
  return x;
}
function hkdfSync(d, key, salt, info, len) {
  const prk = createHmac(d, salt.length ? salt : Buffer.alloc(createHash(d).digest().length)).update(keyOf(key)).digest(), l = [];
  let t = Buffer.alloc(0), n = 0;
  for (let i = 1; n < len; i++) { t = createHmac(d, prk).update(t).update(data(info)).update(Buffer.from([i])).digest(); l.push(t); n += t.length; }
  const b = Buffer.concat(l).subarray(0, len);
  return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
}
const late = (f) => (...a) => { const cb = a.pop(); if (typeof cb !== 'function') throw internal.invalid('"callback"', 'of type function', cb); let r, e = null; try { r = f(...a); } catch (x) { if (/^ERR_/.test(x.code)) throw x; e = x; } setImmediate(() => e ? cb(e) : cb(null, r)); };
const size = (n) => { if (typeof n !== 'number') throw internal.invalid('"size"', 'of type number', n); if (!(n >= 0 && n <= 2147483647)) throw coded(new RangeError('The value of "size" is out of range. It must be >= 0 && <= 2147483647. Received ' + n), 'ERR_OUT_OF_RANGE'); return n; };
const randomBytes = (n, cb) => { size(n); if (!cb) return internal.randomBytes(n); const b = internal.randomBytes(n); setImmediate(() => cb(null, b)); };
const randomFillSync = (b, off = 0, n = b.byteLength - off) => { Buffer.from(b.buffer || b, b.byteOffset || 0, b.byteLength).set(internal.randomBytes(n), off); return b; };
const randomUUID = () => { const b = internal.randomBytes(16); b[6] = b[6] & 15 | 64; b[8] = b[8] & 63 | 128; const h = b.toString('hex'); return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20); };
const randomInt = (a, b, cb) => { if (b === undefined || typeof b === 'function') { cb = b; b = a; a = 0; } if (!Number.isSafeInteger(a) || !Number.isSafeInteger(b)) { const n = Number.isSafeInteger(a) ? 'max' : 'min'; throw coded(new TypeError('The "' + n + '" argument must be a safe integer.' + internal.received(n === 'max' ? b : a)), 'ERR_INVALID_ARG_TYPE'); } if (!(b > a)) throw coded(new RangeError('The value of "max" is out of range. It must be greater than the value of "min" (' + a + '). Received ' + b), 'ERR_OUT_OF_RANGE'); const n = a + internal.randomBytes(6).readUIntBE(0, 6) % (b - a); if (cb) setImmediate(() => cb(null, n)); else return n; };
function timingSafeEqual(a, b) { a = data(a, undefined, 'buf1'); b = data(b, undefined, 'buf2'); if (a.length !== b.length) throw plain(new RangeError('Input buffers must have the same byte length'), 'ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH'); return internal.sameTime(a, b); }
const undecoded = () => { const e = new Error('error:1E08010C:DECODER routines::unsupported'); e.library = 'DECODER routines'; e.reason = 'unsupported'; e.code = 'ERR_OSSL_UNSUPPORTED'; return e; };
const failing = (n) => Object.defineProperty(function () { throw undecoded(); }, 'name', { value: n });
const digestOf = (a) => { if (typeof a !== 'string') throw internal.invalid('"algorithm"', 'of type string', a); if (!hashes.split(' ').some((h) => h.toLowerCase() === a.toLowerCase())) throw plain(new Error('Invalid digest: ' + a), 'ERR_CRYPTO_INVALID_DIGEST'); return a; };
class Sign { constructor(a) { this.a = digestOf(a); } update() { return this; } sign() { throw undecoded(); } }
class Verify { constructor(a) { this.a = digestOf(a); } update() { return this; } verify() { throw undecoded(); } }
const hashes = 'RSA-MD5 RSA-RIPEMD160 RSA-SHA1 RSA-SHA1-2 RSA-SHA224 RSA-SHA256 RSA-SHA3-224 RSA-SHA3-256 RSA-SHA3-384 RSA-SHA3-512 RSA-SHA384 RSA-SHA512 RSA-SHA512/224 RSA-SHA512/256 RSA-SM3 blake2b512 blake2s256 id-rsassa-pkcs1-v1_5-with-sha3-224 id-rsassa-pkcs1-v1_5-with-sha3-256 id-rsassa-pkcs1-v1_5-with-sha3-384 id-rsassa-pkcs1-v1_5-with-sha3-512 md5 md5-sha1 md5WithRSAEncryption ripemd ripemd160 ripemd160WithRSA rmd160 sha1 sha1WithRSAEncryption sha224 sha224WithRSAEncryption sha256 sha256WithRSAEncryption sha3-224 sha3-256 sha3-384 sha3-512 sha384 sha384WithRSAEncryption sha512 sha512-224 sha512-224WithRSAEncryption sha512-256 sha512-256WithRSAEncryption sha512WithRSAEncryption shake128 shake256 sm3 sm3WithRSAEncryption ssl3-md5 ssl3-sha1';
const ciphers = () => 'aes-128-cbc aes-128-ccm aes-128-cfb aes-128-cfb1 aes-128-cfb8 aes-128-ctr aes-128-ecb aes-128-gcm aes-128-ocb aes-128-ofb aes-128-xts aes-192-cbc aes-192-ccm aes-192-cfb aes-192-cfb1 aes-192-cfb8 aes-192-ctr aes-192-ecb aes-192-gcm aes-192-ocb aes-192-ofb aes-256-cbc aes-256-ccm aes-256-cfb aes-256-cfb1 aes-256-cfb8 aes-256-ctr aes-256-ecb aes-256-gcm aes-256-ocb aes-256-ofb aes-256-xts aes128 aes128-wrap aes128-wrap-pad aes192 aes192-wrap aes192-wrap-pad aes256 aes256-wrap aes256-wrap-pad aria-128-cbc aria-128-ccm aria-128-cfb aria-128-cfb1 aria-128-cfb8 aria-128-ctr aria-128-ecb aria-128-gcm aria-128-ofb aria-192-cbc aria-192-ccm aria-192-cfb aria-192-cfb1 aria-192-cfb8 aria-192-ctr aria-192-ecb aria-192-gcm aria-192-ofb aria-256-cbc aria-256-ccm aria-256-cfb aria-256-cfb1 aria-256-cfb8 aria-256-ctr aria-256-ecb aria-256-gcm aria-256-ofb aria128 aria192 aria256 camellia-128-cbc camellia-128-cfb camellia-128-cfb1 camellia-128-cfb8 camellia-128-ctr camellia-128-ecb camellia-128-ofb camellia-192-cbc camellia-192-cfb camellia-192-cfb1 camellia-192-cfb8 camellia-192-ctr camellia-192-ecb camellia-192-ofb camellia-256-cbc camellia-256-cfb camellia-256-cfb1 camellia-256-cfb8 camellia-256-ctr camellia-256-ecb camellia-256-ofb camellia128 camellia192 camellia256 chacha20 chacha20-poly1305 des-ede des-ede-cbc des-ede-cfb des-ede-ecb des-ede-ofb des-ede3 des-ede3-cbc des-ede3-cfb des-ede3-cfb1 des-ede3-cfb8 des-ede3-ecb des-ede3-ofb des3 des3-wrap id-aes128-CCM id-aes128-GCM id-aes128-wrap id-aes128-wrap-pad id-aes192-CCM id-aes192-GCM id-aes192-wrap id-aes192-wrap-pad id-aes256-CCM id-aes256-GCM id-aes256-wrap id-aes256-wrap-pad id-smime-alg-CMS3DESwrap sm4 sm4-cbc sm4-cfb sm4-ctr sm4-ecb sm4-ofb'.split(' ');
const alg = (a) => typeof a === 'string' ? a : a.name;
class CryptoKey { constructor(type, algorithm, b, usages, extractable) { this.type = type; this.extractable = extractable; this.algorithm = algorithm; this.usages = usages; inner.set(this, b); } }
const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
const dom = (m, n) => new DOMException(m, n);
const seal = (a, k, d, enc) => {
  const b = inner.get(k), iv = data(a.iv || a.counter), n = 'aes-' + b.length * 8 + '-' + { 'AES-CBC': 'cbc', 'AES-GCM': 'gcm', 'AES-CTR': 'ctr' }[a.name];
  d = data(d);
  const c = enc ? createCipheriv(n, b, iv) : createDecipheriv(n, b, iv);
  if (a.additionalData) c.setAAD(a.additionalData);
  if (a.name === 'AES-GCM' && !enc) { c.setAuthTag(d.subarray(d.length - 16)); d = d.subarray(0, d.length - 16); }
  let r;
  try { r = [c.update(d), c.final()]; } catch { throw dom('The operation failed for an operation-specific reason', 'OperationError'); }
  if (a.name === 'AES-GCM' && enc) r.push(c.getAuthTag());
  return ab(Buffer.concat(r));
};
const subtle = {
  async digest(a, d) { return ab(createHash(alg(a).replace('-', '')).update(data(d)).digest()); },
  async importKey(f, d, a, ext, use) { if (f === 'jwk') d = Buffer.from(d.k, 'base64url'); a = typeof a === 'string' ? { name: a } : { ...a }; if (typeof a.hash === 'string') a.hash = { name: a.hash }; return new CryptoKey('secret', a, Buffer.from(data(d)), use, ext); },
  async exportKey(f, k) { return f === 'jwk' ? { kty: 'oct', k: inner.get(k).toString('base64url'), ext: true, key_ops: k.usages } : ab(inner.get(k)); },
  async generateKey(a, ext, use) { return new CryptoKey('secret', a, internal.randomBytes((a.length || 256) / 8), use, ext); },
  async sign(a, k, d) { return ab(createHmac(alg(k.algorithm.hash).replace('-', ''), inner.get(k)).update(data(d)).digest()); },
  async verify(a, k, s, d) { return Buffer.from(await subtle.sign(a, k, d)).equals(data(s)); },
  async encrypt(a, k, d) { return seal(a, k, d, true); }, async decrypt(a, k, d) { return seal(a, k, d, false); },
  async deriveBits(a, k, n) { return ab(pbkdf2Sync(inner.get(k), data(a.salt), a.iterations, n / 8, alg(a.hash).replace('-', ''))); },
  async deriveKey(a, k, to, ext, use) { return new CryptoKey('secret', to, Buffer.from(await subtle.deriveBits(a, k, to.length || 256)), use, ext); },
};
const getRandomValues = (a) => randomFillSync(a);
const webcrypto = { subtle, getRandomValues, randomUUID, CryptoKey };
module.exports = {
  createHash, createHmac, createCipheriv, createDecipheriv, pbkdf2: late(pbkdf2Sync), pbkdf2Sync, scrypt: late((p, s, n, o) => scryptSync(p, s, n, o)), scryptSync, hkdf: late(hkdfSync), hkdfSync, randomBytes, randomFillSync, randomFill: late(randomFillSync), randomUUID, randomInt, timingSafeEqual,
  createSecretKey: (k, e) => { if (typeof k !== 'string' && !ArrayBuffer.isView(k) && !(k instanceof ArrayBuffer)) throw internal.invalid('"key"', 'an instance of ArrayBuffer, Buffer, TypedArray, or DataView', k); return new KeyObject('secret', data(k, e)); }, createPrivateKey: failing('createPrivateKey'), createPublicKey: failing('createPublicKey'), sign: failing('sign'), verify: failing('verify'), privateDecrypt: failing('privateDecrypt'), privateEncrypt: failing('privateEncrypt'), publicDecrypt: failing('publicDecrypt'), publicEncrypt: failing('publicEncrypt'), createSign: (a) => new Sign(a), createVerify: (a) => new Verify(a),
  generateKeyPairSync(t) { if (!/^(rsa|rsa-pss|dsa|ec|ed25519|ed448|x25519|x448|dh)$/.test(t)) throw coded(new TypeError("The argument 'type' must be a supported key type." + ' Received ' + internal.inspect(t)), 'ERR_INVALID_ARG_VALUE'); throw coded(new Error('Key generation job failed'), 'ERR_CRYPTO_OPERATION_FAILED'); }, generateKeySync: (t, o) => new KeyObject('secret', internal.randomBytes(o.length / 8)), getHashes: () => hashes.split(' '), getCiphers: ciphers, getCurves: () => 'Oakley-EC2N-3 Oakley-EC2N-4 SM2 brainpoolP160r1 brainpoolP160t1 brainpoolP192r1 brainpoolP192t1 brainpoolP224r1 brainpoolP224t1 brainpoolP256r1 brainpoolP256t1 brainpoolP320r1 brainpoolP320t1 brainpoolP384r1 brainpoolP384t1 brainpoolP512r1 brainpoolP512t1 c2pnb163v1 c2pnb163v2 c2pnb163v3 c2pnb176v1 c2pnb208w1 c2pnb272w1 c2pnb304w1 c2pnb368w1 c2tnb191v1 c2tnb191v2 c2tnb191v3 c2tnb239v1 c2tnb239v2 c2tnb239v3 c2tnb359v1 c2tnb431r1 prime192v1 prime192v2 prime192v3 prime239v1 prime239v2 prime239v3 prime256v1 secp112r1 secp112r2 secp128r1 secp128r2 secp160k1 secp160r1 secp160r2 secp192k1 secp224k1 secp224r1 secp256k1 secp384r1 secp521r1 sect113r1 sect113r2 sect131r1 sect131r2 sect163k1 sect163r1 sect163r2 sect193r1 sect193r2 sect233k1 sect233r1 sect239k1 sect283k1 sect283r1 sect409k1 sect409r1 sect571k1 sect571r1 wap-wsg-idm-ecid-wtls1 wap-wsg-idm-ecid-wtls10 wap-wsg-idm-ecid-wtls11 wap-wsg-idm-ecid-wtls12 wap-wsg-idm-ecid-wtls3 wap-wsg-idm-ecid-wtls4 wap-wsg-idm-ecid-wtls5 wap-wsg-idm-ecid-wtls6 wap-wsg-idm-ecid-wtls7 wap-wsg-idm-ecid-wtls8 wap-wsg-idm-ecid-wtls9'.split(' '), getFips: () => 0, setFips() {}, getCipherInfo: (n) => { const r = internal.cipherInfo(n); return r === null ? undefined : { mode: r[0], name: n, keyLength: r[1], ...r[2] ? { ivLength: r[2] } : {}, ...r[0] === 'cbc' ? { blockSize: 16 } : {} }; },
  Hash, Hmac, Cipheriv, Decipheriv, KeyObject, Sign, Verify, constants: { RSA_PKCS1_PADDING: 1, RSA_NO_PADDING: 3, RSA_PKCS1_OAEP_PADDING: 4, RSA_PKCS1_PSS_PADDING: 6, defaultCoreCipherList: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256' }, webcrypto, subtle, getRandomValues,
};
if (internal.major >= 20) module.exports.hash = (a, d, e = 'hex') => createHash(a).update(d).digest(e);
if (internal.major < 22) { // these make the key of the password with MD5, as openssl did
  const derive = (a, p) => { const i = internal.cipherInfo(a); if (i === null) throw plain(new Error('Unknown cipher'), 'ERR_CRYPTO_UNKNOWN_CIPHER'); let k = Buffer.alloc(0), d = k; while (k.length < i[1] + i[2]) { d = createHash('md5').update(d).update(data(p)).digest(); k = Buffer.concat([k, d]); } return [k.subarray(0, i[1]), k.subarray(i[1], i[1] + i[2])]; };
  const old = (n, f) => { module.exports[n] = (a, p) => { process.emitWarning('crypto.' + n + ' is deprecated.', 'DeprecationWarning'); return f(a, ...derive(a, p)); }; };
  old('createCipher', createCipheriv); old('createDecipher', createDecipheriv);
}
