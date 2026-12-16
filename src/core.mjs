import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';

const deepFreeze=x=>{if(x&&typeof x==='object'){Object.values(x).forEach(deepFreeze);Object.freeze(x);}return x;};
export const PROFILE = deepFreeze(JSON.parse(readFileSync(new URL('../profiles/cvnss.json', import.meta.url))));
export const ALPHABET = PROFILE.base27.alphabet;
const require = createRequire(import.meta.url);
const authorized = new WeakSet();
const integer = (x, min, max, label) => {
  if (!Number.isSafeInteger(x) || x < min || x > max) throw new RangeError(label);
  return x;
};
export function encodeSymbol(s) {
  if (typeof s !== 'string' || s.length !== 1 || !ALPHABET.includes(s)) throw new RangeError('Base27 symbol');
  const d = ALPHABET.indexOf(s);
  return [Math.floor(d / 9)-1, Math.floor(d % 9 / 3)-1, d % 3-1];
}
export function decodeSymbol(t) {
  if (!Array.isArray(t) || t.length !== 3) throw new RangeError('tryte width');
  return ALPHABET[t.reduce((d,x)=>3*d+integer(x,-1,1,'trit')+1,0)];
}
export function split108(x) {
  integer(x,0,107,'CRT108');
  return [x%4,x%27];
}
export function join108(a,b) {
  return (81*integer(a,0,3,'mod4')+28*integer(b,0,26,'mod27'))%108;
}
export function mod(x,n) {
  integer(x,Number.MIN_SAFE_INTEGER,Number.MAX_SAFE_INTEGER,'residue');
  integer(n,1,Number.MAX_SAFE_INTEGER,'modulus');
  const r=x%n;
  return r===0?0:(r<0?r+n:r);
}
export function phase108(x) {
  const theta=2*Math.PI*mod(x,108)/108;
  return [Math.cos(theta),Math.sin(theta)];
}
export function packT5(t) {
  if (!Array.isArray(t)) throw new TypeError('trit array');
  const bytes=[];
  for(let i=0;i<t.length;i+=5) {
    let b=0;
    for(let j=0;j<5;j++) b=3*b+(i+j<t.length?integer(t[i+j],-1,1,'trit')+1:0);
    bytes.push(b);
  }
  return bytes;
}
export function unpackT5(bytes,n) {
  integer(n,0,Number.MAX_SAFE_INTEGER,'length');
  if(!Array.isArray(bytes)||bytes.length!==Math.ceil(n/5)) throw new RangeError('byte length');
  const t=[];
  for(let b of bytes) {
    integer(b,0,242,'CDC-T5 byte');
    const g=Array(5);
    for(let j=4;j>=0;j--){g[j]=b%3-1;b=Math.floor(b/3);}
    t.push(...g);
  }
  if(t.slice(n).some(x=>x!==-1)) throw new RangeError('noncanonical padding');
  return t.slice(0,n);
}
export function assertOracle(path) {
  const p=resolve(path);
  const sha=createHash('sha256').update(readFileSync(p)).digest('hex');
  if(sha!==PROFILE.oracle.sha256) throw new Error('untrusted converter hash');
  // Loading executes locally authorized code; never load arbitrary remote modules.
  const c=require(p);
  if(c.VERSION!==PROFILE.oracle.version) throw new Error('oracle version');
  const a=c.audit(), t=c.selfTest();
  for(const [key,value] of Object.entries(PROFILE.oracle)) {
    if(key!=='sha256' && a[key]!==value) throw new Error('oracle audit '+key);
  }
  if(!t.ok || t.tests!==23 || t.failures.length) throw new Error('oracle self-test');
  authorized.add(c);
  return c;
}
export function convertVerified(c,input,mode='cqn') {
  if(typeof input!=='string'|| !authorized.has(c)) throw new TypeError('input/oracle');
  if(!['cqn','cvn','cvss'].includes(mode)) throw new RangeError('mode');
  if(!input.isWellFormed()) throw new TypeError('invalid Unicode scalar');
  const normalized=input.normalize('NFC'), result=c.convert(normalized,mode);
  const ambiguities=[];
  for(const m of normalized.matchAll(/\p{L}+/gu)) {
    const code=mode==='cqn'?c.fromCqn(m[0]).cvss:m[0];
    const inspection=c.inspectWord(code,mode==='cvn'?'cvn':'cvss');
    if(inspection.ambiguous) ambiguities.push({offset:m.index, source: m[0],code,candidates:[...inspection.candidates],selected:inspection.selected,critical:inspection.critical});
  }
  return {profile:PROFILE.id, mode, original:input, normalized, ...result, ambiguities,
    recovery:'original-unicode-retained', canonicalOnly:false};
}
