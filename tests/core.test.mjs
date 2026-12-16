import test from 'node:test';
import assert from 'node:assert/strict';
import {ALPHABET,encodeSymbol,decodeSymbol,split108,join108,mod,phase108,packT5,unpackT5,convertVerified} from '../src/core.mjs';
test('all 27 Base27 symbols are bijective',()=>{const codes=new Set();for(const s of ALPHABET){const t=encodeSymbol(s);assert.equal(decodeSymbol(t),s);codes.add(t.join(','));}assert.equal(codes.size,27);assert.deepEqual(encodeSymbol('a'),[-1,-1,-1]);assert.deepEqual(encodeSymbol(' '),[1,1,1]);});
test('Base27 rejects unsupported symbols / malformed trits',()=>{for(const s of ['A','đ','aa','',null])assert.throws(()=>encodeSymbol(s));for(const t of [[0],[0,0,2],['0',0,0]])assert.throws(()=>decodeSymbol(t));});
test('all CRT108 cells round-trip',()=>{const seen=new Set();for(let x=0;x<108;x++){const pair=split108(x);assert.equal(join108(...pair),x);seen.add(pair.join(','));}assert.equal(seen.size,108);assert.throws(()=>join108(4,0));assert.throws(()=>split108(108));});
test('CRT ring homomorphism on all residue pairs',()=>{for(let a=0;a<108;a++)for(let b=0;b<108;b++){const [a4,a27]=split108(a),[b4,b27]=split108(b);assert.deepEqual(split108((a+b)%108),[(a4+b4)%4,(a27+b27)%27]);assert.deepEqual(split108((a*b)%108),[(a4*b4)%4,(a27*b27)%27]);}});
test('phase periodicity and signed modulo, not unique embedding',()=>{for(let i=-108;i<108;i++){assert.deepEqual(phase108(i),phase108(i+108));assert.ok(Math.abs(Math.hypot(...phase108(i))-1)<1e-12);}assert.equal(mod(-1,108),107);assert.equal(mod(-108,108),0);});
test('all CDC T5 codes and edge padding',()=>{for(let b=0;b<=242;b++)assert.deepEqual(packT5(unpackT5([b],5)),[b]);assert.deepEqual(packT5([1,0,-1,1,0]),[196]);for(let n=0;n<12;n++){const t=Array.from({length:n},(_,i)=>i%3-1);assert.deepEqual(unpackT5(packT5(t),n),t);}assert.throws(()=>unpackT5([243],5));assert.throws(()=>unpackT5([1],1));assert.throws(()=>unpackT5([],1));assert.throws(()=>packT5([2]));});

test('converter must be loaded through pinned oracle adapter',()=>{assert.throws(()=>convertVerified({convert:()=>({})},'hello'));});
