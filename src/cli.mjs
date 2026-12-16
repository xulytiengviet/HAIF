#!/usr/bin/env node
import {readFileSync,writeFileSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {validate,attest,hash,classify,assertOracle,convertVerified,PROFILE} from './index.mjs';
const json=p=>JSON.parse(readFileSync(p,'utf8'));
const out=x=>console.log(JSON.stringify(x,null,2));
try {
  const [cmd,...a]=process.argv.slice(2);
  if(cmd==='verify'&&(a.length===4||a.length===5)) {
    const [recordFile,artifactFile,evidenceDir,trustFile,contextFile]=a;
    const envelope=json(recordFile), evidenceBytes=new Map();
    for(const e of envelope.record.evidence??[]) {
      if(!/^[a-f0-9]{64}$/.test(e.sha256))throw new Error('invalid evidence SHA');
      evidenceBytes.set(e.sha256,readFileSync(join(resolve(evidenceDir),e.sha256)));
    }
    const r=validate(envelope,{artifact:readFileSync(artifactFile),evidenceBytes,trust:json(trustFile),expected:contextFile?json(contextFile):undefined});
    out(r);process.exitCode=r.ok?0:2;
  } else if(cmd==='attest'&&a.length===5) {
    const [file,actor,role,keyPath,dest]=a;
    const envelope=json(file);
    envelope.approvals??=[];
    envelope.approvals.push(attest(envelope.record,actor,role,readFileSync(keyPath)));
    writeFileSync(dest,JSON.stringify(envelope,null,2)+'\n',{flag:'wx'});
  } else if(cmd==='hash'&&a.length===1) {
    console.log(hash(readFileSync(a[0])));
  } else if(cmd==='classify'&&a.length===1) {
    out({ceiling:classify(json(a[0]))});
  } else if(cmd==='convert'&&a.length===3) {
    const [converter,mode,input]=a;
    out(convertVerified(assertOracle(converter),input,mode));
  } else if(cmd==='profile'&&a.length===0) {
    out(PROFILE);
  } else {
    console.error('haif verify ENVELOPE ARTIFACT EVIDENCE_DIR TRUST [EXPECTED_CONTEXT] | attest ENVELOPE ACTOR owner|reviewer KEY OUT | hash FILE | classify DECISION | convert CONVERTER MODE TEXT | profile');
    process.exitCode=2;
  }
} catch(e){console.error('HAIF BLOCK:',e.message);process.exitCode=2;}
