import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, mkdirSync, writeFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fixture} from './fixture.mjs';
test('CLI exit codes, evidence files and tampering',()=>{
  const f=fixture(),dir=mkdtempSync(join(tmpdir(),'haif-test-'));
  try{
    const artifact=join(dir,'artifact'), envelope=join(dir,'envelope.json'), trust=join(dir,'trust.json'), context=join(dir,'context.json'), evidence=join(dir,'evidence');
    mkdirSync(evidence);for(const [sha,b] of f.options.evidenceBytes)writeFileSync(join(evidence,sha),b);
    writeFileSync(artifact,f.options.artifact);writeFileSync(envelope,JSON.stringify(f.seal()));writeFileSync(trust,JSON.stringify(f.options.trust));writeFileSync(context,JSON.stringify(f.options.expected));
    const run=()=>spawnSync(process.execPath,['src/cli.mjs','verify',envelope,artifact,evidence,trust,context],{encoding:'utf8'});
    let r=run();assert.equal(r.status,0,r.stderr);assert.equal(JSON.parse(r.stdout).decision,'PASS');
    writeFileSync(artifact,'modified');r=run();assert.equal(r.status,2);assert.match(r.stdout,/ARTIFACT_HASH/);
    rmSync(join(evidence,f.record.evidence[0].sha256));r=run();assert.equal(r.status,2);assert.match(r.stderr,/BLOCK/);
  }finally{rmSync(dir,{recursive:true,force:true});}
});
