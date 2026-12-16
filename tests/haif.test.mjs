import test from 'node:test';
import assert from 'node:assert/strict';
import {classify,transition,validate,enforce,hash,canonical,PROFILE} from '../src/index.mjs';
import {fixture} from './fixture.mjs';
const passes=(f)=>assert.equal(validate(f.seal(),f.options).ok,true);
function blocked(f,code,env=f.seal()) {const r=validate(env,f.options);assert.equal(r.ok,false);assert.ok(r.issues.some(x=>x.startsWith(code)),JSON.stringify(r));}
test('valid signed artifact',()=>{const f=fixture();passes(f);enforce(f.seal(),f.options);});
test('actual bytes required and bound',()=>{const f=fixture();delete f.options.artifact;blocked(f,'ARTIFACT_REQUIRED');f.options.artifact=Buffer.from('modified');blocked(f,'ARTIFACT_HASH');});
test('owner and reviewer independent',()=>{const f=fixture();f.record.reviewer='owner';blocked(f,'INDEPENDENT_REVIEWER');});
test('key duplication',()=>{const f=fixture();f.options.trust.reviewer.publicKey=f.options.trust.owner.publicKey;blocked(f,'DISTINCT_KEYS');});
test('signature tamper / role swap',()=>{const f=fixture();const env=f.seal();env.record.description='changed';blocked(f,'OWNER_SIGNATURE',env);});
test('missing reviewer signature',()=>{const f=fixture();const e=f.seal();e.approvals.pop();blocked(f,'REVIEW_SIGNATURE',e);});
test('untrusted reviewer',()=>{const f=fixture();delete f.options.trust.reviewer;blocked(f,'REVIEW_SIGNATURE');});
test('evidence bytes tamper',()=>{const f=fixture();f.options.evidenceBytes.set(f.record.evidence[0].sha256,Buffer.from('fake'));blocked(f,'EVIDENCE_HASH');});
test('required evidence missing',()=>{const f=fixture();f.record.evidence=f.record.evidence.filter(e=>e.kind!=='tests');blocked(f,'MISSING_EVIDENCE:tests');});
test('failed check',()=>{const f=fixture();f.record.evidence[0].status='fail';blocked(f,'EVIDENCE');});
test('duplicate check',()=>{const f=fixture();f.record.evidence.push(f.record.evidence[0]);blocked(f,'EVIDENCE');});
test('unknown profile / empty profile',()=>{const f=fixture();f.record.profiles=['fake'];blocked(f,'UNKNOWN_PROFILE');f.record.profiles=[];blocked(f,'PROFILES');});
test('unclassified or out of tier',()=>{const f=fixture();f.record.tier=2;blocked(f,'TIER_CEILING');});
test('AI restricted means no AI',()=>{const f=fixture();f.record.tier=0;blocked(f,'AI_RESTRICTED');});
test('AI provenance mandatory',()=>{const f=fixture();delete f.record.provenance.model;blocked(f,'AI_PROVENANCE');});
test('validation capacity and full review required',()=>{const f=fixture();f.record.validationMinutes=0;blocked(f,'DELEGATION_PLAN');f.record.validation.reviewed=0;blocked(f,'FULL_REVIEW');});
test('critical errors blocked',()=>{const f=fixture();f.record.validation.critical=1;blocked(f,'VALIDATION');});
test('core oracle pin, ambiguity and tier cap',()=>{const f=fixture(['cvnss4','base27','trit','ring']);passes(f);f.record.core.oracleSha256=hash('wrong');blocked(f,'ORACLE_PIN');f.record.core.ambiguityPolicy='silent';blocked(f,'AMBIGUITY_POLICY');f.record.decision.capability='mature';f.record.tier=3;blocked(f,'TIER_CEILING');});
test('classification examples from matrix',()=>{
  assert.equal(classify({structuredness:'high',verifiability:'high',consequence:'low',capability:'mature'}),4);
  assert.equal(classify({structuredness:'high',verifiability:'high',consequence:'high',capability:'established'}),2);
  assert.equal(classify({structuredness:'low',verifiability:'high',consequence:'high',capability:'mature'}),0);
  assert.throws(()=>classify({structuredness:'constructor'}));
});
const clean=()=>({reviewed:100,errors:0,critical:0});
test('graduation only after evidence; demotion immediate',()=>{
  const opts={capacity:true,approved:true,requested:2};
  assert.equal(transition(1,[clean(),clean()],opts),1);
  assert.equal(transition(1,[clean(),clean(),clean()],opts),2);
  assert.equal(transition(2,[{reviewed:10,errors:1,critical:1}],{...opts,requested:2}),1);
  assert.equal(transition(2,[clean()],{...opts,capacity:false}),1);
  assert.equal(transition(3,Array.from({length:8},clean),{...opts,requested:4}),4);
  assert.throws(()=>transition(1,[{reviewed:0,errors:0,critical:0}],opts));
});
test('higher tier history and human competence',()=>{
  const f=fixture();f.record.decision.capability='emerging';f.record.tier=2;
  f.record.history={taskType:'code',previousTier:1,cycles:[clean(),clean(),clean()],approved:true,capacity:true};
  f.record.competence={exercise:'human-only coding calibration',nextDue:'2099-01-01'};
  const b=Buffer.from('synthetic prior cycle logs'),sha256=hash(b);
  f.record.evidence.push({kind:'capability-history',status:'pass',method:'reviewed history',sha256});f.options.evidenceBytes.set(sha256,b);
  passes(f);f.record.history.cycles.pop();blocked(f,'PROMOTION');f.record.history.cycles.push(clean());f.record.competence.nextDue='2000-01-01';blocked(f,'COMPETENCE');
});
test('canonical JSON deterministic / reject malformed',()=>{assert.equal(canonical({b:1,a:2}),'{"a":2,"b":1}');assert.throws(()=>canonical(NaN));assert.throws(()=>canonical([,]));assert.throws(()=>{PROFILE.oracle.baseRows=0;});});
test('approval validity window and context binding',()=>{
  const f=fixture();
  f.options.expected={project:'demo-project',taskId:'DEMO-1',sourceRevision:'demo-rev',requiredProfiles:['code'],maxTier:1,minimumConsequence:'low'};passes(f);
  f.options.expected.taskId='OTHER';blocked(f,'CONTEXT_MISMATCH');
  f.options.expected.taskId='DEMO-1';f.record.expiresAt='2000-01-01';blocked(f,'APPROVAL_WINDOW');
});

test('trusted release context prevents profile and risk downgrades',()=>{const f=fixture();passes(f);f.options.expected.requiredProfiles=['code','cvnss4'];blocked(f,'CONTEXT_PROFILE');f.options.expected.requiredProfiles=['code'];f.options.expected.maxTier=0;blocked(f,'CONTEXT_RISK');f.options.expected.maxTier=4;f.options.expected.minimumConsequence='high';blocked(f,'CONTEXT_RISK');delete f.options.expected;assert.throws(()=>enforce(f.seal(),f.options),/EXPECTED_CONTEXT/);});
