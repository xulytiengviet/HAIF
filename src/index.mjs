import {createHash, sign, verify, createPublicKey} from 'node:crypto';
import {PROFILE} from './core.mjs';
export * from './core.mjs';
export const VERSION='0.1.0';
const SHA=/^[a-f0-9]{64}$/;
const id=x=>typeof x==='string'&&x.trim().length>0&&x.length<=256;
const natural=x=>Number.isSafeInteger(x)&&x>=0;
const own=(o,k)=>Object.hasOwn(o,k);
export function hash(bytes) {return createHash('sha256').update(bytes).digest('hex');}
// Canonical, JSON-only, sorted object keys; rejects non-finite and non-JSON data.
export function canonical(x) {
  if(x===null||typeof x==='boolean'||typeof x==='string')return JSON.stringify(x);
  if(typeof x==='number'&&Number.isFinite(x))return JSON.stringify(x);
  if(Array.isArray(x)){
    if(Object.keys(x).length!==x.length)throw new TypeError('sparse/extended array');
    return '['+x.map(canonical).join(',')+']';
  }
  if(x&&Object.getPrototypeOf(x)===Object.prototype) {
    return '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canonical(x[k])).join(',')+'}';
  }
  throw new TypeError('not canonical JSON');
}
export function digest(record){return hash(canonical(record));}
const ranks={low:0,medium:1,high:2};
const caps={unproven:0,emerging:1,established:2,mature:3};
const tiers=[0,1,2,3,4];
// 0 = AI-restricted. Unspecified matrix cells conservatively capped.
export function classify({structuredness:s,verifiability:v,consequence:c,capability:d}) {
  if(!own(ranks,s)||!own(ranks,v)||!own(ranks,c)||!own(caps,d))throw new TypeError('invalid decision dimensions');
  if(s==='low'||v==='low'||d==='unproven')return c==='high'?0:1;
  if(d==='emerging')return c==='high'?0:c==='medium'?1:2;
  if(s==='high'&&v==='high')return d==='mature'?[4,3,2][ranks[c]]:[3,2,2][ranks[c]];
  if(s==='high'&&v==='medium')return [3,2,1][ranks[c]];
  return [2,2,1][ranks[c]];
}
// Local extension: explicit reviewed-output counts, evidence thresholds, and full review at high consequence.
export const PROMOTION=Object.freeze({1:{cycles:3,errorRate:.05},2:{cycles:5,errorRate:.02},3:{cycles:8,errorRate:.01}});
export function transition(current, cycles, {capacity,approved,requested,ceiling=4}={}) {
  if(!tiers.includes(current)||!tiers.includes(requested)||!tiers.includes(ceiling)||!Array.isArray(cycles)||typeof capacity!=='boolean'||typeof approved!=='boolean')throw new TypeError('transition input');
  const effective=Math.min(current,ceiling);
  const rule=PROMOTION[current]??{cycles:8,errorRate:.01};
  const valid=cycles.every(x=>natural(x.reviewed)&&x.reviewed>0&&natural(x.errors)&&x.errors<=x.reviewed&&natural(x.critical)&&x.critical<=x.errors);
  if(!valid)throw new TypeError('cycle metrics');
  const tail=cycles.slice(-2);
  if(!capacity||cycles.some(x=>x.critical>0)||(tail.length===2&&tail.every(x=>x.errors/x.reviewed>rule.errorRate)))return Math.max(0,effective-1);
  if(requested<=effective)return requested;
  const window=cycles.slice(-rule.cycles);
  if(effective<current||current===0||current===4||requested!==current+1||requested>ceiling||!approved||window.length<rule.cycles)return effective;
  const totals=window.reduce((a,x)=>[a[0]+x.errors,a[1]+x.reviewed],[0,0]);
  return totals[0]/totals[1]<=rule.errorRate?requested:effective;
}
function signaturePayload(record,actor,role) {return canonical({domain:'haif-approval/1',recordDigest:digest(record),actor,role});}
export function attest(record,actor,role,privateKey) {
  if(!id(actor)||!['owner','reviewer'].includes(role))throw new TypeError('approval');
  return {actor,role,signature:sign(null,Buffer.from(signaturePayload(record,actor,role)),privateKey).toString('base64')};
}
function approvalValid(record,approval,trust,role,actor) {
  try{
    if(approval?.role!==role||approval.actor!==actor||!own(trust,actor))return false;
    const entry=trust[actor];
    if(!entry?.roles?.includes(role))return false;
    const key=createPublicKey(entry.publicKey);
    if(key.asymmetricKeyType!=='ed25519')return false;
    const sig=Buffer.from(approval.signature,'base64');
    return sig.length===64&&verify(null,Buffer.from(signaturePayload(record,actor,role)),key,sig);
  }catch{return false;}
}
export function validate(envelope,{artifact, evidenceBytes, trust, expected, now=new Date()}={}) {
  const issues=[];
  const need=(ok,code)=>{if(!ok)issues.push(code);};
  try{
    const r=envelope.record;
    canonical(r);
    need(r.schema==='haif-record/1'&&r.policy===PROFILE.id,'POLICY');
    need(id(r.project)&&id(r.taskId)&&id(r.owner)&&id(r.reviewer)&&id(r.description),'ACCOUNTABILITY');
    need(r.owner!==r.reviewer,'INDEPENDENT_REVIEWER');
    const created=Date.parse(r.createdAt),expires=Date.parse(r.expiresAt),current=now.getTime();
    need(Number.isFinite(created)&&Number.isFinite(expires)&&created<=current&&current<expires&&expires-created<=30*86400000,'APPROVAL_WINDOW');
    if(expected){
      need(id(expected.project)&&id(expected.taskId)&&id(expected.sourceRevision)&&
        Array.isArray(expected.requiredProfiles)&&expected.requiredProfiles.length>0&&expected.requiredProfiles.every(p=>own(PROFILE.profiles,p))&&
        tiers.includes(expected.maxTier)&&own(ranks,expected.minimumConsequence),'EXPECTED_CONTEXT');
      need(expected.project===r.project&&expected.taskId===r.taskId&&expected.sourceRevision===r.provenance?.sourceRevision,'CONTEXT_MISMATCH');
      need(Array.isArray(r.profiles)&&expected.requiredProfiles?.every(p=>r.profiles.includes(p)),'CONTEXT_PROFILE');
      need(r.tier<=expected.maxTier&&ranks[r.decision?.consequence]>=ranks[expected.minimumConsequence],'CONTEXT_RISK');
    }

    need(trust&&typeof trust==='object','TRUST_REQUIRED');
    need(id(r.provenance?.sourceRevision)&&id(r.provenance?.inputsDigest)&&SHA.test(r.provenance.inputsDigest),'PROVENANCE');
    need(typeof r.provenance?.aiUsed==='boolean','AI_DISCLOSURE');
    if(r.provenance?.aiUsed)need(id(r.provenance.model)&&id(r.provenance.modelVersion)&&SHA.test(r.provenance.promptDigest),'AI_PROVENANCE');
    need(id(r.delegationReason)&&id(r.rollbackPlan)&&natural(r.validationMinutes)&&r.validationMinutes>0,'DELEGATION_PLAN');
    need(Array.isArray(r.profiles)&&r.profiles.length>0&&new Set(r.profiles).size===r.profiles.length,'PROFILES');
    const requestedProfiles=Array.isArray(r.profiles)?r.profiles:[];
    const required=new Set();
    for(const p of requestedProfiles){
      need(own(PROFILE.profiles,p),'UNKNOWN_PROFILE:'+p);
      if(own(PROFILE.profiles,p))for(const e of PROFILE.profiles[p])required.add(e);
    }
    const highImpact=requestedProfiles.some(p=>['cvnss4','base27','trit','ring'].includes(p));
    const ceiling=classify(r.decision);
    // Changes to mathematical/linguistic core need full independent review, not sampling.
    const max=highImpact?Math.min(2,ceiling):ceiling;
    need(tiers.includes(r.tier)&&r.tier<=max,'TIER_CEILING');
    if(r.tier===0)need(r.provenance.aiUsed===false,'AI_RESTRICTED');
    if(r.tier>=2){
      // Capability is task-specific. Signed envelope binds historical evidence as well.
      need(id(r.history?.taskType)&&Array.isArray(r.history?.cycles)&&tiers.includes(r.history?.previousTier),'HISTORY_REQUIRED');
      need(r.history?.previousTier>=1&&r.history.cycles.length>0&&transition(r.history.previousTier,r.history.cycles,{capacity:r.history.capacity,approved:r.history.approved,requested:r.tier,ceiling:max})>=r.tier,'PROMOTION');
      required.add('capability-history');
      need(id(r.competence?.exercise)&&Number.isFinite(Date.parse(r.competence?.nextDue))&&Date.parse(r.competence.nextDue)>=now.getTime(),'COMPETENCE');
    }
    const v=r.validation;
    need(v?.status==='pass'&&natural(v?.reviewed)&&natural(v?.total)&&v.total>0&&v.reviewed<=v.total&&v.critical===0&&v.errors===0,'VALIDATION');
    if(r.tier<=2||r.decision.consequence==='high'||highImpact)need(v.reviewed===v.total,'FULL_REVIEW');
    if(r.tier===3)need(v.reviewed/v.total>=.2&&v.automatedChecks===true,'SAMPLING');
    if(r.tier===4)need(v.automatedChecks===true&&id(v.boundary)&&id(v.auditPlan)&&v.reviewed>0,'BOUNDED');
    need(Buffer.isBuffer(artifact)||artifact instanceof Uint8Array,'ARTIFACT_REQUIRED');
    if(artifact instanceof Uint8Array)need(SHA.test(r.artifactSha256)&&hash(artifact)===r.artifactSha256,'ARTIFACT_HASH');
    need(Array.isArray(r.evidence)&&r.evidence.length>0,'EVIDENCE_REQUIRED');
    const seen=new Set();
    for(const e of r.evidence??[]){
      need(id(e.kind)&&!seen.has(e.kind)&&e.status==='pass'&&SHA.test(e.sha256)&&id(e.method),'EVIDENCE:'+e.kind);
      seen.add(e.kind);
      const bytes=evidenceBytes?.get(e.sha256);
      need(bytes instanceof Uint8Array&&hash(bytes)===e.sha256,'EVIDENCE_HASH:'+e.kind);
    }
    for(const kind of required)need(seen.has(kind),'MISSING_EVIDENCE:'+kind);
    if(requestedProfiles.includes('cvnss4')){
      need(r.core?.oracleSha256===PROFILE.oracle.sha256&&r.core?.oracleVersion===PROFILE.oracle.version,'ORACLE_PIN');
      need(r.core?.ambiguityPolicy==='retain-original-and-candidates','AMBIGUITY_POLICY');
    }
    if(highImpact)need(r.core?.profile===PROFILE.id,'CORE_PROFILE');
    need(Array.isArray(envelope.approvals),'APPROVALS');
    const approvals=envelope.approvals??[];
    need(approvals.some(a=>approvalValid(r,a,trust,'owner',r.owner)),'OWNER_SIGNATURE');
    need(approvals.some(a=>approvalValid(r,a,trust,'reviewer',r.reviewer)),'REVIEW_SIGNATURE');
    // Reject same public key even if actor IDs differ.
    if(trust&&own(trust,r.owner)&&own(trust,r.reviewer)) {
      const keyId=a=>createPublicKey(trust[a].publicKey).export({format:'der',type:'spki'}).toString('hex');
      need(keyId(r.owner)!==keyId(r.reviewer),'DISTINCT_KEYS');
    }
  }catch(e){issues.push('INVALID_RECORD:'+e.message);}
  return {ok:issues.length===0, decision:issues.length?'BLOCK':'PASS', issues};
}
export function enforce(envelope,options){if(!options?.expected)throw new Error('HAIF BLOCK: EXPECTED_CONTEXT');const result=validate(envelope,options);if(!result.ok)throw Object.assign(new Error('HAIF BLOCK: '+result.issues.join(', ')),{result});return result;}
