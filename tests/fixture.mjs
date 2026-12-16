import {generateKeyPairSync} from 'node:crypto';
import {attest,hash,PROFILE} from '../src/index.mjs';
export function fixture(profiles=['code']) {
  const owner=generateKeyPairSync('ed25519'), reviewer=generateKeyPairSync('ed25519');
  const keys={owner,reviewer};
  const trust=Object.fromEntries(Object.entries(keys).map(([name,k])=>[name,{roles:[name],publicKey:k.publicKey.export({type:'spki',format:'pem'})}]));
  const artifact=Buffer.from('example proof-of-concept output');
  const kinds=[...new Set(profiles.flatMap(p=>PROFILE.profiles[p]))];
  const evidenceBytes=new Map();
  const evidence=kinds.map(kind=>{const bytes=Buffer.from('synthetic demo evidence for '+kind),sha256=hash(bytes);evidenceBytes.set(sha256,bytes);return {kind,sha256,status:'pass',method:'synthetic unit test fixture, not production evidence'};});
  const record={
    schema:'haif-record/1',policy:PROFILE.id,project:'demo-project',createdAt:new Date(Date.now()-1000).toISOString(),expiresAt:new Date(Date.now()+86400000).toISOString(),taskId:'DEMO-1',description:'Synthetic code artifact',owner:'owner',reviewer:'reviewer',
    profiles,tier:1,decision:{structuredness:'high',verifiability:'high',consequence:'low',capability:'unproven'},
    delegationReason:'Human drives, AI assists',rollbackPlan:'Return to previous reviewed artifact',validationMinutes:15,
    provenance:{aiUsed:true,model:'demo',modelVersion:'synthetic',promptDigest:hash('demo prompt'),sourceRevision:'demo-rev',inputsDigest:hash('demo inputs')},
    artifactSha256:hash(artifact),validation:{status:'pass',total:1,reviewed:1,critical:0,errors:0},
    core:{profile:PROFILE.id,oracleVersion:PROFILE.oracle.version,oracleSha256:PROFILE.oracle.sha256,ambiguityPolicy:'retain-original-and-candidates'},
    evidence
  };
  const seal=()=>({record,approvals:['owner','reviewer'].map(role=>attest(record,role,role,keys[role].privateKey))});
  return {record,keys,seal,options:{artifact,evidenceBytes,trust,expected:{project:record.project,taskId:record.taskId,sourceRevision:record.provenance.sourceRevision,requiredProfiles:[...profiles],maxTier:4,minimumConsequence:'low'}}};
}
