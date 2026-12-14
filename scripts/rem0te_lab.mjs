import { stripTypeScriptTypes } from 'node:module';
import { readFileSync } from 'node:fs';
import { createHash, createPublicKey, generateKeyPairSync } from 'node:crypto';
import assert from 'node:assert/strict';
import { exportEvidence } from './adapters/rem0te.mjs';

// Load only the reviewed pure functions. The schema validators require the full API.
async function load(name, hash, select = text => text) {
  const source = readFileSync(process.argv[2] + '/apps/api/src/patching/' + name + '.ts','utf8');
  assert.equal(createHash('sha256').update(source).digest('hex'), hash);
  const code = stripTypeScriptTypes(select(source));
  return import('data:text/javascript;base64,' + Buffer.from(code).toString('base64'));
}
const { devicePatchState } = await load('device-state','b6bb5a8aaebe4065bce203c4678149509b55a6c08f2e8d98c874f65c8a43aff3');
const { updateState } = await load('posture','058c7e398c0f97e4a4c65a164c1408c16ab7b12aacfa6ca76da99208958c5b09',
  text => text.match(/^export const idKey = .*$/m)[0] + '\n' + text.slice(text.indexOf('export function updateState')));
const { approval, approvalSignature, inventory, installedAt, key } = JSON.parse(readFileSync(0,'utf8'));
const approver = createPublicKey(key);
const { privateKey: reporter, publicKey } = generateKeyPairSync('ed25519');
const update = { updateId:'00000000-0000-4000-8000-000000000001',revision:1,kb:'KB1234567' };
const target = { endpointId:'node-1',tenant:'atlas',request:'job-1',resultAt:installedAt,
  status:'SUCCEEDED',jobStatus:'COMPLETED',result:{ updates:[{ ...update,state:'installed' }] } };
const posture = { endpointId:'node-1',scannedAt:inventory.patchScannedAt,updates:[],managers:[],
  history:[{ ...update,operation:'install',result:'succeeded' }],reboot:{ pending:false } };
function packet(patch = {}) {
  return exportEvidence({ approval, approvalSignature, inventory, target, posture, update, ...patch },
                        { approver, reporter, devicePatchState, updateState });
}
assert.throws(() => packet({ approvalSignature:'00'.repeat(64) }));
assert.throws(() => packet({ target:{ ...target,request:'job-2' } }));
assert.throws(() => packet({ posture:{ ...posture,endpointId:'other' } }));
console.log(JSON.stringify({ pin:publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex'),
  packets:[packet(),packet({ posture:{ ...posture,history:[] } }),
    packet({ posture:{ ...posture,updates:[update] } }),
    packet({ posture:{ ...posture,reboot:{pending:true} } }),
    packet({ inventory:{ ...inventory,collectedAt:'2020-01-01T00:00:00Z' } })] }));
