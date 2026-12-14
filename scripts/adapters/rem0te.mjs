// Offline bridge for a single approved Windows update. No device or network access.
import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import assert from 'node:assert/strict';

function wire(kind, record) {
  return Buffer.from('pr0tect/rem0te/v1/' + kind + '\n' +
    JSON.stringify(record, Object.keys(record).sort()));
}

function utc(value) {
  const date = new Date(value);
  assert.equal(date.toISOString().replace('.000Z', 'Z'), value);
  return date;
}

export function exportEvidence({ approval, approvalSignature, target, inventory, posture, update },
                               { approver, reporter, updateState, devicePatchState }) {
  const raw = wire('approval', approval);
  assert.equal(approver.asymmetricKeyType, 'ed25519');
  assert.equal(reporter.asymmetricKeyType, 'ed25519');
  assert(!createPublicKey(reporter).equals(approver));
  assert(verify(null, raw, approver, Buffer.from(approvalSignature, 'hex')));
  assert.equal(target.request, approval.request);
  assert.equal(target.tenant, approval.tenant);
  assert.equal(target.endpointId, approval.endpointId);
  assert.equal(inventory.endpointId, target.endpointId);
  assert.equal(posture.endpointId, target.endpointId);
  assert.equal(update.kb, approval.update);
  assert.equal(target.result.updates.length, 1);
  const result = target.result.updates[0];
  assert.equal(result.updateId, update.updateId);
  assert.equal(result.revision, update.revision);
  assert.equal(result.state, 'installed');
  assert.equal(target.status, 'SUCCEEDED');
  assert.equal(posture.scannedAt, inventory.patchScannedAt);
  assert.equal(typeof posture.reboot.pending, 'boolean');
  assert.equal(typeof inventory.rebootRequired, 'boolean');
  const resultAt = utc(target.resultAt);
  const start = utc(approval.approvedAt), end = utc(approval.expiresAt);
  assert(start <= resultAt && resultAt < end && end - start <= 86400000);
  const device = { ...target, resultAt };
  const outcome = updateState(update, device, posture);
  const state = devicePatchState({
    target: device, jobStatus: target.jobStatus, updates: [outcome],
    scan: { scannedAt: posture.scannedAt, rebootPending: posture.reboot.pending,
            managers: posture.managers },
    lastSeenAt: utc(inventory.liveSampledAt), staleMs: 86400000
  }, new Date()).state;
  const { collectedAt, patchScannedAt, lastBootAt, liveSampledAt, osBuild, osRevision } = inventory;
  const report = {
    approvalDigest: createHash('sha256').update(raw).digest('hex'),
    endpointId: inventory.endpointId, update: update.kb, installedAt: target.resultAt,
    collectedAt, patchScannedAt, lastBootAt, liveSampledAt, osBuild, osRevision,
    rebootRequired: inventory.rebootRequired || posture.reboot.pending,
    state, updateState: outcome.state
  };
  return { approval, approvalSignature, report,
           reportSignature: sign(null, wire('report', report), reporter).toString('hex') };
}
