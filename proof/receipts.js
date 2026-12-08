import { permitAt, policyLimit, readPolicy, successor } from '../clearance/decisions.js';
import { catalogScope, readManifest } from '../protocol/catalog.js';
import { signDocument, verifyDocument } from '../protocol/crypto.js';
import { enforce, exact, items, objectHash, time } from '../protocol/value.js';

function particulars(config, manifest, grant, policy, at) {
  const { body, total } = readManifest(config, manifest);
  const terms = permitAt(config, grant, policy, at);
  catalogScope(body, total, terms, grant);
  return {
    trust: body.trust, manifest: objectHash(manifest), grant: objectHash(grant),
    policy: objectHash(policy), epoch: readPolicy(config, policy).epoch,
    sender: body.sender, receiver: body.receiver, case: body.case, edition: body.edition,
    files: body.entries.length, bytes: total, published: at
  };
}

export function makeReceipt(config, receiver, manifest, grant, policy, at, secret) {
  const body = particulars(config, manifest, grant, policy, at);
  enforce(body.receiver === receiver.id, 'identity', '收件回执不能换机构签署');
  return signDocument('release', body, secret, receiver.verify);
}

export function validateReceipt(config, receiver, manifest, grant, policy, receipt) {
  const saved = verifyDocument('release', receipt, receiver.verify);
  enforce(saved && typeof saved === 'object', 'format', '回执正文有误');
  time(saved.published);
  const expected = particulars(config, manifest, grant, policy, saved.published);
  enforce(expected.receiver === receiver.id && objectHash(expected) === objectHash(saved),
    'integrity', '回执与实际封包、政策或机构不吻合');
  return saved;
}

export function verifyEvidence(config, receiver, evidence) {
  exact(evidence, ['manifest', 'grant', 'chain', 'receipt'], '归档收件证据');
  const { manifest, grant, chain, receipt } = evidence;
  const check = verifyDocument('release', receipt, receiver.verify);
  items(chain, policyLimit, '原政策链', 1);
  enforce(chain.length === check.epoch, 'sequence', '收件证据缺失原政策链');
  let previous = null;
  for (const document of chain) {
    successor(config, previous, document, check.published);
    previous = document;
  }
  return validateReceipt(config, receiver, manifest, grant, previous, receipt);
}
