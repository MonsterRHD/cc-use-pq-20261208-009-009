import { issueGrant, issuePolicy } from '../clearance/decisions.js';
import { receiverOf, trustId } from '../clearance/trust.js';
import { identity } from '../protocol/crypto.js';
import { enforce, loadJson, saveJson } from '../protocol/value.js';
import { exportPack, pack } from '../publication/seal.js';
import { copyNeeded } from '../publication/transport.js';
import { verifyEvidence } from '../proof/receipts.js';

export const publisher = {
  keygen: {
    args: ['type', 'public', 'private'],
    run: ([type, pub, secret]) => {
      enforce(pub !== secret, 'usage', '公钥与私钥需要分别保存');
      const keys = identity(type);
      saveJson(pub, { key: keys.public });
      saveJson(secret, { key: keys.private });
      return { type, savedPublic: pub };
    }
  },
  trust: {
    args: ['registry'],
    run: ([registry]) => ({ trust: trustId(loadJson(registry)) })
  },
  grant: {
    args: ['registry', 'terms', 'key', 'out'],
    run: ([registry, terms, key, out]) => {
      const grant = issueGrant(loadJson(registry), loadJson(terms), loadJson(key).key);
      saveJson(out, grant);
      return { id: grant.body.id };
    }
  },
  policy: {
    args: ['registry', 'terms', 'key', 'out'],
    run: ([registry, terms, key, out]) => {
      const policy = issuePolicy(loadJson(registry), loadJson(terms), loadJson(key).key);
      saveJson(out, policy);
      return { epoch: policy.body.epoch };
    }
  },
  pack: {
    args: ['registry', 'grant', 'policy', 'now', 'files', 'source', 'key', 'out'],
    run: ([registry, grant, policy, now, files, directory, key, out], moment) => {
      return exportPack(out, pack(loadJson(registry), {
        grant: loadJson(grant), policy: loadJson(policy), now: moment(now),
        directory, files: loadJson(files), signingKey: loadJson(key).key
      }));
    }
  },
  resend: {
    args: ['source', 'destination', 'missing'],
    run: ([source, destination, missing]) => copyNeeded(source, destination, loadJson(missing))
  },
  verify: {
    args: ['registry', 'trust', 'receiver', 'proof'],
    run: ([registry, trust, receiver, proof]) => {
      const config = loadJson(registry);
      enforce(trustId(config) === trust, 'trust', '输入的身份表摘要与可信值不符');
      return verifyEvidence(config, receiverOf(config, receiver), loadJson(proof, 8 * 1024 * 1024));
    }
  }
};
