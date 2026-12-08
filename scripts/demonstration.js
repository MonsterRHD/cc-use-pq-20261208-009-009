import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { identity } from '../protocol/crypto.js';
import { objectHash, saveJson } from '../protocol/value.js';
import { trustId } from '../clearance/trust.js';

export function arrange(root) {
  const authority = identity('ed25519');
  const author = identity('ed25519');
  const research = identity('ed25519');
  const institute = identity('ed25519');
  const lab = identity('ed25519');
  const instituteBox = identity('x25519');
  const labBox = identity('x25519');
  const config = {
    room: 'coop', authority: authority.public,
    senders: [
      { id: 'research', verify: research.public, classes: ['abstract', 'design', 'schedule'] },
      { id: 'workshop', verify: author.public, classes: ['abstract', 'budget', 'design'] }
    ],
    receivers: [
      { id: 'institute', verify: institute.public, box: instituteBox.public, classes: ['abstract', 'budget', 'design'] },
      { id: 'lab', verify: lab.public, box: labBox.public, classes: ['abstract', 'design', 'schedule'] }
    ]
  };
  const trust = trustId(config);
  const keys = {
    workshop: author.private, research: research.private, authority: authority.private,
    institute: institute.private, instituteBox: instituteBox.private, lab: lab.private, labBox: labBox.private
  };
  const source = join(root, 'materials');
  mkdirSync(source);
  const docs = {
    'abstract.txt': Buffer.from('SYNTHETIC ABSTRACT '.repeat(109)),
    'proposal.txt': Buffer.from('SYNTHETIC PROJECT PLAN '.repeat(160)),
    'followup.txt': Buffer.from('SYNTHETIC FOLLOW UP '.repeat(88))
  };
  for (const [file, data] of Object.entries(docs)) writeFileSync(join(source, file), data, { mode: 0o600 });
  return { keys, config, trust, source, docs };
}

export function grantTerms(caseId, changes = {}) {
  return {
    id: caseId + '-permit', sender: 'workshop', receiver: 'institute', case: caseId,
    edition: 1, classes: ['abstract', 'design'], maxBytes: 15000,
    start: 20, end: 120, ...changes
  };
}

export function policyTerms(before = null, revoked = [], effective = 10) {
  return {
    epoch: before ? before.body.epoch + 1 : 1,
    previous: before ? objectHash(before) : null, effective,
    revoked: [...revoked].sort()
  };
}

export const files = [
  { name: 'abstract.txt', class: 'abstract', chunk: 1024 },
  { name: 'proposal.txt', class: 'design', chunk: 2048 }
];

export function writeSetup(root, setup) {
  const { config, keys } = setup;
  saveJson(join(root, 'registry.json'), config);
  for (const [role, key] of Object.entries(keys)) saveJson(join(root, role + '.key.json'), { key });
}
