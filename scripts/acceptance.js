import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { arrange, files, grantTerms, policyTerms, writeSetup } from './demonstration.js';
import { loadJson, objectHash, saveJson } from '../protocol/value.js';

const root = mkdtempSync(join(process.env.VAULT_TEMP_DIR || tmpdir(), 'research-acceptance-'));
const path = file => join(root, file);
function cli(command, ...args) {
  const result = spawnSync(process.execPath, ['bin/room.js', command, ...args.map(String)],
    { encoding: 'utf8', timeout: 6000 });
  if (result.status !== 0) throw new Error(command + ': ' + (result.stderr || result.error));
  return JSON.parse(result.stdout);
}

try {
  const setup = arrange(root);
  writeSetup(root, setup);
  saveJson(path('terms.json'), grantTerms('case-alpha'));
  saveJson(path('revoke-terms.json'), grantTerms('case-bridge'));
  saveJson(path('policy-terms.json'), policyTerms());
  saveJson(path('files.json'), files);
  saveJson(path('limits.json'), { bytes: 20000, transfers: 4 });
  const reg = path('registry.json');
  const db = path('receiver.sqlite');
  const signer = path('authority.key.json');
  const box = path('instituteBox.key.json');
  const receiver = path('institute.key.json');
  const author = path('workshop.key.json');
  assert.equal(cli('trust', reg).trust, setup.trust);
  cli('init', db, reg, setup.trust, 'institute', path('limits.json'));
  cli('policy', reg, path('policy-terms.json'), signer, path('p1.json'));
  cli('install', db, path('p1.json'), 10);
  cli('grant', reg, path('terms.json'), signer, path('g1.json'));
  cli('grant', reg, path('revoke-terms.json'), signer, path('g2.json'));
  const offer = path('package');
  const withdrawal = path('withdrawal');
  const good = cli('pack', reg, path('g1.json'), path('p1.json'), 20, path('files.json'), setup.source, author, offer);
  const hold = cli('pack', reg, path('g2.json'), path('p1.json'), 20, path('files.json'), setup.source, author, withdrawal);
  cli('admit', db, offer, 21);
  cli('admit', db, withdrawal, 22);
  const firstPage = cli('receive-folder', db, offer, good.manifest, 23, box, 0, 2);
  assert.equal(firstPage.results.length, 2);
  assert.equal(firstPage.next, 2);
  const partial = cli('progress', db, good.manifest);
  assert.equal(partial.state, 'staged');
  assert.equal(partial.missing.length, good.pieces - 2);
  assert.equal(cli('receive', db, join(offer, 'piece-000.json'), 24, box).replayed, true);
  cli('receive', db, join(withdrawal, 'piece-000.json'), 25, box);
  saveJson(path('next.json'), policyTerms(loadJson(path('p1.json')), [objectHash(loadJson(path('g2.json')))], 26));
  cli('policy', reg, path('next.json'), signer, path('p2.json'));
  assert.deepEqual(cli('install', db, path('p2.json'), 26).purged, [hold.manifest]);
  assert.equal(cli('progress', db, hold.manifest).state, 'revoked');
  cli('receive-folder', db, offer, good.manifest, 27, box, firstPage.next, 50);
  const published = cli('release', db, good.manifest, 28, box, receiver);
  assert.equal(published.replayed, false);
  assert.equal(cli('release', db, good.manifest, 29, box, receiver).replayed, true);
  cli('extract', db, good.manifest, 'proposal.txt', path('received.txt'));
  assert.deepEqual(readFileSync(path('received.txt')), setup.docs['proposal.txt']);
  cli('evidence', db, good.manifest, path('proof.json'));
  const proof = cli('verify', reg, setup.trust, 'institute', path('proof.json'));
  assert.deepEqual(proof, published.receipt.body);
  const audit = cli('audit', db);
  assert.equal(audit.valid, true);
  const end = cli('overview', db);
  assert.equal(end.quarantine.reserved, 0);
  assert.equal(end.releases.publications, 1);
  const ledger = cli('ledger', db).total;
  console.log(JSON.stringify({
    released: audit.transfers.released, revoked: audit.transfers.revoked, proofEpoch: proof.epoch,
    files: proof.files, plaintextBytes: proof.bytes, validPieces: ledger.pieces,
    peakReservation: ledger.peakReservation, finalStored: end.quarantine.encryptedBytes
  }));
} finally {
  rmSync(root, { recursive: true, force: true });
}
