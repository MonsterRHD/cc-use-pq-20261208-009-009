import assert from 'node:assert/strict';
import { test } from 'node:test';
import { installPolicy } from '../intake/lifecycle.js';
import { overview, readReleased, trail } from '../intake/view.js';
import { exportEvidence, audit } from '../proof/archive.js';
import { exchangeLedger } from '../proof/ledger.js';
import { verifyEvidence } from '../proof/receipts.js';
import { objectHash } from '../protocol/value.js';
import { prepare, refused } from './setup.js';

test('exported receipt is bound to historical policy, claims, institution, and exact original', t => {
  const s = prepare(t);
  const { db } = s.vault();
  const b = s.draft('receipt');
  s.accept(db, b);
  s.all(db, b);
  const second = s.next(s.policy, [], 23);
  installPolicy(db, second, 23);
  const released = s.done(db, b, 24);
  const original = exportEvidence(db, b.hash);
  const verifies = proof => verifyEvidence(s.config, s.config.receivers[0], proof);
  assert.deepEqual(verifies(original), released.receipt.body);
  assert.equal(verifies(original).policy, objectHash(second));
  assert.equal(verifies(original).published, 24);
  const amended = structuredClone(original);
  amended.receipt.body.published = 25;
  refused(() => verifies(amended), 'signature');
  refused(() => verifies({ ...original, chain: [second] }), 'sequence');
  refused(() => verifies({ ...original, chain: [second, s.policy] }), 'sequence');
  refused(() => verifies({ ...original, grant: s.grant('other') }), 'scope');
  refused(() => verifyEvidence(s.config, s.config.receivers[1], original), 'signature');
  const third = s.next(second, [objectHash(b.grant)], 28);
  installPolicy(db, third, 28);
  assert.deepEqual(exportEvidence(db, b.hash), original);
  assert.equal(overview(db).policy.epoch, 3);
  assert.equal(audit(db).policies, 3);
});

test('ledger retains phase-specific accounting for several senders and real discard', t => {
  const s = prepare(t);
  const { db } = s.vault();
  const a = s.draft('ledger-a');
  const b = s.draft('ledger-b', { sender: 'research' });
  const initial = s.accept(db, a);
  const other = s.accept(db, b);
  s.all(db, a, 22);
  s.all(db, b, 22, [b.packets[0], b.packets[0]]);
  const during = exchangeLedger(db);
  assert.equal(during.total.active, 2);
  assert.equal(during.total.reserved, initial.reserved + other.reserved);
  assert.equal(during.total.pieces, a.packets.length + 1);
  assert.equal(during.total.stored, initial.reserved + Buffer.from(b.packets[0].data, 'base64').length);
  s.done(db, a, 23);
  const next = s.next(s.policy, [objectHash(b.grant)], 24);
  installPolicy(db, next, 24);
  const end = exchangeLedger(db);
  assert.equal(end.total.receivedBytes, during.total.stored);
  assert.equal(end.total.peakStored, during.total.stored);
  assert.equal(end.total.peakReservation, during.total.reserved);
  assert.equal(end.total.reserved, 0);
  assert.equal(end.total.active, 0);
  assert.equal(end.total.revoked, 1);
  assert.equal(end.total.released, 1);
  assert.equal(end.total.releasedBytes, s.docs['abstract.txt'].length + s.docs['proposal.txt'].length);
  assert.deepEqual(end.senders.map(row => [row.sender, row.released, row.revoked]), [
    ['research', 0, 1], ['workshop', 1, 0]
  ]);
  const first = trail(db, 0, 3);
  assert.equal(first.entries.length, 3);
  assert.equal(first.next, first.entries.at(-1).seq);
  const later = trail(db, first.next, 50);
  assert.equal(later.next, null);
  assert(later.entries.every(row => row.seq > first.next));
  assert(later.entries.some(row => row.kind === 'revoked' && row.detail.discardedPieces === 1));
  assert.deepEqual(audit(db).ledger, end.total);
});

test('read and independent audit flag local data corruption after genuine receipt', t => {
  const s = prepare(t);
  const { db } = s.vault();
  const bundle = s.draft('audit-change');
  s.accept(db, bundle);
  s.all(db, bundle);
  s.done(db, bundle);
  const stored = readReleased(db, bundle.hash, 'abstract.txt');
  assert.deepEqual(stored, s.docs['abstract.txt']);
  assert.equal(audit(db).valid, true);
  const rewritten = Buffer.from(stored);
  rewritten[0] = 0;
  db.prepare("UPDATE files SET contents=? WHERE transfer=? AND filename='abstract.txt'")
    .run(rewritten, bundle.hash);
  refused(() => readReleased(db, bundle.hash, 'abstract.txt'), 'integrity');
  refused(() => audit(db), 'integrity');
  assert.equal(exportEvidence(db, bundle.hash).receipt.body.files, 2);
});

test('independent replay checks stored accounting history', t => {
  const s = prepare(t);
  const { db } = s.vault();
  const pending = s.draft('ledger-corruption');
  s.accept(db, pending);
  s.all(db, pending, 22, pending.packets.slice(0, 2));
  const current = exchangeLedger(db);
  assert.equal(current.total.pieces, 2);
  assert.equal(current.total.peakStored, overview(db).quarantine.encryptedBytes);
  db.prepare("UPDATE events SET detail=json_set(detail,'$.bytes',29) WHERE kind='piece' AND seq=(SELECT max(seq) FROM events)").run();
  refused(() => exchangeLedger(db), 'integrity');
  refused(() => audit(db), 'integrity');
});
