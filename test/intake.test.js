import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { writeFileSync } from 'node:fs';
import { inventory, pendingPlan } from '../intake/inventory.js';
import { cancel } from '../intake/lifecycle.js';
import { receive } from '../intake/stage.js';
import { overview, progress, readReleased, trail } from '../intake/view.js';
import { audit, exportEvidence } from '../proof/archive.js';
import { exchangeLedger } from '../proof/ledger.js';
import { exportPack } from '../publication/seal.js';
import { receiveFolder } from '../publication/transport.js';
import { prepare, refused } from './setup.js';

test('out-of-order pieces persist across restarts and release an atomic two-file result', t => {
  const s = prepare(t);
  const { db, path } = s.vault();
  const record = s.draft('resume');
  const initial = s.accept(db, record);
  assert.equal(initial.reserved, record.manifest.body.entries.reduce((n, entry) => n + entry.bytes, 0) +
    28 * record.packets.length);
  assert.equal(s.accept(db, record).replayed, true);
  const last = record.packets.at(-1);
  const result = receive(db, last, 22, s.keys.instituteBox);
  assert.equal(result.replayed, false);
  assert.equal(receive(db, last, 22, s.keys.instituteBox).replayed, true);
  assert.equal(progress(db, record.hash).arrived, 1);
  assert.equal(progress(db, record.hash).missing.length, record.packets.length - 1);
  refused(() => s.done(db, record), 'incomplete');
  refused(() => readReleased(db, record.hash, 'proposal.txt'), 'state');
  refused(() => exportEvidence(db, record.hash), 'state');
  assert.equal(overview(db).quarantine.encryptedBytes, Buffer.from(last.data, 'base64').length);
  s.close(db);
  const reopened = s.load(path);
  const rest = record.packets.slice(0, -1).reverse();
  assert.equal(s.all(reopened, record, 25, rest).every(x => !x.replayed), true);
  const full = progress(reopened, record.hash);
  assert.equal(full.arrived, record.packets.length);
  assert.deepEqual(full.missing, []);
  assert.equal(full.state, 'staged');
  const released = s.done(reopened, record, 30);
  assert.equal(released.replayed, false);
  for (const [name, source] of Object.entries(s.docs).slice(0, 2)) {
    assert.deepEqual(readReleased(reopened, record.hash, name), source);
  }
  assert.equal(overview(reopened).releases.publications, 1);
  assert.equal(overview(reopened).quarantine.encryptedBytes, 0);
  assert.deepEqual(s.done(reopened, record, 31).receipt, released.receipt);
  assert.equal(exchangeLedger(reopened).total.pieces, record.packets.length);
});

test('different publications of the same edition require closing earlier unfinished custody', t => {
  const s = prepare(t);
  const { db } = s.vault();
  const before = s.draft('edition-identity');
  const rewrapped = s.draft('edition-identity');
  const nextEdition = s.draft('edition-identity', { edition: 2 });
  assert.notEqual(before.hash, rewrapped.hash);
  s.accept(db, before);
  refused(() => s.accept(db, rewrapped), 'edition');
  s.accept(db, nextEdition);
  s.all(db, before, 22, [before.packets[0]]);
  assert.equal(cancel(db, before.hash, 23).replayed, false);
  assert.equal(cancel(db, before.hash, 23).replayed, true);
  assert.equal(overview(db).quarantine.transfers, 1);
  assert.equal(s.accept(db, before, 23).state, 'cancelled');
  s.accept(db, rewrapped, 24);
  s.all(db, rewrapped, 25);
  s.done(db, rewrapped, 26);
  refused(() => cancel(db, rewrapped.hash, 27), 'state');
  refused(() => s.accept(db, s.draft('edition-identity'), 27), 'edition');
  s.all(db, nextEdition, 28);
  s.done(db, nextEdition, 29);
  assert.equal(overview(db).releases.publications, 2);
  assert.equal(audit(db).transfers.cancelled, 1);
});

test('failure while saving the second file rolls back the first file, receipt and capacity release', t => {
  const s = prepare(t);
  const { db } = s.vault();
  const incoming = s.draft('roll-back');
  s.accept(db, incoming);
  s.all(db, incoming);
  db.exec(`CREATE TEMP TRIGGER interrupt_second_write BEFORE INSERT ON files
    WHEN new.filename='proposal.txt' BEGIN SELECT RAISE(ABORT,'simulated-storage-failure'); END`);
  const before = overview(db);
  assert.throws(() => s.done(db, incoming), /simulated-storage-failure/);
  assert.deepEqual(overview(db), before);
  assert.equal(db.prepare('SELECT count(*) n FROM files').get().n, 0);
  assert.equal(db.prepare('SELECT count(*) n FROM releases').get().n, 0);
  assert.equal(progress(db, incoming.hash).arrived, incoming.packets.length);
  assert.equal(progress(db, incoming.hash).state, 'staged');
  assert.equal(trail(db).entries.filter(event => event.kind === 'released').length, 0);
  db.exec('DROP TRIGGER interrupt_second_write');
  assert.equal(s.done(db, incoming).receipt.body.files, 2);
  assert.equal(overview(db).quarantine.transfers, 0);
});

async function command(...args) {
  const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'bin/room.js', ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', data => { stdout += data; });
  child.stderr.on('data', data => { stderr += data; });
  return new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', code => resolve({ code, body: JSON.parse(code ? stderr : stdout) }));
  });
}

test('two real processes cannot both reserve the last available slot', async t => {
  const s = prepare(t);
  const { db, path } = s.vault('institute', { bytes: 6500, transfers: 1 });
  const a = s.draft('competing-one');
  const b = s.draft('competing-two');
  const left = join(s.root, 'a');
  const right = join(s.root, 'b');
  exportPack(left, a);
  exportPack(right, b);
  const results = await Promise.all([command('admit', path, left, '21'), command('admit', path, right, '21')]);
  assert.deepEqual(results.map(result => result.code).sort(), [0, 2]);
  const accepted = results.find(result => result.code === 0).body;
  assert.equal(results.find(result => result.code === 2).body.error, 'capacity');
  const winner = accepted.hash === a.hash ? a : b;
  const loser = winner === a ? b : a;
  assert.equal(overview(db).quarantine.reserved, accepted.reserved);
  s.all(db, winner);
  s.done(db, winner);
  assert.equal(s.accept(db, loser, 24).state, 'staged');
  const final = overview(db);
  assert.equal(final.quarantine.transfers, 1);
  assert.equal(final.releases.publications, 1);
  assert.equal(audit(db).ledger.peakCount, 1);
});

test('folder resume declines only its bad packet and completes unaffected files', t => {
  const s = prepare(t);
  const { db } = s.vault();
  const bundle = s.draft('folder-transport');
  const folder = join(s.root, 'transport');
  exportPack(folder, bundle);
  s.accept(db, bundle);
  const original = bundle.packets[1];
  const other = s.draft('folder-other').packets[1];
  const retained = join(folder, 'piece-001.json');
  writeFileSync(retained, JSON.stringify(other));
  const page = receiveFolder(db, folder, 22, s.keys.instituteBox, bundle.hash, 0, 3);
  assert.deepEqual(page.results.map(result => result.refused ?? result.index), [0, 'scope', 2]);
  assert.equal(page.next, 3);
  assert.equal(progress(db, bundle.hash).arrived, 2);
  const invalid = structuredClone(original);
  invalid.data = '!';
  writeFileSync(retained, JSON.stringify(invalid));
  const justBad = receiveFolder(db, folder, 23, s.keys.instituteBox, bundle.hash, 1, 1);
  assert.equal(justBad.results[0].refused, 'format');
  const tail = receiveFolder(db, folder, 24, s.keys.instituteBox, bundle.hash, page.next);
  assert.equal(tail.next, null);
  assert.equal(progress(db, bundle.hash).missing.length, 1);
  assert.equal(receive(db, original, 25, s.keys.instituteBox).replayed, false);
  assert.equal(s.done(db, bundle, 26).receipt.body.files, 2);
  assert.equal(audit(db).ledger.pieces, bundle.packets.length);
});


test('inventory paginates stable identifiers and exposes file names only after publication', t => {
  const s = prepare(t);
  const { db } = s.vault();
  const a = s.draft('plan-one', { end: 30 });
  const b = s.draft('plan-two');
  const c = s.draft('plan-three', { sender: 'research' });
  s.accept(db, b);
  s.accept(db, a);
  s.accept(db, c, 22);
  s.all(db, b);
  const plan = pendingPlan(db, 29);
  assert.deepEqual(plan.entries.map(item => item.reason),
    ['awaiting_pieces', 'ready_to_verify', 'awaiting_pieces']);
  assert.equal(plan.entries[0].hash, a.hash);
  assert.equal(pendingPlan(db, 30).entries[0].reason, 'expired');
  assert.equal(overview(db).clock, 22);
  const filters = { sender: 'workshop', state: null, after: null, limit: 1 };
  const first = inventory(db, filters);
  const tail = inventory(db, { ...filters, after: first.next });
  assert.equal(tail.next, null);
  assert.deepEqual([first.entries[0].hash, tail.entries[0].hash], [a.hash, b.hash].sort());
  assert.equal(tail.entries[0].release, null);
  s.done(db, b, 23);
  const released = inventory(db, { ...filters, state: 'released' });
  assert.equal(released.entries[0].release.policyEpoch, 1);
  assert.deepEqual(released.entries[0].release.files.map(file => file.name), ['abstract.txt', 'proposal.txt']);
  assert.equal(inventory(db, { ...filters, sender: 'research', state: 'released' }).entries.length, 0);
});
