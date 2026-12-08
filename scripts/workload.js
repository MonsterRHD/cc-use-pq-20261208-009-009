import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { issueGrant, issuePolicy } from '../clearance/decisions.js';
import { configure, openVault } from '../intake/database.js';
import { installPolicy } from '../intake/lifecycle.js';
import { admit, receive } from '../intake/stage.js';
import { release } from '../intake/release.js';
import { overview, readReleased } from '../intake/view.js';
import { audit, exportEvidence } from '../proof/archive.js';
import { verifyEvidence } from '../proof/receipts.js';
import { pack } from '../publication/seal.js';
import { enforce, ExchangeError, number, objectHash } from '../protocol/value.js';
import { arrange, grantTerms, policyTerms } from './demonstration.js';

const options = JSON.parse(process.argv[2] ?? '{}');
for (const key of Object.keys(options)) {
  enforce(['count', 'bytes', 'chunk', 'budget', 'wave', 'withdraw', 'restart', 'receivers'].includes(key),
    'usage', '未知工况选项');
}
const count = number(options.count ?? 12, 40, '资料数', 1);
const bytes = number(options.bytes ?? 8096, 32768, '单件字节数', 1024);
const chunk = number(options.chunk ?? 2048, 32768, '分片上限', 1024);
const budget = number(options.budget ?? 100000, 2000000, '隔离区预算', 1024);
const wave = number(options.wave ?? 4, count, '每批递交件数', 1);
const withdraw = number(options.withdraw ?? 0, wave, '首批中途撤回件数');
const receiverCount = number(options.receivers ?? 1, 2, '机构数', 1);
const restart = options.restart ?? false;
enforce(typeof restart === 'boolean', 'format', '重启开关需为布尔值');

const root = mkdtempSync(join(process.env.VAULT_TEMP_DIR || tmpdir(), 'cooperation-workload-'));
const handles = new Map();
const start = performance.now();
try {
  const { config, keys, trust } = arrange(root);
  const source = join(root, 'simulation');
  mkdirSync(source);
  const material = Buffer.alloc(bytes, 0x7a);
  const target = 'abstract.txt';
  writeFileSync(join(source, target), material);
  const genesis = issuePolicy(config, policyTerms(), keys.authority);
  let now = 20;
  for (const id of ['institute', 'lab'].slice(0, receiverCount)) {
    const path = join(root, id + '.sqlite');
    const db = openVault(path, true);
    handles.set(id, { path, db, policy: genesis });
    configure(db, config, id, trust, { bytes: budget, transfers: count });
    installPolicy(db, genesis, now);
  }
  const stats = { count, bytes, chunk, budget, wave, receivers: receiverCount, restart, withdraw,
    admitted: 0, refused: 0, acceptedPieces: 0, emittedPieces: 0, released: 0, revoked: 0,
    verified: 0, transferredBytes: 0, peakReservation: 0, peakStored: 0, releasesByInstitution: {} };
  for (let from = 0; from < count; from += wave) {
    const pending = [];
    const selected = new Map();
    for (let n = from; n < Math.min(from + wave, count); n++) {
      const id = n % receiverCount ? 'lab' : 'institute';
      const ctx = handles.get(id);
      const grant = issueGrant(config, grantTerms('case-' + n,
        { receiver: id, classes: ['abstract'], maxBytes: bytes, end: 10000 }), keys.authority);
      const bundle = pack(config, { grant, policy: ctx.policy, now, directory: source,
        files: [{ name: target, class: 'abstract', chunk }], signingKey: keys.workshop });
      let admitted;
      try {
        admitted = admit(ctx.db, bundle.manifest, grant, ++now);
      } catch (error) {
        if (!(error instanceof ExchangeError) || error.code !== 'capacity') throw error;
        stats.refused++;
        continue;
      }
      stats.admitted++;
      stats.emittedPieces += bundle.packets.length;
      const first = bundle.packets.at(-1);
      const record = { id, hash: admitted.hash, bundle, closed: from === 0 && n < withdraw };
      receive(ctx.db, first, ++now, keys[id + 'Box']);
      stats.acceptedPieces++;
      stats.transferredBytes += Buffer.from(first.data, 'base64').length;
      if (record.closed) {
        if (!selected.has(id)) selected.set(id, []);
        selected.get(id).push(objectHash(grant));
      }
      pending.push(record);
    }
    if (restart) {
      for (const ctx of handles.values()) {
        ctx.db.close();
        ctx.db = openVault(ctx.path);
      }
    }
    for (const [id, revoked] of selected) {
      const ctx = handles.get(id);
      const next = issuePolicy(config, policyTerms(ctx.policy, revoked, now + 1), keys.authority);
      const result = installPolicy(ctx.db, next, ++now);
      assert.equal(result.purged.length, revoked.length);
      ctx.policy = next;
      stats.revoked += result.purged.length;
    }
    for (const { id, bundle, hash, closed } of pending) {
      if (closed) continue;
      const ctx = handles.get(id);
      for (const packet of bundle.packets.slice(0, -1)) {
        receive(ctx.db, packet, ++now, keys[id + 'Box']);
        stats.acceptedPieces++;
        stats.transferredBytes += Buffer.from(packet.data, 'base64').length;
      }
      release(ctx.db, hash, ++now, { box: keys[id + 'Box'], sign: keys[id] });
      stats.released++;
      assert.deepEqual(readReleased(ctx.db, hash, target), material);
      const proof = verifyEvidence(config, config.receivers.find(r => r.id === id), exportEvidence(ctx.db, hash));
      assert.equal(proof.bytes, bytes);
      stats.verified++;
    }
  }
  for (const [id, ctx] of handles) {
    const audited = audit(ctx.db);
    assert.equal(overview(ctx.db).quarantine.encryptedBytes, 0);
    stats.peakReservation = Math.max(stats.peakReservation, audited.ledger.peakReservation);
    stats.peakStored = Math.max(stats.peakStored, audited.ledger.peakStored);
    stats.releasesByInstitution[id] = audited.transfers.released;
  }
  assert.equal(stats.released + stats.revoked, stats.admitted);
  assert.equal(stats.released, stats.verified);
  stats.elapsedMs = Math.round(performance.now() - start);
  console.log(JSON.stringify(stats));
} finally {
  for (const ctx of handles.values()) ctx.db.close();
  rmSync(root, { recursive: true, force: true });
}
