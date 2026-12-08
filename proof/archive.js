import { permitAt, successor } from '../clearance/decisions.js';
import { catalogScope, readManifest } from '../protocol/catalog.js';
import { checksum, digest, enforce, objectHash } from '../protocol/value.js';
import { pressure, settings, transaction, transfer } from '../intake/database.js';
import { readLedger } from './ledger.js';
import { validateReceipt, verifyEvidence } from './receipts.js';

export function exportEvidence(db, hash) {
  digest(hash);
  return transaction(db, () => {
    const { config, receiver } = settings(db);
    const row = transfer(db, hash);
    enforce(row.state === 'released', 'state', '未发布资料没有收件证据');
    const release = db.prepare('SELECT * FROM releases WHERE transfer=?').get(hash);
    enforce(release, 'integrity', '收件证据索引缺失');
    const chain = db.prepare('SELECT document FROM policies WHERE epoch<=? ORDER BY epoch').all(release.policy_epoch);
    const evidence = {
      manifest: JSON.parse(row.manifest), grant: JSON.parse(row.grant),
      chain: chain.map(item => JSON.parse(item.document)), receipt: JSON.parse(release.receipt)
    };
    const result = verifyEvidence(config, receiver, evidence);
    enforce(result.manifest === hash && result.published === release.published, 'integrity', '收件证据索引不符');
    return evidence;
  }, true);
}

function verifyDirectory(db, row, body, released) {
  const encrypted = db.prepare('SELECT * FROM pieces WHERE transfer=?').all(row.hash);
  enforce(row.state === 'staged' || encrypted.length === 0, 'integrity', '终结资料仍留有暂存分片');
  const expected = new Map(body.pieces.map(piece => [piece.file + ':' + piece.index, piece]));
  for (const part of encrypted) {
    const piece = expected.get(part.filename + ':' + part.position);
    enforce(piece && part.plain_bytes === piece.bytes &&
      part.encrypted.length === piece.bytes + 28 && checksum(part.encrypted) === piece.hash,
    'integrity', '暂存分片和认证目录不吻合');
    enforce(part.accepted >= row.opened && part.accepted <= row.last_change, 'integrity', '分片时刻索引错误');
  }
  const files = db.prepare('SELECT * FROM files WHERE transfer=? ORDER BY filename').all(row.hash);
  if (!released) {
    enforce(files.length === 0, 'integrity', '未公开的资料有可见文件');
    return;
  }
  enforce(files.length === body.entries.length, 'integrity', '已公开的文件集合有缺失');
  for (const [index, entry] of body.entries.entries()) {
    const file = files[index];
    enforce(file.filename === entry.name && file.classification === entry.class && file.hash === entry.hash &&
      file.contents.length === entry.bytes && checksum(file.contents) === entry.hash,
    'integrity', '已公开文件与目录不吻合');
  }
}

export function audit(db) {
  return transaction(db, () => {
    const { config, receiver, row: bound } = settings(db);
    const policies = db.prepare('SELECT * FROM policies ORDER BY epoch').all();
    const chain = new Map();
    let previous = null;
    for (const item of policies) {
      const raw = JSON.parse(item.document);
      const checked = successor(config, previous, raw, item.installed);
      enforce(checked.epoch === item.epoch && objectHash(raw) === item.hash &&
        item.installed <= bound.clock, 'integrity', '政策安装索引不符');
      chain.set(item.epoch, raw);
      previous = raw;
    }
    const rows = db.prepare('SELECT * FROM transfers ORDER BY opened,hash').all();
    const counters = { staged: 0, released: 0, revoked: 0, expired: 0, cancelled: 0 };
    for (const row of rows) {
      const manifest = JSON.parse(row.manifest);
      const grant = JSON.parse(row.grant);
      const { body, total } = readManifest(config, manifest);
      const allowed = permitAt(config, grant, chain.get(row.policy_epoch), row.opened);
      catalogScope(body, total, allowed, grant);
      enforce(objectHash(manifest) === row.hash && objectHash(grant) === row.grant_hash &&
        body.receiver === receiver.id && body.sender === row.sender && body.case === row.case_id &&
        body.edition === row.edition && row.expires === allowed.end && total === row.total &&
        total + body.pieces.length * 28 === row.reserved && row.last_change <= bound.clock,
      'integrity', '资料索引与实际许可或目录不符');
      const release = db.prepare('SELECT * FROM releases WHERE transfer=?').get(row.hash);
      enforce(Boolean(release) === (row.state === 'released'), 'integrity', '释放状态和回执表不一致');
      verifyDirectory(db, row, body, release);
      if (release) {
        const proof = validateReceipt(config, receiver, manifest, grant, chain.get(release.policy_epoch),
          JSON.parse(release.receipt));
        enforce(proof.published === release.published && release.published === row.last_change,
          'integrity', '实收时刻索引不符');
      }
      counters[row.state]++;
    }
    const use = pressure(db);
    enforce(use.transfers <= bound.transfer_limit && use.reserved <= bound.byte_limit, 'capacity', '收件容量索引超限');
    const violations = db.prepare('PRAGMA foreign_key_check').all();
    enforce(violations.length === 0, 'integrity', '收件库引用不完整');
    const ledger = readLedger(db, bound, bound.clock);
    return { policies: policies.length, transfers: counters, quarantine: use, ledger: ledger.total, valid: true };
  }, true);
}
