import { permitAt } from '../clearance/decisions.js';
import { binding, catalogScope, chunkContext, packetCoordinates, readManifest } from '../protocol/catalog.js';
import { decryptChunk, receiverKey } from '../protocol/crypto.js';
import { binary, canonical, checksum, enforce, objectHash } from '../protocol/value.js';
import { advance, event, latest, pressure, settings, transaction, transfer } from './database.js';
import { expireWaiting } from './lifecycle.js';

export function admit(db, manifest, grant, now) {
  return transaction(db, () => {
    const { config, receiver, row } = settings(db);
    advance(db, now);
    const policy = latest(db);
    const { body, total } = readManifest(config, manifest);
    enforce(body.receiver === receiver.id, 'identity', '资料密封给另一机构');
    const hash = objectHash(manifest);
    const terms = permitAt(config, grant, policy.document, now);
    catalogScope(body, total, terms, grant);
    const already = db.prepare('SELECT state,reserved FROM transfers WHERE hash=?').get(hash);
    if (already) return { hash, ...already, replayed: true };
    expireWaiting(db, now, policy.epoch);
    const other = db.prepare(`SELECT hash FROM transfers WHERE sender=? AND case_id=? 
      AND edition=? AND state IN ('staged','released')`).get(body.sender, body.case, body.edition);
    enforce(!other, 'edition', '此发布者的资料版次已有交付');
    const reserved = total + 28 * body.pieces.length;
    const use = pressure(db);
    enforce(use.transfers < row.transfer_limit && use.reserved + reserved <= row.byte_limit,
      'capacity', '收件暂存容量不足');
    db.prepare(`INSERT INTO transfers VALUES(?,?,?,?,?,?,?,?,?,'staged',?,?,?,?)`).run(
      hash, canonical(manifest), canonical(grant), objectHash(grant), body.sender, body.case, body.edition,
      terms.end, now, reserved, total, now, policy.epoch
    );
    event(db, now, 'admitted', hash, { reserved, pieces: body.pieces.length, policy: policy.epoch });
    return { hash, state: 'staged', reserved, replayed: false };
  });
}

export function activeMaterials(config, receiver, row, policy, now) {
  enforce(row.state === 'staged', 'state', '该资料件当前不可办理');
  const manifest = JSON.parse(row.manifest);
  const grant = JSON.parse(row.grant);
  enforce(objectHash(manifest) === row.hash && objectHash(grant) === row.grant_hash,
    'integrity', '暂存资料的索引不匹配');
  const { body, total } = readManifest(config, manifest);
  enforce(body.receiver === receiver.id, 'identity', '资料属于另一机构');
  catalogScope(body, total, permitAt(config, grant, policy.document, now), grant);
  return { manifest, grant, body, total };
}

export function pieceKey(receiver, secret, body) {
  return receiverKey(secret, receiver.box, body.ephemeral, body.transfer, objectHash(binding(body)));
}

export function checkPiece(data, key, body, expected) {
  const encrypted = binary(data, expected.bytes + 28, '密封分片');
  enforce(checksum(encrypted) === expected.hash, 'integrity', '密封分片和目录摘要不符');
  const plain = decryptChunk(data, key, chunkContext(body, expected.file, expected.index, expected.bytes),
    expected.bytes);
  enforce(plain.length === expected.bytes, 'integrity', '还原分片的长度错误');
  return { encrypted, plain };
}

export function receive(db, raw, now, secret) {
  const packet = packetCoordinates(raw);
  return transaction(db, () => {
    const { config, receiver } = settings(db);
    advance(db, now);
    const row = transfer(db, packet.manifest);
    const policy = latest(db);
    const { body } = activeMaterials(config, receiver, row, policy, now);
    const expected = body.pieces.find(piece => piece.file === packet.file && piece.index === packet.index);
    enforce(expected, 'scope', '此分片不在已核准目录');
    const key = pieceKey(receiver, secret, body);
    let checked;
    try {
      checked = checkPiece(packet.data, key, body, expected);
      const saved = db.prepare('SELECT encrypted FROM pieces WHERE transfer=? AND filename=? AND position=?')
        .get(row.hash, packet.file, packet.index);
      if (saved) {
        enforce(checked.encrypted.equals(saved.encrypted), 'integrity', '已暂存分片发生冲突');
        return { hash: row.hash, file: packet.file, index: packet.index, replayed: true };
      }
      db.prepare('INSERT INTO pieces VALUES(?,?,?,?,?,?)').run(
        row.hash, packet.file, packet.index, expected.bytes, checked.encrypted, now
      );
      db.prepare('UPDATE transfers SET last_change=? WHERE hash=?').run(now, row.hash);
      event(db, now, 'piece', row.hash, { file: packet.file, index: packet.index, bytes: checked.encrypted.length });
      return { hash: row.hash, file: packet.file, index: packet.index, replayed: false };
    } finally {
      key.fill(0);
      checked?.plain.fill(0);
    }
  });
}
