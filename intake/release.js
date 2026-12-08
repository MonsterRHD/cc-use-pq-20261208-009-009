import { checksum, canonical, digest, enforce } from '../protocol/value.js';
import { makeReceipt, validateReceipt } from '../proof/receipts.js';
import { advance, event, latest, settings, transaction, transfer } from './database.js';
import { activeMaterials, checkPiece, pieceKey } from './stage.js';

function reconstruct(db, hash, body, key, save) {
  const data = db.prepare('SELECT plain_bytes,encrypted FROM pieces WHERE transfer=? AND filename=? AND position=?');
  let cursor = 0;
  for (const file of body.entries) {
    const plain = Buffer.alloc(file.bytes);
    let offset = 0;
    try {
      while (body.pieces[cursor]?.file === file.name) {
        const piece = body.pieces[cursor++];
        const row = data.get(hash, file.name, piece.index);
        enforce(row && row.plain_bytes === piece.bytes, 'incomplete', '资料分片尚未齐备');
        const checked = checkPiece(Buffer.from(row.encrypted).toString('base64'), key, body, piece);
        try {
          checked.plain.copy(plain, offset);
          offset += checked.plain.length;
        } finally {
          checked.plain.fill(0);
        }
      }
      enforce(offset === file.bytes && checksum(plain) === file.hash, 'integrity', '完整文件校验未通过');
      save(file, plain);
    } finally {
      plain.fill(0);
    }
  }
}

function savedReceipt(db, config, receiver, row) {
  const stored = db.prepare(`SELECT r.receipt,r.published,p.document FROM releases r
    JOIN policies p ON r.policy_epoch=p.epoch WHERE r.transfer=?`).get(row.hash);
  enforce(stored, 'integrity', '已发布资料缺少实际回执');
  const receipt = JSON.parse(stored.receipt);
  const validated = validateReceipt(config, receiver, JSON.parse(row.manifest), JSON.parse(row.grant),
    JSON.parse(stored.document), receipt);
  enforce(validated.manifest === row.hash && validated.published === stored.published,
    'integrity', '已发布回执与收件库索引不符');
  return receipt;
}

export function release(db, hash, now, keys) {
  digest(hash);
  return transaction(db, () => {
    const { config, receiver } = settings(db);
    advance(db, now);
    const row = transfer(db, hash);
    if (row.state === 'released') return { receipt: savedReceipt(db, config, receiver, row), replayed: true };
    const policy = latest(db);
    const { body, manifest, grant } = activeMaterials(config, receiver, row, policy, now);
    const count = db.prepare('SELECT count(*) n FROM pieces WHERE transfer=?').get(hash).n;
    enforce(count === body.pieces.length, 'incomplete', '资料分片尚未齐备');
    const key = pieceKey(receiver, keys.box, body);
    try {
      const receipt = makeReceipt(config, receiver, manifest, grant, policy.document, now, keys.sign);
      db.prepare('INSERT INTO releases VALUES(?,?,?,?)').run(hash, canonical(receipt), now, policy.epoch);
      const write = db.prepare('INSERT INTO files VALUES(?,?,?,?,?)');
      reconstruct(db, hash, body, key, (entry, data) =>
        write.run(hash, entry.name, entry.class, entry.hash, data));
      db.prepare('DELETE FROM pieces WHERE transfer=?').run(hash);
      db.prepare("UPDATE transfers SET state='released',last_change=? WHERE hash=?").run(now, hash);
      event(db, now, 'released', hash, { policy: policy.epoch, files: body.entries.length, bytes: row.total });
      return { receipt, replayed: false };
    } finally {
      key.fill(0);
    }
  });
}
