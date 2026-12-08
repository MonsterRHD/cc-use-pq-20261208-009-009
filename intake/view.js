import { checksum, digest, enforce, filename, number } from '../protocol/value.js';
import { readManifest } from '../protocol/catalog.js';
import { pressure, settings, transaction, transfer } from './database.js';

export function progress(db, hash) {
  digest(hash);
  return transaction(db, () => {
    const { config } = settings(db);
    const row = transfer(db, hash);
    const { body } = readManifest(config, JSON.parse(row.manifest));
    const present = db.prepare(`SELECT filename,position,plain_bytes FROM pieces
      WHERE transfer=? ORDER BY filename,position`).all(hash);
    const found = new Set(present.map(piece => piece.filename + ':' + piece.position));
    const missing = row.state === 'staged' ? body.pieces.filter(piece =>
      !found.has(piece.file + ':' + piece.index)).map(({ file, index }) => ({ file, index })) : [];
    return {
      hash, sender: row.sender, case: row.case_id, edition: row.edition, state: row.state,
      files: body.entries.length, parts: body.pieces.length, arrived: present.length,
      missing, reserved: row.state === 'staged' ? row.reserved : 0,
      total: row.total, lastChange: row.last_change, expires: row.expires
    };
  }, true);
}

export function overview(db) {
  return transaction(db, () => {
    const { receiver, row } = settings(db);
    const latest = db.prepare('SELECT epoch,hash,installed FROM policies ORDER BY epoch DESC LIMIT 1').get();
    const storage = db.prepare('SELECT count(*) pieces,coalesce(sum(length(encrypted)),0) encryptedBytes FROM pieces').get();
    const releases = db.prepare('SELECT count(*) publications,coalesce(sum(total),0) plaintextBytes FROM transfers WHERE state=?')
      .get('released');
    return {
      receiver: receiver.id, trust: row.trust, clock: row.clock, policy: latest ?? null,
      limit: { bytes: row.byte_limit, transfers: row.transfer_limit },
      quarantine: { ...pressure(db), ...storage }, releases
    };
  }, true);
}

export function trail(db, after = 0, limit = 50) {
  number(after, Number.MAX_SAFE_INTEGER, '起始序号');
  number(limit, 250, '分页数量', 1);
  return transaction(db, () => {
    settings(db);
    const rows = db.prepare('SELECT * FROM events WHERE seq>? ORDER BY seq LIMIT ?').all(after, limit + 1);
    const page = rows.slice(0, limit);
    return {
      entries: page.map(row => ({ ...row, detail: JSON.parse(row.detail) })),
      next: rows.length > limit ? page.at(-1).seq : null
    };
  }, true);
}

export function readReleased(db, hash, name) {
  digest(hash);
  filename(name);
  return transaction(db, () => {
    const { config } = settings(db);
    const row = transfer(db, hash);
    enforce(row.state === 'released', 'state', '资料未公开给此收件库');
    const { body } = readManifest(config, JSON.parse(row.manifest));
    const expected = body.entries.find(entry => entry.name === name);
    enforce(expected, 'scope', '该文件不在已发布目录');
    const file = db.prepare('SELECT * FROM files WHERE transfer=? AND filename=?').get(hash, name);
    enforce(file && file.classification === expected.class && file.hash === expected.hash &&
      file.contents.length === expected.bytes && checksum(file.contents) === file.hash,
    'integrity', '发布文件与密封目录不一致');
    return Buffer.from(file.contents);
  }, true);
}
