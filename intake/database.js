import { DatabaseSync } from 'node:sqlite';
import { chmodSync, closeSync, existsSync, openSync } from 'node:fs';
import { intakeLimits, receiverOf, registry, trustId } from '../clearance/trust.js';
import { canonical, enforce, time } from '../protocol/value.js';

const version = 1;
const schema = `
CREATE TABLE intake (
  only_row INTEGER PRIMARY KEY CHECK(only_row=1),
  trust TEXT NOT NULL, registry TEXT NOT NULL, receiver TEXT NOT NULL,
  byte_limit INTEGER NOT NULL, transfer_limit INTEGER NOT NULL, clock INTEGER NOT NULL
);
CREATE TABLE policies (
  epoch INTEGER PRIMARY KEY CHECK(epoch>0), hash TEXT NOT NULL UNIQUE,
  document TEXT NOT NULL, installed INTEGER NOT NULL
);
CREATE TABLE transfers (
  hash TEXT PRIMARY KEY, manifest TEXT NOT NULL, grant TEXT NOT NULL,
  grant_hash TEXT NOT NULL, sender TEXT NOT NULL, case_id TEXT NOT NULL,
  edition INTEGER NOT NULL, expires INTEGER NOT NULL, opened INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('staged','released','revoked','expired','cancelled')),
  reserved INTEGER NOT NULL CHECK(reserved>0), total INTEGER NOT NULL CHECK(total>0),
  last_change INTEGER NOT NULL, policy_epoch INTEGER NOT NULL REFERENCES policies(epoch)
);
CREATE UNIQUE INDEX active_edition ON transfers (sender,case_id,edition)
  WHERE state IN ('staged','released');
CREATE INDEX waiting_by_expiry ON transfers (expires) WHERE state='staged';
CREATE TABLE pieces (
  transfer TEXT NOT NULL REFERENCES transfers(hash), filename TEXT NOT NULL, position INTEGER NOT NULL,
  plain_bytes INTEGER NOT NULL, encrypted BLOB NOT NULL, accepted INTEGER NOT NULL,
  PRIMARY KEY (transfer,filename,position)
) WITHOUT ROWID;
CREATE TABLE releases (
  transfer TEXT PRIMARY KEY REFERENCES transfers(hash), receipt TEXT NOT NULL,
  published INTEGER NOT NULL, policy_epoch INTEGER NOT NULL REFERENCES policies(epoch)
);
CREATE TABLE files (
  transfer TEXT NOT NULL REFERENCES releases(transfer), filename TEXT NOT NULL,
  classification TEXT NOT NULL, hash TEXT NOT NULL, contents BLOB NOT NULL,
  PRIMARY KEY (transfer,filename)
) WITHOUT ROWID;
CREATE TABLE events (
  seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, kind TEXT NOT NULL,
  transfer TEXT REFERENCES transfers(hash), detail TEXT NOT NULL
);
`;

export function transaction(db, fn, readonly = false) {
  db.exec(readonly ? 'BEGIN' : 'BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

export function openVault(path, create = false) {
  if (!existsSync(path) && create) {
    const fd = openSync(path, 'wx', 0o600);
    closeSync(fd);
  }
  enforce(existsSync(path), 'state', '收件库尚未初始化');
  const db = new DatabaseSync(path);
  try {
    chmodSync(path, 0o600);
    db.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA secure_delete=ON');
    const stored = db.prepare('PRAGMA user_version').get().user_version;
    if (stored === 0 && create) {
      transaction(db, () => {
        if (db.prepare('PRAGMA user_version').get().user_version === 0) db.exec(schema + 'PRAGMA user_version=1');
      });
    } else {
      enforce(stored === version, 'state', '不支持的收件库版本');
    }
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

export function configure(db, config, receiver, trust, limits) {
  registry(config);
  enforce(trustId(config) === trust, 'trust', '固定身份表摘要不符');
  receiverOf(config, receiver);
  intakeLimits(limits);
  return transaction(db, () => {
    const existing = db.prepare('SELECT * FROM intake').get();
    if (existing) {
      enforce(existing.trust === trust && existing.receiver === receiver &&
        existing.byte_limit === limits.bytes && existing.transfer_limit === limits.transfers,
      'trust', '不能改写现有收件库身份和上限');
      return { trust, receiver, replayed: true };
    }
    db.prepare('INSERT INTO intake VALUES(1,?,?,?,?,?,0)').run(
      trust, canonical(config), receiver, limits.bytes, limits.transfers
    );
    return { trust, receiver, replayed: false };
  });
}

export function settings(db) {
  const row = db.prepare('SELECT * FROM intake').get();
  enforce(row, 'state', '收件库未绑定身份');
  const config = JSON.parse(row.registry);
  enforce(trustId(config) === row.trust, 'integrity', '收件库身份表校验未通过');
  const receiver = receiverOf(config, row.receiver);
  return { config, receiver, row };
}

export function advance(db, now) {
  time(now);
  const updated = db.prepare('UPDATE intake SET clock=? WHERE clock<=?').run(now, now);
  enforce(updated.changes === 1, 'clock', '收件事件时刻不能倒退');
}

export function event(db, at, kind, transfer, detail) {
  db.prepare('INSERT INTO events(at,kind,transfer,detail) VALUES(?,?,?,?)')
    .run(at, kind, transfer, canonical(detail));
}

export function latest(db) {
  const row = db.prepare('SELECT * FROM policies ORDER BY epoch DESC LIMIT 1').get();
  enforce(row, 'state', '尚未安装初始政策');
  const document = JSON.parse(row.document);
  return { ...row, document };
}

export function transfer(db, hash) {
  const row = db.prepare('SELECT * FROM transfers WHERE hash=?').get(hash);
  enforce(row, 'state', '找不到这次资料交付');
  return row;
}

export function pressure(db) {
  return db.prepare(`SELECT count(*) AS transfers, coalesce(sum(reserved),0) AS reserved
    FROM transfers WHERE state='staged'`).get();
}
