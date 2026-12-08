import { successor, readPolicy } from '../clearance/decisions.js';
import { canonical, digest, enforce, objectHash, time } from '../protocol/value.js';
import { advance, event, settings, transaction, transfer } from './database.js';

export function closeWaiting(db, row, state, now, epoch) {
  enforce(['expired', 'revoked', 'cancelled'].includes(state), 'state', '未知结束原因');
  const result = db.prepare(`UPDATE transfers SET state=?,last_change=?
    WHERE hash=? AND state='staged'`).run(state, now, row.hash);
  enforce(result.changes === 1, 'state', '只有暂存中的件可以结束');
  const removed = db.prepare('DELETE FROM pieces WHERE transfer=?').run(row.hash);
  event(db, now, state, row.hash, { policy: epoch, discardedPieces: removed.changes, bytes: row.reserved });
}

export function expireWaiting(db, now, epoch) {
  const expired = db.prepare(`SELECT hash,reserved FROM transfers
    WHERE state='staged' AND expires<=? ORDER BY hash`).all(now);
  for (const row of expired) closeWaiting(db, row, 'expired', now, epoch);
  return expired.map(row => row.hash);
}

export function installPolicy(db, document, now) {
  time(now);
  return transaction(db, () => {
    const { config } = settings(db);
    advance(db, now);
    const tail = db.prepare('SELECT * FROM policies ORDER BY epoch DESC LIMIT 1').get();
    const hash = objectHash(document);
    if (tail?.hash === hash) {
      const checkpoint = readPolicy(config, document);
      const expired = expireWaiting(db, now, checkpoint.epoch);
      return { epoch: tail.epoch, hash, replayed: true, purged: [], expired };
    }
    const checkpoint = successor(config, tail ? JSON.parse(tail.document) : null, document, now);
    db.prepare('INSERT INTO policies VALUES(?,?,?,?)')
      .run(checkpoint.epoch, hash, canonical(document), now);
    const active = db.prepare(`SELECT hash,grant_hash,reserved FROM transfers WHERE state='staged' ORDER BY hash`).all();
    const revoked = new Set(checkpoint.revoked);
    const purged = active.filter(row => revoked.has(row.grant_hash));
    for (const row of purged) closeWaiting(db, row, 'revoked', now, checkpoint.epoch);
    const expired = expireWaiting(db, now, checkpoint.epoch);
    event(db, now, 'policy', null, { epoch: checkpoint.epoch, hash });
    return { epoch: checkpoint.epoch, hash, replayed: false, purged: purged.map(row => row.hash), expired };
  });
}

export function reap(db, now) {
  return transaction(db, () => {
    settings(db);
    advance(db, now);
    const tail = db.prepare('SELECT max(epoch) epoch FROM policies').get();
    return { expired: expireWaiting(db, now, tail.epoch) };
  });
}

export function cancel(db, hash, now) {
  digest(hash);
  return transaction(db, () => {
    settings(db);
    advance(db, now);
    const row = transfer(db, hash);
    if (row.state === 'cancelled') return { hash, state: 'cancelled', replayed: true };
    const tail = db.prepare('SELECT max(epoch) epoch FROM policies').get();
    closeWaiting(db, row, 'cancelled', now, tail.epoch);
    return { hash, state: 'cancelled', replayed: false };
  });
}
