import { enforce, number } from '../protocol/value.js';
import { pressure, settings, transaction } from '../intake/database.js';

const finalStates = new Set(['released', 'expired', 'revoked', 'cancelled']);

function eachEvent(db) {
  return db.prepare(`SELECT e.*,t.sender,t.reserved,t.total FROM events e 
    LEFT JOIN transfers t ON e.transfer=t.hash ORDER BY e.seq`).iterate();
}

function zero() {
  return { admitted: 0, released: 0, expired: 0, revoked: 0, cancelled: 0, pieces: 0,
    receivedBytes: 0, releasedBytes: 0, peakReservation: 0, peakStored: 0, peakCount: 0 };
}

function snapshot(ledger) {
  return {
    ...ledger.totals, active: ledger.active.size, reserved: ledger.reserved, stored: ledger.stored
  };
}

function prepare() {
  return { active: new Map(), completed: new Set(), totals: zero(), reserved: 0, stored: 0 };
}

function processEvent(state, row, detail) {
  const { totals, active, completed } = state;
  if (row.kind === 'admitted') {
    enforce(!active.has(row.transfer) && !completed.has(row.transfer) &&
      detail.reserved === row.reserved, 'integrity', '接纳事件与暂存凭证不符');
    active.set(row.transfer, { reserved: row.reserved, stored: 0, parts: new Set() });
    totals.admitted++;
    state.reserved += row.reserved;
  } else {
    const pending = active.get(row.transfer);
    enforce(pending, 'integrity', '分片或结束事件没有活跃的暂存件');
    if (row.kind === 'piece') {
      const coordinate = detail.file + ':' + detail.index;
      number(detail.bytes, row.reserved, '记账分片字节', 29);
      enforce(!pending.parts.has(coordinate) &&
        pending.stored + detail.bytes <= pending.reserved, 'integrity', '暂存事件重复或超额');
      pending.parts.add(coordinate);
      pending.stored += detail.bytes;
      state.stored += detail.bytes;
      totals.pieces++;
      totals.receivedBytes += detail.bytes;
    } else {
      enforce(finalStates.has(row.kind), 'integrity', '账中存在未知事件');
      if (row.kind === 'released') {
        enforce(pending.stored === pending.reserved && detail.bytes === row.total,
          'integrity', '未完整收齐的档案在账上被发布');
        totals.releasedBytes += detail.bytes;
      } else {
        enforce(detail.discardedPieces === pending.parts.size && detail.bytes === pending.reserved,
          'integrity', '所记撤销容量与实际暂存不符');
      }
      totals[row.kind]++;
      active.delete(row.transfer);
      completed.add(row.transfer);
      state.reserved -= pending.reserved;
      state.stored -= pending.stored;
    }
  }
  totals.peakReservation = Math.max(totals.peakReservation, state.reserved);
  totals.peakStored = Math.max(totals.peakStored, state.stored);
  totals.peakCount = Math.max(totals.peakCount, active.size);
}

export function readLedger(db, limits, clock) {
  const whole = prepare();
  const senders = new Map();
  const epochs = [];
  let previous = 0;
  for (const row of eachEvent(db)) {
    enforce(row.at >= previous && row.at <= clock, 'integrity', '操作事件时序超出收件库时钟');
    previous = row.at;
    const detail = JSON.parse(row.detail);
    if (row.kind === 'policy') {
      const policy = db.prepare('SELECT hash,installed FROM policies WHERE epoch=?').get(detail.epoch);
      enforce(policy && policy.hash === detail.hash && policy.installed === row.at &&
        detail.epoch === epochs.length + 1, 'integrity', '政策事件日志不连续');
      epochs.push(detail.epoch);
      continue;
    }
    if (!senders.has(row.sender)) senders.set(row.sender, prepare());
    processEvent(whole, row, detail);
    processEvent(senders.get(row.sender), row, detail);
  }
  const actual = pressure(db);
  const current = db.prepare('SELECT coalesce(sum(length(encrypted)),0) bytes FROM pieces').get();
  const policyCount = db.prepare('SELECT count(*) count FROM policies').get().count;
  const transfers = db.prepare('SELECT count(*) count FROM transfers').get().count;
  enforce(epochs.length === policyCount && whole.active.size + whole.completed.size === transfers &&
    actual.transfers === whole.active.size && actual.reserved === whole.reserved &&
    current.bytes === whole.stored, 'integrity', '流水和收件库状态不一致');
  enforce(whole.totals.peakReservation <= limits.byte_limit &&
    whole.totals.peakCount <= limits.transfer_limit, 'capacity', '流水峰值超容量');
  return {
    total: snapshot(whole),
    senders: [...senders].sort(([a], [b]) => a < b ? -1 : a === b ? 0 : 1)
      .map(([sender, ledger]) => ({ sender, ...snapshot(ledger) }))
  };
}

export function exchangeLedger(db) {
  return transaction(db, () => {
    const { row } = settings(db);
    return readLedger(db, row, row.clock);
  }, true);
}
