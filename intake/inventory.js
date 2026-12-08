import { readPolicy } from '../clearance/decisions.js';
import { readManifest } from '../protocol/catalog.js';
import { digest, enforce, exact, number, time, token } from '../protocol/value.js';
import { settings, transaction } from './database.js';

const states = ['staged', 'released', 'expired', 'cancelled', 'revoked'];

function inventoryScope(filters) {
  exact(filters, ['sender', 'state', 'after', 'limit'], '资料查阅范围');
  if (filters.sender !== null) token(filters.sender);
  enforce(filters.state === null || states.includes(filters.state), 'format', '未知资料状态');
  if (filters.after !== null) digest(filters.after);
  number(filters.limit, 100, '每页件数', 1);
}

export function inventory(db, filters) {
  inventoryScope(filters);
  return transaction(db, () => {
    const { config, receiver } = settings(db);
    const rows = db.prepare(`
      SELECT t.*,r.published,r.policy_epoch AS published_epoch
      FROM transfers t LEFT JOIN releases r ON t.hash=r.transfer
      WHERE (? IS NULL OR t.sender=?) AND (? IS NULL OR t.state=?)
        AND (? IS NULL OR t.hash>?) ORDER BY t.hash LIMIT ?
    `).all(filters.sender, filters.sender, filters.state, filters.state,
      filters.after, filters.after, filters.limit + 1);
    const page = rows.slice(0, filters.limit);
    const entries = page.map(row => {
      const { body, total } = readManifest(config, JSON.parse(row.manifest));
      enforce(body.sender === row.sender && body.case === row.case_id && body.edition === row.edition &&
        body.receiver === receiver.id && total === row.total, 'integrity', '资料目录与索引不符');
      return {
        hash: row.hash, sender: row.sender, case: row.case_id, edition: row.edition,
        state: row.state, bytes: row.total, opened: row.opened, changed: row.last_change,
        release: row.published === null ? null : {
          at: row.published, policyEpoch: row.published_epoch,
          files: body.entries.map(({ name, class: classification, bytes }) => ({ name, classification, bytes }))
        }
      };
    });
    return {
      receiver: receiver.id, entries,
      next: rows.length > filters.limit ? page.at(-1).hash : null
    };
  }, true);
}

export function pendingPlan(db, now) {
  time(now);
  return transaction(db, () => {
    const { config, row } = settings(db);
    enforce(now >= row.clock, 'clock', '不能从当前持久化状态预测过去的事项');
    const latest = db.prepare('SELECT epoch,document FROM policies ORDER BY epoch DESC LIMIT 1').get();
    if (!latest) return { epoch: null, at: now, entries: [] };
    const policy = readPolicy(config, JSON.parse(latest.document));
    const withheld = new Set(policy.revoked);
    const summary = db.prepare(`
      SELECT t.*,coalesce(p.arrived,0) AS arrived,p.bytes
      FROM transfers t LEFT JOIN (
        SELECT transfer,count(*) arrived,sum(length(encrypted)) bytes FROM pieces GROUP BY transfer
      ) p ON p.transfer=t.hash
      WHERE t.state='staged' ORDER BY t.expires,t.opened,t.hash
    `).all();
    const entries = summary.map(t => {
      const { body } = readManifest(config, JSON.parse(t.manifest));
      const reason = withheld.has(t.grant_hash) ? 'revoked'
        : now >= t.expires ? 'expired'
        : t.arrived < body.pieces.length ? 'awaiting_pieces' : 'ready_to_verify';
      return {
        hash: t.hash, case: t.case_id, expires: t.expires, reserved: t.reserved,
        arrived: t.arrived, remaining: body.pieces.length - t.arrived, stored: t.bytes ?? 0,
        reason
      };
    });
    return { epoch: latest.epoch, at: now, entries };
  }, true);
}
