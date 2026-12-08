import { publicKey } from '../protocol/crypto.js';
import { enforce, exact, items, number, objectHash, token, uniqueSorted } from '../protocol/value.js';

export const packageLimit = 4 * 1024 * 1024;
export const catalogLimit = 24;
export const pieceLimit = 65536;
export const pieceCountLimit = 512;
export const classes = ['abstract', 'budget', 'design', 'schedule'];

export function classifications(values) {
  items(values, classes.length, '资料类别', 1);
  enforce(values.every(value => classes.includes(value)), 'format', '未知资料类别');
  return uniqueSorted(values, '资料类别');
}

export function registry(raw) {
  exact(raw, ['room', 'authority', 'senders', 'receivers'], '资料室身份表');
  token(raw.room);
  const keys = new Set();
  const used = (value, type) => {
    publicKey(value, type);
    enforce(!keys.has(value), 'identity', '同一密钥不能承担两个独立身份');
    keys.add(value);
  };
  used(raw.authority, 'ed25519');
  items(raw.senders, 32, '资料发布者', 1);
  uniqueSorted(raw.senders.map(sender => sender?.id), '发布者标识');
  for (const sender of raw.senders) {
    exact(sender, ['id', 'verify', 'classes'], '资料发布者');
    token(sender.id);
    used(sender.verify, 'ed25519');
    classifications(sender.classes);
  }
  items(raw.receivers, 32, '收件机构', 1);
  uniqueSorted(raw.receivers.map(receiver => receiver?.id), '收件机构标识');
  for (const receiver of raw.receivers) {
    exact(receiver, ['id', 'verify', 'box', 'classes'], '收件机构');
    token(receiver.id);
    used(receiver.verify, 'ed25519');
    used(receiver.box, 'x25519');
    classifications(receiver.classes);
  }
  return raw;
}

export function trustId(config) {
  return objectHash(registry(config));
}

export function senderOf(config, id) {
  token(id, '发布者标识');
  const sender = config.senders.find(role => role.id === id);
  enforce(sender, 'identity', '发布者不在固定身份表中');
  return sender;
}

export function receiverOf(config, id) {
  token(id, '收件机构标识');
  const receiver = config.receivers.find(role => role.id === id);
  enforce(receiver, 'identity', '收件机构不在固定身份表中');
  return receiver;
}

export function intakeLimits(limits) {
  exact(limits, ['bytes', 'transfers'], '收件暂存上限');
  number(limits.bytes, 256 * packageLimit, '收件字节上限', 1024);
  number(limits.transfers, 256, '并行暂存件数', 1);
  return limits;
}
