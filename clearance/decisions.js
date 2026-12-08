import { signDocument, verifyDocument } from '../protocol/crypto.js';
import { digest, enforce, exact, items, number, objectHash, time, token, uniqueSorted } from '../protocol/value.js';
import { classifications, packageLimit, receiverOf, senderOf, trustId } from './trust.js';

export const policyLimit = 64;
export const revocationLimit = 1500;

const grantFields = ['trust', 'id', 'sender', 'receiver', 'case', 'edition', 'classes',
  'maxBytes', 'start', 'end'];
const policyFields = ['trust', 'epoch', 'previous', 'effective', 'revoked'];

function grantBody(config, body) {
  exact(body, grantFields, '交付许可');
  enforce(body.trust === trustId(config), 'trust', '许可属于另一份身份表');
  token(body.id, '许可编号');
  token(body.case, '商谈编号');
  number(body.edition, 1000000, '资料版次', 1);
  number(body.maxBytes, packageLimit, '许可字节数', 1);
  time(body.start);
  time(body.end);
  enforce(body.start < body.end, 'window', '许可时间段无效');
  const sender = senderOf(config, body.sender);
  const receiver = receiverOf(config, body.receiver);
  const permitted = classifications(body.classes);
  enforce(permitted.every(kind => sender.classes.includes(kind) && receiver.classes.includes(kind)),
    'scope', '发布者或收件机构没有该类别权限');
  return body;
}

export function issueGrant(config, terms, secret) {
  const body = grantBody(config, { ...terms, trust: trustId(config) });
  return signDocument('grant', body, secret, config.authority);
}

export function readGrant(config, document) {
  return grantBody(config, verifyDocument('grant', document, config.authority));
}

function policyBody(config, body) {
  exact(body, policyFields, '政策文书');
  enforce(body.trust === trustId(config), 'trust', '政策属于另一份身份表');
  number(body.epoch, policyLimit, '政策版本', 1);
  time(body.effective);
  enforce((body.epoch === 1 && body.previous === null) ||
    (body.epoch > 1 && typeof body.previous === 'string'), 'sequence', '政策链前件错误');
  if (body.previous !== null) digest(body.previous);
  items(body.revoked, revocationLimit, '已撤回许可');
  body.revoked.forEach(value => digest(value));
  uniqueSorted(body.revoked, '已撤回许可');
  return body;
}

export function issuePolicy(config, terms, secret) {
  const body = policyBody(config, { ...terms, trust: trustId(config) });
  return signDocument('policy', body, secret, config.authority);
}

export function readPolicy(config, document) {
  return policyBody(config, verifyDocument('policy', document, config.authority));
}

export function successor(config, before, document, now) {
  const next = readPolicy(config, document);
  enforce(next.effective <= now, 'window', '政策尚未生效');
  if (before === null) {
    enforce(next.epoch === 1, 'sequence', '必须安装第一份政策');
    return next;
  }
  const old = readPolicy(config, before);
  enforce(next.epoch === old.epoch + 1 && next.previous === objectHash(before) &&
    next.effective >= old.effective, 'sequence', '政策链有缺口、分支或倒退');
  const revoked = new Set(next.revoked);
  enforce(old.revoked.every(value => revoked.has(value)), 'sequence', '旧撤回记录不能被后继恢复');
  return next;
}

export function permitAt(config, grant, policy, now) {
  const body = readGrant(config, grant);
  const checkpoint = readPolicy(config, policy);
  time(now);
  enforce(checkpoint.effective <= now && body.start <= now && now < body.end,
    'window', '许可当前不生效');
  enforce(!checkpoint.revoked.includes(objectHash(grant)), 'revoked', '此交付许可已撤回');
  return body;
}
