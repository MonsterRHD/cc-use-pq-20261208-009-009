import { publicKey, signDocument, verifyDocument } from './crypto.js';
import {
  digest, enforce, exact, filename, items, number, objectHash, token, uniqueSorted
} from './value.js';
import {
  catalogLimit, classes, packageLimit, pieceCountLimit, pieceLimit, receiverOf, senderOf, trustId
} from '../clearance/trust.js';

const packageFields = ['trust', 'grant', 'transfer', 'case', 'edition', 'sender', 'receiver',
  'ephemeral', 'entries', 'pieces'];
const contextFields = ['trust', 'grant', 'transfer', 'case', 'edition', 'sender', 'receiver',
  'ephemeral', 'entries'];
const entryFields = ['name', 'class', 'bytes', 'hash', 'chunk'];
const pieceFields = ['file', 'index', 'bytes', 'hash'];

export function binding(body) {
  return Object.fromEntries(contextFields.map(key => [key, body[key]]));
}

export function chunkContext(body, file, index, bytes) {
  return { context: objectHash(binding(body)), file, index, bytes };
}

export function layout(entries) {
  const output = [];
  for (const entry of entries) {
    const count = Math.ceil(entry.bytes / entry.chunk);
    enforce(output.length + count <= pieceCountLimit, 'limit', '资料分片过多');
    for (let index = 0; index < count; index++) {
      const bytes = Math.min(entry.chunk, entry.bytes - index * entry.chunk);
      output.push({ file: entry.name, index, bytes });
    }
  }
  return output;
}

function manifestBody(config, body) {
  exact(body, packageFields, '密封目录');
  enforce(body.trust === trustId(config), 'trust', '密封目录属于另一份身份表');
  digest(body.grant);
  digest(body.transfer);
  token(body.case);
  number(body.edition, 1000000, '版次', 1);
  senderOf(config, body.sender);
  receiverOf(config, body.receiver);
  publicKey(body.ephemeral, 'x25519');
  items(body.entries, catalogLimit, '目录文件', 1);
  let total = 0;
  for (const entry of body.entries) {
    exact(entry, entryFields, '目录文件');
    filename(entry.name);
    enforce(classes.includes(entry.class), 'scope', '目录类别无效');
    number(entry.bytes, packageLimit, '文件字节数', 1);
    number(entry.chunk, pieceLimit, '分片字节上限', 1024);
    digest(entry.hash);
    total += entry.bytes;
  }
  uniqueSorted(body.entries.map(entry => entry.name), '目录文件名');
  enforce(total <= packageLimit, 'limit', '密封目录字节超限');
  const expected = layout(body.entries);
  items(body.pieces, pieceCountLimit, '目录分片', expected.length);
  enforce(body.pieces.length === expected.length, 'format', '分片数量与目录不符');
  for (const [offset, piece] of body.pieces.entries()) {
    exact(piece, pieceFields, '目录分片');
    const part = expected[offset];
    enforce(part.file === piece.file && part.index === piece.index && part.bytes === piece.bytes,
      'format', '分片顺序或字节与目录不符');
    digest(piece.hash);
  }
  return { body, total };
}

export function signManifest(config, body, secret) {
  manifestBody(config, body);
  return signDocument('manifest', body, secret, senderOf(config, body.sender).verify);
}

export function readManifest(config, document) {
  exact(document, ['body', 'signature'], '密封目录文书');
  const sender = senderOf(config, document.body?.sender);
  const body = verifyDocument('manifest', document, sender.verify);
  return manifestBody(config, body);
}

export function catalogScope(body, total, grant, raw) {
  enforce(body.grant === objectHash(raw) && body.case === grant.case && body.edition === grant.edition &&
    body.sender === grant.sender && body.receiver === grant.receiver, 'scope', '目录与许可对象不一致');
  enforce(total <= grant.maxBytes && body.entries.every(entry => grant.classes.includes(entry.class)),
    'scope', '目录超出许可类别或字节');
}

export function packetCoordinates(packet) {
  exact(packet, ['manifest', 'file', 'index', 'data'], '交付分片');
  digest(packet.manifest);
  filename(packet.file);
  number(packet.index, pieceCountLimit - 1, '分片序号');
  return packet;
}
