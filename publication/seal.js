import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, renameSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { binding, catalogScope, chunkContext, layout, signManifest } from '../protocol/catalog.js';
import { encryptChunk, ephemeralKey, senderKey } from '../protocol/crypto.js';
import {
  boundedFile, checksum, enforce, exact, filename, items, number, objectHash,
  saveJson, uniqueSorted
} from '../protocol/value.js';
import { permitAt } from '../clearance/decisions.js';
import { catalogLimit, pieceLimit, receiverOf } from '../clearance/trust.js';

function prepareFiles(directory, values, grant) {
  items(values, catalogLimit, '待交付文件', 1);
  const blobs = new Map();
  const entries = [];
  let total = 0;
  try {
    for (const file of values) {
      exact(file, ['name', 'class', 'chunk'], '待交付文件');
      filename(file.name);
      enforce(!blobs.has(file.name) && grant.classes.includes(file.class), 'scope', '文件重名或类别未获许可');
      number(file.chunk, pieceLimit, '分片大小', 1024);
      const bytes = boundedFile(join(directory, file.name), grant.maxBytes - total);
      blobs.set(file.name, bytes);
      enforce(bytes.length > 0, 'format', '不能交付空文件');
      total += bytes.length;
      entries.push({ ...file, bytes: bytes.length, hash: checksum(bytes) });
    }
    entries.sort((a, b) => a.name < b.name ? -1 : a.name === b.name ? 0 : 1);
    uniqueSorted(entries.map(file => file.name), '文件目录');
    return { blobs, entries, total };
  } catch (error) {
    for (const data of blobs.values()) data.fill(0);
    throw error;
  }
}

export function pack(config, { grant, policy, now, directory, files, signingKey }) {
  const terms = permitAt(config, grant, policy, now);
  const recipient = receiverOf(config, terms.receiver);
  const { blobs, entries, total } = prepareFiles(directory, files, terms);
  let key;
  try {
    const ephemeral = ephemeralKey();
    const draft = { trust: terms.trust, grant: objectHash(grant), transfer: randomBytes(32).toString('hex'),
      case: terms.case, edition: terms.edition, sender: terms.sender, receiver: terms.receiver,
      ephemeral: ephemeral.encoded, entries };
    key = senderKey(ephemeral.key, recipient.box, draft.transfer, objectHash(binding(draft)));
    const plans = layout(entries);
    const entryMap = new Map(entries.map(entry => [entry.name, entry]));
    const ciphertext = plans.map(piece => {
      const offset = piece.index * entryMap.get(piece.file).chunk;
      const bytes = blobs.get(piece.file).subarray(offset, offset + piece.bytes);
      return encryptChunk(bytes, key, chunkContext(draft, piece.file, piece.index, piece.bytes));
    });
    const pieces = plans.map((plan, pos) => ({
      ...plan, hash: checksum(Buffer.from(ciphertext[pos], 'base64'))
    }));
    const body = { ...draft, pieces };
    catalogScope(body, total, terms, grant);
    const manifest = signManifest(config, body, signingKey);
    const hash = objectHash(manifest);
    const packets = pieces.map((piece, pos) => ({
      manifest: hash, file: piece.file, index: piece.index, data: ciphertext[pos]
    }));
    return { manifest, grant, packets };
  } finally {
    key?.fill(0);
    for (const bytes of blobs.values()) bytes.fill(0);
  }
}

export function exportPack(directory, bundle) {
  enforce(!existsSync(directory), 'state', '密封档案目录已存在');
  const temp = directory + '.partial-' + randomBytes(8).toString('hex');
  mkdirSync(temp, { mode: 0o700 });
  try {
    saveJson(join(temp, 'manifest.json'), bundle.manifest);
    saveJson(join(temp, 'grant.json'), bundle.grant);
    for (const [index, packet] of bundle.packets.entries()) {
      saveJson(join(temp, 'piece-' + String(index).padStart(3, '0') + '.json'), packet);
    }
    renameSync(temp, directory);
  } finally {
    if (existsSync(temp)) rmSync(temp, { recursive: true });
  }
  return { manifest: objectHash(bundle.manifest), files: bundle.manifest.body.entries.length,
    pieces: bundle.packets.length };
}
