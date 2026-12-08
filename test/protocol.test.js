import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { issueGrant, readGrant, permitAt } from '../clearance/decisions.js';
import { trustId } from '../clearance/trust.js';
import { binding, catalogScope, chunkContext, readManifest, signManifest } from '../protocol/catalog.js';
import { decryptChunk, receiverKey, identity, signDocument, verifyDocument } from '../protocol/crypto.js';
import { boundedFile, checksum, loadJson, objectHash, saveJson } from '../protocol/value.js';
import { exportPack, pack } from '../publication/seal.js';
import { copyNeeded, listPackets, readOffer, readPacket } from '../publication/transport.js';
import { files, grantTerms } from '../scripts/demonstration.js';
import { prepare, refused } from './setup.js';

test('strict role binding and independent signature purposes', t => {
  const { config, keys, trust, grant } = prepare(t);
  const duplicate = structuredClone(config);
  duplicate.receivers[0].verify = duplicate.senders[0].verify;
  refused(() => trustId(duplicate), 'identity');
  const g = grant('talk-one');
  assert.equal(g.body.trust, trust);
  assert.equal(readGrant(config, g).receiver, 'institute');
  refused(() => issueGrant(config, grantTerms('talk-one'), keys.workshop), 'identity');
  refused(() => verifyDocument('policy', g, config.authority), 'signature');
  const unsupported = { ...grantTerms('talk-one'), classes: ['design', 'budget'] };
  refused(() => issueGrant(config, unsupported, keys.authority), 'format');
  refused(() => grant('talk-one', { receiver: 'lab', classes: ['budget'] }), 'scope');
  refused(() => grant('talk-one', { start: 10, end: 10 }), 'window');
  refused(() => grant('talk-one', { edition: 0 }), 'format');
  const altered = structuredClone(g);
  altered.body.maxBytes++;
  refused(() => readGrant(config, altered), 'signature');
});

test('packet ciphertext, rewrap identity and cleartext binding', t => {
  const { draft, keys, config, docs } = prepare(t);
  const a = draft('talk-crypto');
  const b = draft('talk-crypto');
  assert.notEqual(a.hash, b.hash);
  assert.notEqual(a.manifest.body.transfer, b.manifest.body.transfer);
  assert.notEqual(a.packets[0].data, b.packets[0].data);
  const raw = readManifest(config, a.manifest);
  const body = raw.body;
  assert.equal(raw.total, docs['abstract.txt'].length + docs['proposal.txt'].length);
  const recipient = config.receivers[0];
  const fingerprint = objectHash(binding(body));
  const key = receiverKey(keys.instituteBox, recipient.box, body.ephemeral, body.transfer, fingerprint);
  const piece = body.pieces[0];
  const context = chunkContext(body, piece.file, piece.index, piece.bytes);
  assert.deepEqual(decryptChunk(a.packets[0].data, key, context, piece.bytes),
    docs['abstract.txt'].subarray(0, piece.bytes));
  assert.equal(checksum(Buffer.from(a.packets[0].data, 'base64')), piece.hash);
  refused(() => decryptChunk(a.packets[0].data, key, { ...context, index: 4 }, piece.bytes), 'integrity');
  refused(() => decryptChunk(b.packets[0].data, key, context, piece.bytes), 'integrity');
  refused(() => receiverKey(keys.labBox, recipient.box, body.ephemeral, body.transfer, fingerprint), 'identity');
  assert.equal(Buffer.from(a.packets[0].data, 'base64').includes('SYNTHETIC'), false);
});

test('catalog rejects contradictory pieces, disclosure scope and malformed entries', t => {
  const { config, draft, keys, grant, source, policy } = prepare(t);
  const record = draft('contract');
  const original = record.manifest.body;
  const order = structuredClone(original);
  [order.pieces[0], order.pieces[1]] = [order.pieces[1], order.pieces[0]];
  refused(() => signManifest(config, order, keys.workshop), 'format');
  const layout = structuredClone(original);
  layout.entries[0].bytes++;
  refused(() => signManifest(config, layout, keys.workshop), 'format');
  const unsigned = structuredClone(record.manifest);
  unsigned.body.entries[0].class = 'budget';
  refused(() => readManifest(config, unsigned), 'signature');
  const malformed = structuredClone(original);
  malformed.entries[0].name = '../abstract.txt';
  refused(() => signManifest(config, malformed, keys.workshop), 'format');
  const late = () => pack(config, { grant: record.grant, policy, now: 120, directory: source, files,
    signingKey: keys.workshop });
  refused(late, 'window');
  const smaller = grant('contract', { maxBytes: 1000 });
  refused(() => pack(config, { grant: smaller, policy, now: 20, directory: source, files,
    signingKey: keys.workshop }), 'limit');
  const allowed = permitAt(config, record.grant, policy, 20);
  refused(() => catalogScope(original, 1, { ...allowed, classes: ['abstract'] }, record.grant), 'scope');
});

test('export files can be paged and selected for resends without cleartext', t => {
  const { root, draft } = prepare(t);
  const bundle = draft('resend-one');
  const folder = join(root, 'dispatch');
  const returned = exportPack(folder, bundle);
  assert.equal(returned.manifest, bundle.hash);
  assert.equal(returned.pieces, bundle.packets.length);
  assert.deepEqual(readOffer(folder).grant, bundle.grant);
  const list = listPackets(folder);
  assert.equal(list.length, bundle.packets.length);
  assert.deepEqual(readPacket(join(folder, list.at(-1))), bundle.packets.at(-1));
  refused(() => exportPack(folder, bundle), 'state');
  const target = join(root, 'second-delivery');
  mkdirSync(target);
  const copies = copyNeeded(folder, target, [
    { file: 'abstract.txt', index: 1 },
    { file: 'proposal.txt', index: 3 }
  ]);
  assert.equal(copies.hash, bundle.hash);
  assert.deepEqual(copies.sent, ['piece-001.json']);
  assert.deepEqual(copies.unavailable, ['proposal.txt:3']);
  const sent = readFileSync(join(target, copies.sent[0]), 'utf8');
  assert.equal(sent.includes('SYNTHETIC'), false);
  assert.equal(JSON.parse(sent).manifest, bundle.hash);
  refused(() => copyNeeded(folder, target, [
    { file: 'abstract.txt', index: 1 }, { file: 'abstract.txt', index: 1 }
  ]), 'format');
});

test('document loading bounds and UTF-8 protect all file-based commands', t => {
  const { root } = prepare(t);
  const file = join(root, 'invalid.json');
  writeFileSync(file, Buffer.from([0xc0, 0x80]));
  refused(() => loadJson(file), 'format');
  refused(() => boundedFile(file, 1), 'limit');
  refused(() => boundedFile(root, 8192), 'limit');
  const saved = join(root, 'canonical.json');
  saveJson(saved, { z: false, a: ['桔', 1] });
  assert.equal(readFileSync(saved, 'utf8'), '{"a":["桔",1],"z":false}\n');
  const now = identity('ed25519');
  const doc = signDocument('protocol-test', { value: 'valid' }, now.private, now.public);
  doc.signature = doc.signature.replace(/=+$/, '');
  refused(() => verifyDocument('protocol-test', doc, now.public), 'format');
});
