import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import {
  enforce, ExchangeError, loadJson, number, objectHash, saveJson
} from '../protocol/value.js';
import { pieceCountLimit, pieceLimit } from '../clearance/trust.js';
import { packetCoordinates } from '../protocol/catalog.js';
import { receive } from '../intake/stage.js';

export function readOffer(directory) {
  const manifest = loadJson(join(directory, 'manifest.json'));
  const grant = loadJson(join(directory, 'grant.json'), 16384);
  return { hash: objectHash(manifest), manifest, grant };
}

export function listPackets(directory) {
  const candidates = readdirSync(directory, { withFileTypes: true }).filter(entry =>
    /^piece-[0-9]{3}\.json$/.test(entry.name));
  enforce(candidates.length <= pieceCountLimit && candidates.every(entry => entry.isFile()),
    'format', '密封目录分片文件不符');
  return candidates.map(entry => entry.name).sort();
}

export function readPacket(path) {
  return packetCoordinates(loadJson(path, Math.ceil((pieceLimit + 28) / 3) * 4 + 512));
}

export function receiveFolder(db, directory, now, key, expected, from = 0, limit = 50) {
  number(from, pieceCountLimit - 1, '起始分片');
  number(limit, 100, '每次导入分片数', 1);
  const packetNames = listPackets(directory).filter(name => Number(name.slice(6, 9)) >= from);
  const selection = packetNames.slice(0, limit);
  const results = [];
  for (const name of selection) {
    try {
      const path = join(directory, name);
      const packet = readPacket(path);
      enforce(packet.manifest === expected, 'scope', '分片不是本次搬运的资料');
      results.push({ path: name, ...receive(db, packet, now, key) });
    } catch (error) {
      if (!(error instanceof ExchangeError) && error.code !== 'ENOENT') throw error;
      results.push({ path: name, refused: error.code });
    }
  }
  const next = packetNames.length > selection.length ? Number(packetNames[selection.length].slice(6, 9)) : null;
  return { results, next };
}

export function copyNeeded(source, destination, wanted) {
  enforce(Array.isArray(wanted) && wanted.length <= pieceCountLimit, 'format', '续传清单过大');
  const request = new Set(wanted.map(item => {
    enforce(item && typeof item.file === 'string' &&
      Number.isSafeInteger(item.index) && item.index >= 0, 'format', '续传分片坐标错误');
    return item.file + ':' + item.index;
  }));
  enforce(request.size === wanted.length, 'format', '续传清单含重复记录');
  const sent = [];
  const offer = readOffer(source);
  for (const name of listPackets(source)) {
    if (!request.size) break;
    const packet = readPacket(join(source, name));
    enforce(packet.manifest === offer.hash, 'scope', '源文件夹包含不同资料的分片');
    if (request.delete(packet.file + ':' + packet.index)) {
      saveJson(join(destination, name), packet);
      sent.push(name);
    }
  }
  return { hash: offer.hash, sent, unavailable: [...request].sort() };
}
