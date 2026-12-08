import { createHash } from 'node:crypto';
import { existsSync, openSync, closeSync, fstatSync, readSync, writeFileSync, renameSync, rmSync } from 'node:fs';
import { randomUUID } from 'node:crypto';

export class ExchangeError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ExchangeError';
    this.code = code;
  }
}

export function enforce(condition, code, message) {
  if (!condition) throw new ExchangeError(code, message);
}

export function exact(data, properties, label) {
  enforce(data && (Object.getPrototypeOf(data) === Object.prototype ||
    Object.getPrototypeOf(data) === null), 'format', label + '必须是对象');
  const keys = Object.keys(data);
  enforce(keys.length === properties.length && properties.every(key => Object.hasOwn(data, key)),
    'format', label + '字段不符');
  return data;
}

export function token(data, label = '标识') {
  enforce(typeof data === 'string' && /^[a-z][a-z0-9-]{0,47}$/.test(data),
    'format', label + '格式不符');
  return data;
}

export function filename(data) {
  enforce(typeof data === 'string' && /^[a-z0-9][a-z0-9_.-]{0,59}$/.test(data) &&
    !data.endsWith('.') && !data.includes('..'), 'format', '文件名格式不符');
  return data;
}

export function number(data, max, label, min = 0) {
  enforce(Number.isSafeInteger(data) && data >= min && data <= max, 'format', label + '越界');
  return data;
}

export function time(data) {
  return number(data, 3650 * 86400 * 1000, '事件时刻');
}

export function checksum(data) {
  return createHash('sha256').update(data).digest('hex');
}

export function digest(data) {
  enforce(typeof data === 'string' && /^[a-f0-9]{64}$/.test(data), 'format', '摘要格式不符');
  return data;
}

export function items(data, limit, label, min = 0) {
  enforce(Array.isArray(data) && data.length >= min && data.length <= limit, 'format', label + '数量越界');
  return data;
}

export function uniqueSorted(values, label) {
  enforce(values.every((value, i) => i === 0 || values[i - 1] < value), 'format', label + '必须去重并排序');
  return values;
}

export function canonical(value, depth = 0) {
  enforce(depth <= 14, 'format', '文书嵌套过深');
  if (value === null || ['boolean', 'string'].includes(typeof value)) return JSON.stringify(value);
  if (typeof value === 'number' && Number.isSafeInteger(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(item => canonical(item, depth + 1)).join(',') + ']';
  enforce(value && typeof value === 'object' &&
    [Object.prototype, null].includes(Object.getPrototypeOf(value)), 'format', '无效文书值');
  return '{' + Object.keys(value).sort().map(key =>
    JSON.stringify(key) + ':' + canonical(value[key], depth + 1)).join(',') + '}';
}

export function objectHash(value) {
  return checksum(Buffer.from(canonical(value)));
}

export function binary(text, size, label, min = size) {
  enforce(typeof text === 'string' && text.length <= Math.ceil(size / 3) * 4, 'format', label + '编码长度越界');
  const bytes = Buffer.from(text, 'base64');
  enforce(bytes.length >= min && bytes.length <= size && bytes.toString('base64') === text,
    'format', label + '不是规范编码');
  return bytes;
}

export function boundedFile(path, max) {
  const fd = openSync(path, 'r');
  try {
    const stat = fstatSync(fd);
    enforce(stat.isFile() && stat.size <= max, 'limit', '文件超出输入上限');
    const data = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < data.length) {
      const size = readSync(fd, data, offset, data.length - offset);
      enforce(size > 0, 'format', '读取时文件缩短');
      offset += size;
    }
    const more = Buffer.alloc(1);
    enforce(readSync(fd, more, 0, 1) === 0, 'format', '读取时文件增长');
    return data;
  } finally {
    closeSync(fd);
  }
}

export function loadJson(path, max = 512 * 1024) {
  const data = boundedFile(path, max);
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data));
  } catch {
    throw new ExchangeError('format', '文件不是有效的 UTF-8 JSON');
  }
}

export function saveJson(path, document) {
  const temp = path + '.' + randomUUID();
  try {
    writeFileSync(temp, canonical(document) + '\n', { mode: 0o600, flag: 'wx' });
    renameSync(temp, path);
  } finally {
    if (existsSync(temp)) rmSync(temp);
  }
}
