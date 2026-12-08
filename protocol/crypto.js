import {
  createCipheriv, createDecipheriv, createPrivateKey, createPublicKey,
  diffieHellman, generateKeyPairSync, hkdfSync, randomBytes, sign, verify
} from 'node:crypto';
import { binary, canonical, enforce, exact, ExchangeError } from './value.js';

function serialize(key) {
  return key.export({ format: 'der', type: key.type === 'private' ? 'pkcs8' : 'spki' }).toString('base64');
}

export function identity(type) {
  enforce(type === 'ed25519' || type === 'x25519', 'format', '未知密钥种类');
  const keys = generateKeyPairSync(type);
  return { public: serialize(keys.publicKey), private: serialize(keys.privateKey) };
}

export function publicKey(encoded, type) {
  try {
    const key = createPublicKey({ key: binary(encoded, 44, '公钥'), format: 'der', type: 'spki' });
    enforce(key.asymmetricKeyType === type && serialize(key) === encoded, 'format', '公钥种类错误');
    return key;
  } catch {
    throw new ExchangeError('format', '无效公钥');
  }
}

function privateKey(encoded, type, expected) {
  let key;
  try {
    key = createPrivateKey({ key: binary(encoded, 48, '私钥'), format: 'der', type: 'pkcs8' });
  } catch {
    throw new ExchangeError('identity', '无效私钥');
  }
  enforce(key.asymmetricKeyType === type && serialize(createPublicKey(key)) === expected,
    'identity', '私钥与固定的角色身份不匹配');
  return key;
}

function signedBytes(domain, body) {
  return Buffer.from('cooperation-vault/1/' + domain + '\n' + canonical(body));
}

export function signDocument(domain, body, secret, expected) {
  const key = privateKey(secret, 'ed25519', expected);
  return { body, signature: sign(null, signedBytes(domain, body), key).toString('base64') };
}

export function verifyDocument(domain, document, expected) {
  exact(document, ['body', 'signature'], '签署文书');
  const signature = binary(document.signature, 64, '签名');
  enforce(verify(null, signedBytes(domain, document.body), publicKey(expected, 'ed25519'), signature),
    'signature', '签署文书认证未通过');
  return document.body;
}

export function ephemeralKey() {
  const pair = generateKeyPairSync('x25519');
  return { key: pair.privateKey, encoded: serialize(pair.publicKey) };
}

function derive(secret, remote, transfer, context) {
  try {
    const exchange = diffieHellman({ privateKey: secret, publicKey: publicKey(remote, 'x25519') });
    try {
      return Buffer.from(hkdfSync('sha256', exchange, Buffer.from(transfer, 'hex'),
        Buffer.from('cooperation-vault/1/chunk/' + context), 32));
    } finally {
      exchange.fill(0);
    }
  } catch {
    throw new ExchangeError('identity', '无法为指定收件方建立分片密钥');
  }
}

export function senderKey(ephemeral, receiver, transfer, context) {
  return derive(ephemeral, receiver, transfer, context);
}

export function receiverKey(secret, receiver, ephemeral, transfer, context) {
  return derive(privateKey(secret, 'x25519', receiver), ephemeral, transfer, context);
}

export function encryptChunk(data, key, context) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(Buffer.from(canonical(context)));
  const sealed = Buffer.concat([cipher.update(data), cipher.final()]);
  return Buffer.concat([nonce, sealed, cipher.getAuthTag()]).toString('base64');
}

export function decryptChunk(encoded, key, context, size) {
  const packet = binary(encoded, size + 28, '密封分片');
  let partial;
  try {
    const cipher = createDecipheriv('aes-256-gcm', key, packet.subarray(0, 12));
    cipher.setAAD(Buffer.from(canonical(context)));
    cipher.setAuthTag(packet.subarray(packet.length - 16));
    partial = cipher.update(packet.subarray(12, packet.length - 16));
    return Buffer.concat([partial, cipher.final()]);
  } catch {
    throw new ExchangeError('integrity', '密封分片认证失败');
  } finally {
    partial?.fill(0);
  }
}
