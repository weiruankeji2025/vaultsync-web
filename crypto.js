// VaultSync Web — 零知识加密核心 / Zero-knowledge crypto core
// 主密码永不离开设备；服务端/同步介质只看到密文。
// The master password never leaves the device; sync storage only sees ciphertext.
(function (global) {
  'use strict';
  const subtle = global.crypto && global.crypto.subtle;
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const KDF_ITERATIONS = 600000; // PBKDF2-HMAC-SHA256, OWASP 2023+ 推荐值 / OWASP recommendation
  const AAD = enc.encode('vaultsync-web-v1');

  const b64 = (buf) => {
    const bytes = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(s);
  };
  const unb64 = (str) => {
    const s = atob(str);
    const bytes = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
    return bytes;
  };

  async function deriveKey(password, salt, iterations) {
    const material = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  // 加密保险库对象 -> 可同步的密文信封 / Encrypt vault object -> syncable envelope
  async function encryptVault(password, vault, existingSaltB64) {
    const salt = existingSaltB64 ? unb64(existingSaltB64) : global.crypto.getRandomValues(new Uint8Array(16));
    const iv = global.crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(password, salt, KDF_ITERATIONS);
    const data = await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: AAD },
      key,
      enc.encode(JSON.stringify(vault))
    );
    return {
      app: 'vaultsync-web',
      version: 1,
      kdf: { name: 'PBKDF2-HMAC-SHA256', iterations: KDF_ITERATIONS, salt: b64(salt) },
      cipher: { name: 'AES-256-GCM', iv: b64(iv), data: b64(data) },
      updatedAt: new Date().toISOString(),
    };
  }

  // 解密；密码错误或密文被篡改都会抛错（AES-GCM 认证）
  // Decrypt; wrong password or tampering throws (AES-GCM authentication)
  function validateEnvelope(envelope) {
    if (!envelope || envelope.app !== 'vaultsync-web' || envelope.version !== 1 ||
        !envelope.kdf || !envelope.cipher) return false;
    // 校验 KDF 参数范围：防恶意文件用超大迭代数卡死页面，也防降级弱参数
    // Bound KDF parameters: prevents DoS via huge iteration counts and weak-parameter downgrade
    const it = envelope.kdf.iterations;
    try {
      return Number.isInteger(it) && it >= 100000 && it <= 5000000 &&
        unb64(envelope.kdf.salt).length >= 16 && unb64(envelope.cipher.iv).length === 12 &&
        unb64(envelope.cipher.data).length > 16;
    } catch { return false; }
  }

  async function decryptVault(password, envelope) {
    if (!validateEnvelope(envelope)) {
      throw new Error('不是有效的 VaultSync 保险库文件 / Not a valid VaultSync vault');
    }
    const key = await deriveKey(password, unb64(envelope.kdf.salt), envelope.kdf.iterations);
    const plain = await subtle.decrypt(
      { name: 'AES-GCM', iv: unb64(envelope.cipher.iv), additionalData: AAD },
      key,
      unb64(envelope.cipher.data)
    );
    return JSON.parse(dec.decode(plain));
  }

  // 条目合并：按 id 取 updatedAt 较新者，删除用墓碑标记，避免同步时复活
  // Merge entries by id, newest updatedAt wins; deletions are tombstones
  function mergeEntries(local, remote) {
    const byId = new Map();
    for (const e of [...(local || []), ...(remote || [])]) {
      const prev = byId.get(e.id);
      if (!prev || (e.updatedAt || 0) >= (prev.updatedAt || 0)) byId.set(e.id, e);
    }
    return [...byId.values()].sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  }

  function generatePassword(length, opts) {
    const o = Object.assign({ lower: true, upper: true, digits: true, symbols: true }, opts || {});
    let pool = '';
    if (o.lower) pool += 'abcdefghjkmnpqrstuvwxyz';
    if (o.upper) pool += 'ABCDEFGHJKMNPQRSTUVWXYZ';
    if (o.digits) pool += '23456789';
    if (o.symbols) pool += '!@#$%^&*()-_=+[]{}';
    if (!pool) pool = 'abcdefghjkmnpqrstuvwxyz';
    const out = [];
    const limit = 256 - (256 % pool.length); // 拒绝采样避免取模偏差 / rejection sampling, no modulo bias
    while (out.length < length) {
      const buf = global.crypto.getRandomValues(new Uint8Array(length * 2));
      for (const byte of buf) {
        if (byte >= limit) continue;
        out.push(pool[byte % pool.length]);
        if (out.length === length) break;
      }
    }
    return out.join('');
  }

  const api = { encryptVault, decryptVault, validateEnvelope, mergeEntries, generatePassword, KDF_ITERATIONS };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.VaultCrypto = api;
})(typeof window !== 'undefined' ? window : globalThis);
