// VaultSync Web 测试 / Tests — 运行 / run: node test.js
'use strict';
const assert = require('assert');
const { encryptVault, decryptVault, validateEnvelope, mergeEntries, generatePassword } = require('./crypto.js');

(async () => {
  const vault = { entries: [{ id: '1', name: 'GitHub', username: 'me', password: 's3cret!', updatedAt: 1 }] };

  // 1. 加密往返 / Round-trip
  const env = await encryptVault('correct horse battery staple', vault);
  assert.strictEqual(env.app, 'vaultsync-web');
  assert.ok(!JSON.stringify(env).includes('s3cret'), '密文不得包含明文 / ciphertext must not contain plaintext');
  const back = await decryptVault('correct horse battery staple', env);
  assert.deepStrictEqual(back, vault);

  // 2. 错误密码必须失败 / Wrong password must fail
  await assert.rejects(() => decryptVault('wrong password here', env));

  // 3. 篡改密文必须被发现 / Tampering must be detected (AES-GCM)
  const tampered = JSON.parse(JSON.stringify(env));
  const raw = Buffer.from(tampered.cipher.data, 'base64');
  raw[0] ^= 1;
  tampered.cipher.data = raw.toString('base64');
  await assert.rejects(() => decryptVault('correct horse battery staple', tampered));

  // 4. 每次加密 IV 不同 / Fresh IV every encryption
  const env2 = await encryptVault('correct horse battery staple', vault, env.kdf.salt);
  assert.notStrictEqual(env.cipher.iv, env2.cipher.iv);
  assert.notStrictEqual(env.cipher.data, env2.cipher.data);

  // 5. 合并取较新者、墓碑不复活 / Merge: newest wins, tombstones stick
  const merged = mergeEntries(
    [{ id: 'a', name: 'old', updatedAt: 1 }, { id: 'b', name: 'keep', updatedAt: 5 }],
    [{ id: 'a', name: 'new', updatedAt: 2 }, { id: 'b', deleted: true, updatedAt: 6 }]
  );
  assert.strictEqual(merged.find((e) => e.id === 'a').name, 'new');
  assert.strictEqual(merged.find((e) => e.id === 'b').deleted, true);

  // 6. 密码生成 / Password generation
  const pw = generatePassword(20);
  assert.strictEqual(pw.length, 20);
  assert.notStrictEqual(generatePassword(20), generatePassword(20));

  // 7. 恶意 KDF 参数必须被拒绝 / Malicious KDF parameters must be rejected
  const dos = JSON.parse(JSON.stringify(env));
  dos.kdf.iterations = 999999999;
  await assert.rejects(() => decryptVault('correct horse battery staple', dos));
  const weak = JSON.parse(JSON.stringify(env));
  weak.kdf.iterations = 1;
  await assert.rejects(() => decryptVault('correct horse battery staple', weak));

  // 8. 信封校验 / Envelope validation
  assert.strictEqual(validateEnvelope(env), true);
  assert.strictEqual(validateEnvelope(null), false);
  assert.strictEqual(validateEnvelope({ app: 'vaultsync-web', version: 1 }), false);
  assert.strictEqual(validateEnvelope(dos), false);

  console.log('ALL TESTS PASSED (8 groups) / 全部测试通过（8 组）');
})().catch((e) => { console.error(e); process.exit(1); });
