# 安全模型 / Security Model

## 威胁模型 / Threat model
- **假设攻击者能拿到**：同步介质上的全部数据（Gist / WebDAV / 导出文件）、浏览器本地存储、网络流量。
  **Assumed attacker access**: everything in sync storage, browser local storage, and network traffic.
- **目标**：在主密码足够强的前提下，攻击者无法恢复任何条目内容，也无法篡改而不被发现。
  **Goal**: with a strong master password, the attacker can neither recover entries nor tamper undetectably.
- **不在范围内**：设备端木马、键盘记录、屏幕窥探、钓鱼页面、弱口令离线爆破。
  **Out of scope**: device malware, keyloggers, shoulder surfing, phishing pages, offline cracking of weak passwords.

## 密码学设计 / Cryptographic design
- KDF：PBKDF2-HMAC-SHA256，600,000 次迭代，16 字节随机盐（每保险库固定，换主密码即换盐需重新加密——当前版本请新建保险库迁移）。
  PBKDF2-HMAC-SHA256, 600k iterations, 16-byte random salt per vault.
- 加密：AES-256-GCM，12 字节随机 IV（每次保存新生成），附加数据绑定格式版本 `vaultsync-web-v1`。
  AES-256-GCM, fresh 12-byte IV per save, AAD binds the format version.
- 随机数全部来自 `crypto.getRandomValues`；密码生成使用拒绝采样避免取模偏差。
  All randomness from `crypto.getRandomValues`; password generation uses rejection sampling.
- 全部使用浏览器原生 WebCrypto，无第三方加密库。/ Native WebCrypto only; no third-party crypto libraries.

## 数据流 / Data flow
明文条目 → JSON → AES-GCM 加密 → 密文信封 → localStorage / Gist / WebDAV / 文件。
Plaintext entries → JSON → AES-GCM → ciphertext envelope → localStorage / Gist / WebDAV / file.
主密码与同步 Token 永不写入 localStorage；Token 仅存 sessionStorage，关标签页即消失。
Master password and sync tokens are never written to localStorage; tokens live in sessionStorage only.

## 已知限制 / Known limitations
- PBKDF2 抗 GPU 爆破弱于 Argon2id；浏览器原生不支持 Argon2，引入 WASM 实现会扩大审计面，故采用 OWASP 推荐的 PBKDF2 参数并要求 12 位以上主密码。建议使用 16 位以上口令短语。
  PBKDF2 is weaker against GPU cracking than Argon2id; browsers lack native Argon2 and a WASM build widens the audit surface, so we use OWASP-recommended PBKDF2 parameters and require 12+ characters. 16+ passphrase recommended.
- 同步为手动推送/拉取 + 条目级合并；极端并发下以时间戳较新者为准。
  Sync is manual push/pull with per-entry merge; newest timestamp wins under concurrency.
- WebDAV 需服务器支持 CORS。/ WebDAV requires server CORS support.

## 漏洞报告 / Reporting vulnerabilities
请通过 GitHub Security Advisories 私下报告，不要公开 issue。/ Please report privately via GitHub Security Advisories, not public issues.
