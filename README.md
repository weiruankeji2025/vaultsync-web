# VaultSync Web · 密码同步助手

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-blue.svg)](https://weiruankeji2025.github.io/vaultsync-web/)
[![Zero Knowledge](https://img.shields.io/badge/Zero--Knowledge-AES--256--GCM-purple.svg)](SECURITY.md)

🚀 **在线使用 / Try it now: https://weiruankeji2025.github.io/vaultsync-web/**

**端到端加密、零知识、纯网页的密码同步工具。无需安装 App，打开网页即可在手机与电脑间同步密码；同步介质（GitHub / WebDAV / 文件）永远只看到密文。**

**End-to-end encrypted, zero-knowledge password sync that runs entirely in your browser. No app to install — open the page on phone or desktop and sync; the sync storage (GitHub / WebDAV / file) only ever sees ciphertext.**

## 为什么安全 / Why it is secure

| 机制 / Mechanism | 说明 / Details |
|---|---|
| 零知识架构 / Zero-knowledge | 主密码永不离开设备，服务器与同步介质只存密文 / Master password never leaves your device; storage holds ciphertext only |
| 密钥派生 / Key derivation | PBKDF2-HMAC-SHA256，600,000 次迭代（OWASP 推荐）+ 随机盐 / 600k iterations (OWASP) + random salt |
| 加密 / Encryption | AES-256-GCM，每次保存随机 IV，篡改必被发现 / fresh IV per save, tamper-evident |
| 本地存储 / Local storage | 只存密文信封；明文与主密码仅在内存，5 分钟无操作自动锁定 / ciphertext only on disk; auto-lock after 5 min idle |
| 页面隔离 / Page isolation | 严格 CSP，零外部资源、零第三方脚本、零追踪 / strict CSP, zero external resources or trackers |
| 同步合并 / Sync merge | 按条目时间戳合并，删除用墓碑标记，多设备修改不互相覆盖 / per-entry merge with tombstones |

参考主流模式：Bitwarden / 1Password 的零知识云同步 + KeePass 的文件同步，合并为「网页端 + 自选同步介质」。
Inspired by Bitwarden/1Password zero-knowledge cloud sync and KeePass file sync, combined into "web app + bring-your-own sync storage".

> ⚠️ 忘记主密码 = 数据永久无法恢复。没有任何后门，这正是安全设计的意义。请使用长而独特的口令短语，并另行备份加密文件。
> ⚠️ Forgotten master password = data permanently unrecoverable. There is no backdoor — that is the point. Use a long unique passphrase and keep an encrypted backup file.

## 使用方法 / Usage

### 方式一：在线使用（推荐）/ Option 1: Use online (recommended)
打开 GitHub Pages 部署的页面即可（见仓库 About 链接），或把本仓库文件放到任意静态托管（GitHub Pages / Cloudflare Pages / 自己的服务器）。
Open the GitHub Pages deployment (see repo About link), or host these static files anywhere (GitHub Pages / Cloudflare Pages / your own server).

### 方式二：本地打开 / Option 2: Run locally
下载本仓库，用任意静态服务器打开（WebCrypto 需要 https 或 localhost）：
Download this repo and serve it statically (WebCrypto requires https or localhost):

```bash
npx serve .
# 打开 http://localhost:3000
```

### 同步设置 / Sync setup
1. **GitHub Gist**：在 GitHub 创建一个仅含 `gist` 权限的 Token，填入页面，点「推送」自动创建 secret Gist（知道链接的人可访问，但内容是密文）；在另一台设备填入同一 Token 与 Gist ID，点「拉取」。
   Create a GitHub token with only the `gist` scope, paste it, press Push to create a secret gist (anyone with the link can fetch it, but it is ciphertext); on another device enter the same token + Gist ID and press Pull.
2. **WebDAV**：填入坚果云 / Nextcloud 等的 WebDAV 文件地址与应用密码，推送/拉取即可。注意目标服务器需允许跨域（CORS）。
   Enter your WebDAV file URL (Nutstore/Nextcloud…) and app password. The server must allow CORS.
3. **加密文件**：导出 `vaultsync-encrypted.json`，通过任意渠道（网盘、邮件、U 盘）传到另一台设备导入。文件本身是密文，可放心传输。
   Export the encrypted JSON and move it via any channel; it is ciphertext and safe to transfer.

日常流程：解锁 → 修改 → 推送；换设备：拉取 → 解锁。
Daily flow: Unlock → edit → Push. On another device: Pull → Unlock.

## 文件说明 / Files

- `index.html` — 页面结构与严格 CSP / page structure & strict CSP
- `crypto.js` — 加密核心（可独立审计、Node 可测）/ crypto core (auditable, Node-testable)
- `app.js` — 界面与同步逻辑 / UI & sync logic
- `styles.css` — 样式 / styles
- `test.js` — 测试 / tests: `node test.js`
- `SECURITY.md` — 安全模型与威胁分析 / security model & threat analysis

## 安全边界 / Security boundaries

- 本工具防的是：同步介质被攻破、网络窃听、云服务商窥探。/ Protects against: compromised sync storage, network sniffing, curious cloud providers.
- 本工具不防：设备已被植入木马/键盘记录、主密码过于简单被离线爆破、钓鱼页面冒充本页面。请核对网址，使用强口令。
  Does not protect against: malware/keyloggers on your device, weak master passwords, phishing look-alike pages. Check the URL; use a strong passphrase.
- 建议自托管或核对页面源码后再输入主密码。/ Self-hosting, or auditing the page source before entering your master password, is recommended.

## 许可证 / License

MIT — 见 [LICENSE](LICENSE)。/ MIT — see [LICENSE](LICENSE).

## 已知限制 / Known limitations

- iOS Safari 可能在长期不用后清理本地存储，务必开启同步或定期导出加密文件备份。/ iOS Safari may evict local storage after long disuse; enable sync or export encrypted backups regularly.
- 多设备合并按修改时间取新者，设备时钟偏差过大时可能出现旧数据覆盖新数据，请保持各设备时间准确。/ Merging is last-writer-wins by timestamp; keep device clocks accurate.
- 主密码修改后需推送同步，其他设备用新密码拉取。/ After changing the master password, Push, then pull on other devices with the new password.
