// VaultSync Web — 界面与同步逻辑 / UI and sync logic
// 安全要点 / Security notes:
// - 主密码只存在内存中，锁定即清除；同步凭据只存 sessionStorage。
//   Master password lives only in memory; sync credentials only in sessionStorage.
// - 本地只保存密文信封（localStorage），明文永不落盘。
//   Only the ciphertext envelope is stored locally; plaintext never touches disk.
'use strict';
const $ = (id) => document.getElementById(id);
const LS_ENVELOPE = 'vaultsync.envelope';
const LS_SYNC = 'vaultsync.sync-settings';
let masterPassword = null;
let vault = null; // { entries: [...] }
let editingId = null;
let lockTimer = null;
let copiedPassword = false;

const msg = (id, text) => { $(id).textContent = text; };
const envelope = () => {
  try { return JSON.parse(localStorage.getItem(LS_ENVELOPE) || 'null'); } catch { return null; }
};
const saveEnvelope = (env) => localStorage.setItem(LS_ENVELOPE, JSON.stringify(env));
// 支持中文等非 ASCII 凭据的 Basic 认证编码 / Unicode-safe Basic auth encoding
const basicAuth = (user, pass) => 'Basic ' + btoa(String.fromCharCode(...new TextEncoder().encode(user + ':' + pass)));

function armAutoLock() {
  clearTimeout(lockTimer);
  lockTimer = setTimeout(lock, 5 * 60 * 1000);
}
['click', 'keydown', 'touchstart'].forEach((ev) =>
  document.addEventListener(ev, () => { if (vault) armAutoLock(); }, { passive: true }));

async function persist() {
  const prev = envelope();
  const env = await VaultCrypto.encryptVault(masterPassword, vault, prev && prev.kdf.salt);
  saveEnvelope(env);
  return env;
}

function lock() {
  masterPassword = null;
  vault = null;
  editingId = null;
  // 清除 DOM 中的明文残留 / Wipe plaintext left in the DOM
  $('entry-list').replaceChildren();
  $('search').value = '';
  clearEditor();
  if (copiedPassword && navigator.clipboard) navigator.clipboard.writeText('').catch(() => {});
  copiedPassword = false;
  $('vault-view').classList.add('hidden');
  $('unlock-view').classList.remove('hidden');
  $('master-password').value = '';
  $('gist-token').value = '';
  $('dav-pass').value = '';
  sessionStorage.removeItem('vaultsync.gist-token');
  sessionStorage.removeItem('vaultsync.dav-pass');
  msg('unlock-msg', '已锁定 / Locked');
}

function renderEntries() {
  if (!vault) return;
  const q = $('search').value.trim().toLowerCase();
  const list = $('entry-list');
  list.replaceChildren();
  const visible = vault.entries.filter((e) => !e.deleted &&
    (!q || [e.name, e.username, e.url].join(' ').toLowerCase().includes(q)));
  if (!visible.length) {
    const li = document.createElement('li');
    li.textContent = '暂无条目 / No entries yet';
    list.appendChild(li);
    return;
  }
  for (const e of visible) {
    const li = document.createElement('li');
    const name = document.createElement('div');
    name.className = 'name';
    name.textContent = e.name || '(未命名 / unnamed)';
    const meta = document.createElement('div');
    meta.className = 'meta';
    meta.textContent = [e.username, e.url].filter(Boolean).join(' · ');
    const actions = document.createElement('div');
    actions.className = 'actions';
    const mk = (label, fn) => {
      const b = document.createElement('button');
      b.textContent = label;
      b.onclick = fn;
      actions.appendChild(b);
    };
    mk('复制密码 / Copy password', async () => {
      try { await navigator.clipboard.writeText(e.password || ''); }
      catch { return msg('vault-msg', '复制失败，请手动复制 / Copy failed'); }
      copiedPassword = true;
      msg('vault-msg', '已复制，30 秒后请粘贴使用 / Copied');
      setTimeout(() => { if (copiedPassword) { navigator.clipboard.writeText('').catch(() => {}); copiedPassword = false; } }, 30000);
    });
    mk('复制账号 / Copy username', () => navigator.clipboard.writeText(e.username || '').catch(() => msg('vault-msg', '复制失败，请手动复制 / Copy failed')));
    mk('编辑 / Edit', () => startEdit(e));
    mk('删除 / Delete', async () => {
      e.deleted = true;
      e.updatedAt = Date.now();
      await persist();
      renderEntries();
      msg('vault-msg', '已删除，记得推送同步 / Deleted — remember to Push');
    });
    li.append(name, meta, actions);
    list.appendChild(li);
  }
}

function startEdit(e) {
  editingId = e.id;
  $('editor-title').textContent = '编辑条目 / Edit entry';
  $('f-name').value = e.name || '';
  $('f-url').value = e.url || '';
  $('f-username').value = e.username || '';
  $('f-password').value = e.password || '';
  $('f-notes').value = e.notes || '';
  $('btn-cancel-edit').classList.remove('hidden');
}
function clearEditor() {
  editingId = null;
  $('editor-title').textContent = '添加条目 / Add entry';
  ['f-name', 'f-url', 'f-username', 'f-password', 'f-notes'].forEach((id) => { $(id).value = ''; });
  $('btn-cancel-edit').classList.add('hidden');
}

async function unlock(create) {
  const pw = $('master-password').value;
  if (pw.length < 12) return msg('unlock-msg', '主密码至少 12 位 / Master password must be 12+ characters');
  try {
    if (create) {
      if (envelope() && !confirm('已有保险库数据，新建将覆盖本地密文。继续？\nExisting vault found. Creating a new one overwrites local ciphertext. Continue?')) return;
      vault = { entries: [] };
      masterPassword = pw;
      localStorage.removeItem(LS_ENVELOPE); // 新保险库用新盐 / fresh salt for a new vault
      await persist();
    } else {
      const env = envelope();
      if (!env) return msg('unlock-msg', '本地还没有保险库：先拉取同步数据，或新建。/ No local vault: pull first, or create one.');
      const decrypted = await VaultCrypto.decryptVault(pw, env);
      if (!decrypted || !Array.isArray(decrypted.entries)) throw new Error('bad vault structure');
      vault = decrypted;
      masterPassword = pw;
    }
    $('unlock-view').classList.add('hidden');
    $('vault-view').classList.remove('hidden');
    msg('unlock-msg', '');
    renderEntries();
    armAutoLock();
  } catch {
    vault = null;
    masterPassword = null;
    msg('unlock-msg', '解锁失败：主密码错误或数据损坏 / Unlock failed: wrong password or corrupted data');
  }
}

// ---------- 同步后端 / Sync backends（只传密文 / ciphertext only） ----------
function syncSettings(save) {
  const fields = ['sync-method', 'gist-id', 'dav-url', 'dav-user'];
  if (save) {
    const obj = {};
    fields.forEach((id) => { obj[id] = $(id).value; });
    localStorage.setItem(LS_SYNC, JSON.stringify(obj));
    sessionStorage.setItem('vaultsync.gist-token', $('gist-token').value);
    sessionStorage.setItem('vaultsync.dav-pass', $('dav-pass').value);
  } else {
    try {
      const obj = JSON.parse(localStorage.getItem(LS_SYNC) || '{}');
      fields.forEach((id) => { if (obj[id]) $(id).value = obj[id]; });
    } catch { /* ignore */ }
    $('gist-token').value = sessionStorage.getItem('vaultsync.gist-token') || '';
    $('dav-pass').value = sessionStorage.getItem('vaultsync.dav-pass') || '';
  }
  updateSyncFields();
}
function updateSyncFields() {
  const m = $('sync-method').value;
  $('sync-gist').classList.toggle('hidden', m !== 'gist');
  $('sync-webdav').classList.toggle('hidden', m !== 'webdav');
  $('sync-file').classList.toggle('hidden', m !== 'file');
}

async function pullRemote() {
  const method = $('sync-method').value;
  if (method === 'gist') {
    const id = $('gist-id').value.trim();
    if (!id) throw new Error('请先填写 Gist ID / Enter the Gist ID first');
    const res = await fetch('https://api.github.com/gists/' + encodeURIComponent(id), {
      headers: { Authorization: 'Bearer ' + $('gist-token').value, Accept: 'application/vnd.github+json' },
    });
    if (!res.ok) throw new Error('GitHub 返回 HTTP ' + res.status);
    const gist = await res.json();
    const file = gist.files['vaultsync.json'];
    if (!file) throw new Error('Gist 里没有 vaultsync.json / vaultsync.json not found in gist');
    // 大文件会被 API 截断，需走 raw_url / Large files are truncated by the API; use raw_url
    if (file.truncated && file.raw_url) {
      const raw = await fetch(file.raw_url, { headers: { Authorization: 'Bearer ' + $('gist-token').value } });
      if (!raw.ok) throw new Error('GitHub 返回 HTTP ' + raw.status);
      return raw.json();
    }
    return JSON.parse(file.content);
  }
  if (method === 'webdav') {
    if (!$('dav-url').value.startsWith('https://')) throw new Error('WebDAV 地址必须用 https / WebDAV URL must use https');
    const res = await fetch($('dav-url').value, {
      headers: { Authorization: basicAuth($('dav-user').value, $('dav-pass').value) },
    });
    if (!res.ok) throw new Error('WebDAV 返回 HTTP ' + res.status);
    return res.json();
  }
  throw new Error('文件方式请用下方导入 / Use the import picker for file sync');
}

async function pushRemote(env) {
  const method = $('sync-method').value;
  const content = JSON.stringify(env, null, 2);
  if (method === 'gist') {
    const id = $('gist-id').value.trim();
    const res = await fetch('https://api.github.com/gists' + (id ? '/' + encodeURIComponent(id) : ''), {
      method: id ? 'PATCH' : 'POST',
      headers: {
        Authorization: 'Bearer ' + $('gist-token').value,
        Accept: 'application/vnd.github+json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        description: 'VaultSync Web encrypted vault (ciphertext only)',
        public: false,
        files: { 'vaultsync.json': { content } },
      }),
    });
    if (!res.ok) throw new Error('GitHub 返回 HTTP ' + res.status);
    const gist = await res.json();
    $('gist-id').value = gist.id;
    return;
  }
  if (method === 'webdav') {
    if (!$('dav-url').value.startsWith('https://')) throw new Error('WebDAV 地址必须用 https / WebDAV URL must use https');
    const res = await fetch($('dav-url').value, {
      method: 'PUT',
      headers: {
        Authorization: basicAuth($('dav-user').value, $('dav-pass').value),
        'Content-Type': 'application/json',
      },
      body: content,
    });
    if (!res.ok) throw new Error('WebDAV 返回 HTTP ' + res.status);
    return;
  }
  throw new Error('文件方式请用导出按钮 / Use Export for file sync');
}

// 拉取后与本地合并，避免覆盖未同步的修改 / Pull merges with local to avoid losing unsynced changes
async function doPull() {
  syncSettings(true);
  try {
    msg('sync-msg', '拉取中… / Pulling…');
    const remote = await pullRemote();
    if (!VaultCrypto.validateEnvelope(remote)) throw new Error('远端数据不是有效的保险库 / Remote data is not a valid vault');
    if (vault && masterPassword) {
      const remoteVault = await VaultCrypto.decryptVault(masterPassword, remote);
      vault.entries = VaultCrypto.mergeEntries(vault.entries, remoteVault.entries);
      await persist();
      renderEntries();
      msg('sync-msg', '拉取并合并完成，记得再推送一次让云端也最新 / Pulled & merged; Push once to update the cloud copy');
    } else {
      if (envelope() && !confirm('本地已有保险库，拉取将覆盖本地密文（未推送的修改会丢失）。继续？\nLocal vault exists; pulling overwrites it (unpushed changes will be lost). Continue?')) {
        return msg('sync-msg', '已取消拉取 / Pull cancelled');
      }
      saveEnvelope(remote);
      msg('sync-msg', '拉取完成，输入主密码解锁 / Pulled. Enter master password to unlock');
    }
  } catch (e) {
    msg('sync-msg', '拉取失败 / Pull failed: ' + e.message);
  }
}
async function doPush() {
  syncSettings(true);
  try {
    if (!vault) return msg('sync-msg', '请先解锁保险库再推送 / Unlock the vault before pushing');
    msg('sync-msg', '推送中… / Pushing…');
    // 先拉取合并，避免覆盖其他设备未同步的修改（文件方式除外）
    // Pull & merge first so other devices' changes are not clobbered (except file sync)
    if ($('sync-method').value !== 'file') {
      try {
        const remote = await pullRemote();
        if (VaultCrypto.validateEnvelope(remote)) {
          const remoteVault = await VaultCrypto.decryptVault(masterPassword, remote);
          vault.entries = VaultCrypto.mergeEntries(vault.entries, remoteVault.entries);
          renderEntries();
        }
      } catch (e) {
        // 远端尚不存在（首次推送）时忽略；其他错误则中止，避免盲目覆盖
        // Ignore "not found yet" on first push; abort on other errors instead of blind overwrite
        if (!/HTTP 404|Gist ID/.test(e.message)) throw e;
      }
    }
    const env = await persist();
    await pushRemote(env);
    syncSettings(true);
    msg('sync-msg', '推送完成（云端只有密文）/ Pushed (cloud holds ciphertext only)');
  } catch (e) {
    msg('sync-msg', '推送失败 / Push failed: ' + e.message);
  }
}

// ---------- 事件绑定 / Event wiring ----------
$('btn-unlock').onclick = () => unlock(false);
$('btn-create').onclick = () => unlock(true);
$('btn-lock').onclick = lock;
$('btn-change-pw').onclick = async () => {
  if (!vault) return;
  const next = prompt('输入新主密码（至少 12 位）/ New master password (12+ characters)');
  if (!next) return;
  if (next.length < 12) return msg('vault-msg', '新主密码至少 12 位 / New password must be 12+ characters');
  if (next !== prompt('再输入一次确认 / Enter again to confirm')) return msg('vault-msg', '两次输入不一致 / Passwords do not match');
  masterPassword = next;
  localStorage.removeItem(LS_ENVELOPE); // 换新盐重新加密 / re-encrypt with a fresh salt
  await persist();
  msg('vault-msg', '主密码已修改，记得推送同步（旧密码将无法解锁云端新数据）/ Master password changed — Push to sync');
};
$('search').oninput = renderEntries;
$('btn-gen').onclick = () => { $('f-password').value = VaultCrypto.generatePassword(20); };
$('btn-cancel-edit').onclick = clearEditor;
$('btn-save-entry').onclick = async () => {
  const entry = {
    id: editingId || (crypto.randomUUID ? crypto.randomUUID() : Date.now() + '-' + Math.random().toString(36).slice(2)),
    name: $('f-name').value.trim(),
    url: $('f-url').value.trim(),
    username: $('f-username').value.trim(),
    password: $('f-password').value,
    notes: $('f-notes').value,
    updatedAt: Date.now(),
  };
  if (!entry.name && !entry.username) return msg('vault-msg', '名称或账号至少填一个 / Name or username required');
  const i = vault.entries.findIndex((e) => e.id === entry.id);
  if (i >= 0) vault.entries[i] = entry; else vault.entries.unshift(entry);
  await persist();
  clearEditor();
  renderEntries();
  msg('vault-msg', '已保存到本地密文，记得推送同步 / Saved locally (encrypted); remember to Push');
};
$('sync-method').onchange = updateSyncFields;
$('btn-pull').onclick = doPull;
$('btn-push').onclick = doPush;
$('btn-export').onclick = async () => {
  const env = vault ? await persist() : envelope();
  if (!env) return msg('sync-msg', '还没有可导出的保险库 / Nothing to export yet');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(env, null, 2)], { type: 'application/json' }));
  a.download = 'vaultsync-encrypted.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
};
$('import-file').onchange = async (ev) => {
  const file = ev.target.files[0];
  if (!file) return;
  if (file.size > 5 * 1048576) return msg('sync-msg', '文件过大（上限 5MB）/ File too large (5MB max)');
  try {
    const env = JSON.parse(await file.text());
    if (!VaultCrypto.validateEnvelope(env)) throw new Error('文件格式不对 / Invalid file');
    if (envelope() && !confirm('本地已有保险库，导入将覆盖本地密文。继续？\nLocal vault exists; importing overwrites it. Continue?')) return;
    saveEnvelope(env);
    msg('sync-msg', '导入完成，输入主密码解锁 / Imported. Enter master password to unlock');
  } catch (e) {
    msg('sync-msg', '导入失败 / Import failed: ' + e.message);
  }
};
syncSettings(false);
