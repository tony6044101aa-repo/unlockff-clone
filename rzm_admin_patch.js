// language: JavaScript, file: deploy-render/rzm_admin_patch.js, runtime: Node 18+
// Standalone RZM authority patch: persistent accounts, owner-only admin API, plan/expiry enforcement.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = __dirname;
const DB_FILE = process.env.RZM_DB_FILE || path.join(ROOT, 'data', 'rzm-db.json');
const OWNER_USER = process.env.RZM_OWNER_USER || 'marconista2301@gmail.com';
const OWNER_PASS = process.env.RZM_OWNER_PASS || 'Maoli121523#';
const OWNER_SECRET = process.env.RZM_OWNER_SECRET || 'rzm-owner-change-me';

fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });
function load() { try { return JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch { return { seq: 1000, accounts: {}, sessions: {}, activity: [] }; } }
let DB = load();
if (!DB.keys) DB.keys = {};
if (!DB.activity) DB.activity = [];

function save() { const tmp = DB_FILE + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(DB, null, 2)); fs.renameSync(tmp, DB_FILE); }
function now() { return Date.now(); }
function randHex(n) { return crypto.randomBytes(n).toString('hex'); }
function hashPass(pw, salt) { salt = salt || randHex(16); const h = crypto.scryptSync(String(pw), salt, 32).toString('hex'); return salt + ':' + h; }
function verifyPass(pw, stored) { const [salt, h] = String(stored).split(':'); if (!salt || !h) return false; const chk = crypto.scryptSync(String(pw), salt, 32).toString('hex'); return crypto.timingSafeEqual(Buffer.from(h, 'hex'), Buffer.from(chk, 'hex')); }
function ipOf(req) { return (req.headers['x-forwarded-for'] || req.headers['x-real-ip'] || req.socket.remoteAddress || '').split(',')[0].trim(); }
function ownerToken(req) { const h = req.headers.authorization || ''; return h.startsWith('Bearer ') ? h.slice(7) : ''; }
function validOwnerToken(t) {
  if (!t || typeof t !== 'string') return false;
  const body = t.split('.')[0], sig = t.split('.')[1];
  if (!body || !sig) return false;
  const expected = crypto.createHmac('sha256', OWNER_SECRET).update(body).digest('base64url');
  if (sig !== expected) return false;
  try {
    const s = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    return s.owner === OWNER_USER && s.exp > now();
  } catch { return false; }
}
function isOwner(req) { return validOwnerToken(ownerToken(req)); }
function publicAccount(a) { return { id: a.id, accountId: a.accountId, label: a.label || '', active: a.active !== false, planStartedAt: a.planStartedAt, expiresAt: a.expiresAt, days: a.days || 0, ip: a.ip || '', lastIp: a.lastIp || '', lastSeenAt: a.lastSeenAt || null, createdAt: a.createdAt, revokedAt: a.revokedAt || null }; }
function logActivity(a) { DB.activity.unshift(a); DB.activity = DB.activity.slice(0, 500); save(); }

if (!Object.values(DB.accounts).some(a => a.owner)) {
  const id = String(++DB.seq);
  DB.accounts[id] = { id, accountId: 'OWNER', label: 'Owner', owner: true, pass: hashPass(OWNER_PASS), active: true, planStartedAt: now(), expiresAt: now() + (parseInt(process.env.RZM_OWNER_DAYS) || 99999) * 864e5, days: parseInt(process.env.RZM_OWNER_DAYS) || 99999, createdAt: now() };
  save();
}

function serve(res, code, value, headers) {
  res.writeHead(code, Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type, Authorization' }, headers || {}));
  res.end(JSON.stringify(value));
}

function readBody(req) { return new Promise(resolve => { let d=''; req.on('data', c => { d += c; if(d.length > 1e6) req.destroy(); }); req.on('end', () => { try { resolve(JSON.parse(d || '{}')); } catch { resolve({}); } }); }); }

async function handle(req, res) {
  const u = new URL(req.url, 'http://rzm');
  const p = u.pathname;
  if (req.method === 'OPTIONS') return res.end();

  if (p === '/admin-rzm/login' && req.method === 'POST') {
    const body = await readBody(req);
    const user = String(body.username || '');
    const password = String(body.password || '');
    if (user !== OWNER_USER || password !== OWNER_PASS) return serve(res, 401, { error: 'Credenciais inválidas' });
    const sess = { owner: OWNER_USER, iat: now(), exp: now() + 7 * 24 * 3600e3, ip: ipOf(req) };
    const tokBody = Buffer.from(JSON.stringify(sess)).toString('base64url');
    const token = tokBody + '.' + crypto.createHmac('sha256', OWNER_SECRET).update(tokBody).digest('base64url');
    return serve(res, 200, { token, user: OWNER_USER });
  }
  if (!p.startsWith('/admin-rzm/')) return false;
  if (!isOwner(req)) return serve(res, 401, { error: 'Autenticação do dono obrigatória' });

  if (p === '/admin-rzm/keys' && req.method === 'GET') {
    return serve(res, 200, { keys: Object.values(DB.keys).sort((a,b) => b.createdAt-a.createdAt), activity: DB.activity.slice(0,100) });
  }
  if (p === '/admin-rzm/keys/create' && req.method === 'POST') {
    const b = await readBody(req);
    const days = Math.max(1, parseInt(b.days, 10) || 30);
    const count = Math.max(1, Math.min(100, parseInt(b.count, 10) || 1));
    const boundAccountId = String(b.accountId || '').trim() || '';
    const keys = [];
    for (let i=0;i<count;i++) {
      const seg = () => crypto.randomBytes(3).toString('hex').toUpperCase();
      let key = `RZM-${seg()}-${seg()}-${seg()}`;
      while (DB.keys[key]) key = `RZM-${seg()}-${seg()}-${seg()}`;
      const k = { key, days, boundAccountId, active: true, used: false, usedBy: '', usedAt: null, createdAt: now(), createdIp: ipOf(req) };
      DB.keys[key] = k; keys.push(k);
    }
    save(); logActivity({ t: now(), action: 'keys-create', count, days, ip: ipOf(req) });
    return serve(res, 200, { keys });
  }
  if (p === '/admin-rzm/keys/delete' && req.method === 'POST') {
    const b = await readBody(req); const key = String(b.key || '').toUpperCase().trim();
    if (!key || !DB.keys[key]) return serve(res, 404, { error: 'Key não encontrada' });
    delete DB.keys[key]; save(); logActivity({ t: now(), action: 'key-delete', key, ip: ipOf(req) });
    return serve(res, 200, { ok:true });
  }
  if (p === '/admin-rzm/accounts' && req.method === 'GET') {
    return serve(res, 200, { accounts: Object.values(DB.accounts).filter(a => !a.owner).map(publicAccount), activity: DB.activity.slice(0, 100) });
  }
  if (p === '/admin-rzm/accounts/create' && req.method === 'POST') {
    const b = await readBody(req);
    const accountId = String(b.accountId || '').replace(/[^0-9A-Za-z_-]/g, '').slice(0, 64);
    if (!accountId) return serve(res, 400, { error: 'accountId inválido' });
    if (Object.values(DB.accounts).some(a => a.accountId === accountId)) return serve(res, 409, { error: 'Conta já existe' });
    const days = Math.max(1, parseInt(b.days, 10) || 30);
    const id = String(++DB.seq); const t = now();
    const a = { id, accountId, label: String(b.label || ''), active: b.active !== false, pass: hashPass(String(b.password || '')), planStartedAt: t, expiresAt: t + days * 864e5, days, ip: String(b.ip || '').trim(), createdAt: t, lastSeenAt: null, lastIp: '' };
    DB.accounts[id] = a; save(); logActivity({ t, action: 'create', accountId, ip: ipOf(req), days });
    return serve(res, 200, { account: publicAccount(a) });
  }
  if (p === '/admin-rzm/accounts/update' && req.method === 'POST') {
    const b = await readBody(req);
    const a = Object.values(DB.accounts).find(x => x.accountId === String(b.accountId || '') || x.id === String(b.id || ''));
    if (!a) return serve(res, 404, { error: 'Conta não encontrada' });
    if (b.label != null) a.label = String(b.label);
    if (b.active != null) a.active = Boolean(b.active); if (a.active) a.revokedAt = null; else a.revokedAt = now();
    if (b.ip != null) a.ip = String(b.ip).trim();
    if (b.password) a.pass = hashPass(String(b.password));
    if (b.expiresAt != null && b.days == null) { const ms = Date.parse(String(b.expiresAt)); if (!isNaN(ms)) { a.expiresAt = ms; a.days = Math.max(0, Math.ceil((ms - now()) / 864e5)); } }
    if (b.days != null) { const days = Math.max(0, parseInt(b.days, 10) || 0); a.days = days; a.planStartedAt = now(); a.expiresAt = now() + days * 864e5; }
    save(); logActivity({ t: now(), action: 'update', accountId: a.accountId, ip: ipOf(req), fields: Object.keys(b).filter(k => k !== 'password') });
    return serve(res, 200, { account: publicAccount(a) });
  }
  if (p === '/admin-rzm/accounts/add-days' && req.method === 'POST') {
    const b = await readBody(req);
    const a = Object.values(DB.accounts).find(x => x.accountId === String(b.accountId || '') || x.id === String(b.id || ''));
    if (!a) return serve(res, 404, { error: 'Conta não encontrada' });
    const days = Math.max(1, parseInt(b.days, 10) || 0);
    const base = Math.max(now(), a.expiresAt || now());
    a.expiresAt = base + days * 864e5;
    a.days = Math.max(0, Math.ceil((a.expiresAt - now()) / 864e5));
    a.active = true;
    a.revokedAt = null;
    save(); logActivity({ t: now(), action: 'add-days', accountId: a.accountId, ip: ipOf(req), days });
    return serve(res, 200, { account: publicAccount(a) });
  }
  if (p === '/admin-rzm/accounts/delete' && req.method === 'POST') {
    const b = await readBody(req); const a = Object.values(DB.accounts).find(x => x.accountId === String(b.accountId || '') || x.id === String(b.id || ''));
    if (!a) return serve(res, 404, { error: 'Conta não encontrada' });
    delete DB.accounts[a.id]; save(); logActivity({ t: now(), action: 'delete', accountId: a.accountId, ip: ipOf(req) });
    return serve(res, 200, { ok: true });
  }
  if (p === '/admin-rzm/logout' && req.method === 'POST') { delete DB.sessions[ownerToken(req)]; save(); return serve(res, 200, { ok: true }); }
  return false;
}

function useKey(key, accountId, req) {
  key = String(key || '').toUpperCase().replace(/[^A-Z0-9]/g,'').trim();
  // Accept RZM-XXXX-XXXX-XXXX and compact RZMXXXXXXXXXXXXX values.
  let found = null;
  for (const k of Object.values(DB.keys)) {
    const compact = k.key.replace(/[^A-Z0-9]/g,'');
    if (k.key === key || compact === key) { found = k; break; }
  }
  if (!found || !found.active) return { ok:false, error:'Key inválida ou desativada' };
  if (found.used) return { ok:false, error:'Key já utilizada' };
  if (found.boundAccountId && found.boundAccountId !== String(accountId)) return { ok:false, error:'Key vinculada a outro ID' };
  const id = Object.values(DB.accounts).find(a => a.accountId === String(accountId))?.id || String(++DB.seq);
  const t = now();
  let a = DB.accounts[id];
  if (!a) {
    a = { id, accountId:String(accountId), label:'', owner:false, pass:hashPass('123456'), active:true, planStartedAt:t, expiresAt:t+found.days*864e5, days:found.days, ip:'', createdAt:t, lastSeenAt:t, lastIp:ipOf(req) };
    DB.accounts[id] = a;
  } else {
    const base = Math.max(t,a.expiresAt||t); a.expiresAt=base+found.days*864e5; a.days=Math.max(0,Math.ceil((a.expiresAt-t)/864e5)); a.active=true; a.revokedAt=null;
  }
  found.used=true; found.usedBy=String(accountId); found.usedAt=t; found.usedIp=ipOf(req);
  save(); logActivity({ t, action:'key-used', key:found.key, accountId:String(accountId), ip:ipOf(req), days:found.days });
  return { ok:true, account:publicAccount(a), key:found.key };
}

function validateKey(key, accountId) {
  key = String(key || '').toUpperCase().replace(/[^A-Z0-9]/g,'').trim();
  for (const k of Object.values(DB.keys)) {
    const compact = k.key.replace(/[^A-Z0-9]/g,'');
    if (k.key === key || compact === key) {
      if (!k.active) return { ok:false, error:'Key desativada' };
      if (k.boundAccountId && k.boundAccountId !== String(accountId)) return { ok:false, error:'Key vinculada a outro ID' };
      if (k.used) return k.usedBy === String(accountId) ? { ok:true, key:k } : { ok:false, error:'Key já utilizada por outro ID' };
      return { ok:true, key:k, unused:true };
    }
  }
  return { ok:false, error:'Key inválida' };
}

function accountHasKey(accountId) {
  accountId = String(accountId);
  return Object.values(DB.keys).some(k => k.used && k.usedBy === accountId && k.active);
}

module.exports = { handle, useKey, validateKey, accountHasKey, getAccount(accountId, req) { const a = Object.values(DB.accounts).find(x => x.accountId === String(accountId)); if (!a) return null; if (req) { a.lastSeenAt = now(); a.lastIp = ipOf(req); if (a.ip && a.ip !== a.lastIp) { logActivity({ t: now(), action: 'ip-blocked', accountId: a.accountId, ip: a.lastIp }); return null; } } if (!a.active || a.expiresAt <= now()) return null; save(); return a; }, publicAccount, DB_FILE };
