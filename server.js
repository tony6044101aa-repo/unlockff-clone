// language: JavaScript, file: deploy-render/server.js, runtime: Node 18+, target: Render Web Service
// Official ffunlock.com UI replay with unlimited plan, any account id and any key.
// Sessions are self-contained signed cookies (uff_s) so reloads / new tabs stay logged in.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 8787;
const ROOT = path.join(__dirname, 'ffclone2');
const HTML = fs.readFileSync(path.join(ROOT, 'perfil.html'), 'utf8');
const ADMIN_HTML = fs.readFileSync(path.join(__dirname, 'admin-rzm.html'), 'utf8');
const SECRET = process.env.CLONE_SECRET || 'unlockff-clone-local-secret-2026';
const RZM_ADMIN = require('./rzm_admin_patch');
const SESSION_MS = 12 * 60 * 60 * 1000;
const PLAN_DAYS = 36500; // 100 years — plan never expires in practice

function b64u(buf) { return Buffer.from(buf).toString('base64url'); }
function sign(v) { return crypto.createHmac('sha256', SECRET).update(v).digest('base64url'); }
function makeToken(s) {
  const body = b64u(JSON.stringify(s));
  return body + '.' + sign(body);
}
function readToken(req) {
  // The Wails launcher carries the session in the `Sessao` header (value of the uff_s
  // Set-Cookie at login), not a Cookie jar — browsers use the cookie. Accept both.
  let tok = null;
  const hdr = req.headers['sessao'];
  if (hdr) tok = Array.isArray(hdr) ? hdr[0] : String(hdr);
  if (!tok) {
    const raw = req.headers.cookie || '';
    const m = raw.match(/(?:^|;\s*)uff_s=([^;]+)/);
    if (!m) return null;
    tok = m[1];
  }
  if (tok.startsWith('uff_s=')) tok = tok.slice(6);
  try { tok = decodeURIComponent(tok); } catch {}
  tok = tok.trim().replace(/^"|"$/g, '');
  const dot = tok.lastIndexOf('.');
  if (dot < 0) return null;
  const body = tok.slice(0, dot), sig = tok.slice(dot + 1);
  if (sign(body) !== sig) return null;
  try {
    const s = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!s || !s.aid || !s.exp || s.exp < Date.now()) return null;
    return s;
  } catch { return null; }
}
function newSession(aid) {
  const now = Date.now();
  return {
    aid: String(aid),
    ck: crypto.randomBytes(32).toString('base64url'),
    csrf: crypto.randomBytes(32).toString('base64url'),
    iat: now,
    exp: now + SESSION_MS,
  };
}
function sessionJson(s) {
  return {
    csrfToken: s.csrf,
    issuedAt: s.iat,
    expiresAt: s.exp,
    ck: s.ck,
    alerts: 0,
    weakPassword: false,
  };
}
function planJson(now) {
  const plan = now + PLAN_DAYS * 24 * 60 * 60 * 1000;
  return { days: PLAN_DAYS, minutes: PLAN_DAYS * 1440, startedAt: now, expiresAt: plan, remainingMs: plan - now, source: 'key', status: 'active' };
}

const SNAP_FILE = path.join(ROOT, 'api_snapshot.json');
let SNAPSHOT = {};
try { SNAPSHOT = JSON.parse(fs.readFileSync(SNAP_FILE, 'utf8')); } catch {}

// Sealed channel (launcher abrirSelo): AES-256-GCM, key = b64url(session.ck) (32 bytes),
// AAD = "canal:v1", wire = b64url(nonce[12] || tag[16] || ciphertext).
const SEALED_EPS = new Set(['me:profile', 'me:updateProfile', 'me:look', 'notices:list', 'catalog:search', 'reference:get', 'reference:chars']);
const SNAP_CK = SNAPSHOT['me:get'] && SNAPSHOT['me:get'].data && SNAPSHOT['me:get'].data.session
  ? SNAPSHOT['me:get'].data.session.ck : null;

function openSeal(ckB64, wireB64) {
  const key = Buffer.from(ckB64, 'base64url');
  const raw = Buffer.from(wireB64, 'base64url');
  const nonce = raw.subarray(0, 12), tag = raw.subarray(12, 28), ct = raw.subarray(28);
  const dc = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  dc.setAAD(Buffer.from('canal:v1'));
  dc.setAuthTag(tag);
  return Buffer.concat([dc.update(ct), dc.final()]).toString('utf8');
}
function sealFor(ckB64, text) {
  const key = Buffer.from(ckB64, 'base64url');
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(Buffer.from('canal:v1'));
  const ct = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return Buffer.concat([nonce, c.getAuthTag(), ct]).toString('base64url');
}
const PLAIN = {};
if (SNAP_CK) {
  for (const [ep, v] of Object.entries(SNAPSHOT)) {
    if (v && v.data && typeof v.data.b === 'string' && v.data.b) {
      try { PLAIN[ep] = JSON.parse(openSeal(SNAP_CK, v.data.b)); } catch {}
    }
  }
}
// Toggle state from the panel's me:updateProfile ({profile:{naPartida:{armas:false}}}, {passOwned:false}...).
// Kept per account in memory and mirrored inside the signed uff_s token so the setting survives
// Render free spin-down, where module state is wiped between requests.
const PROF_STATE = new Map();
function deepMerge(base, patch) {
  if (patch === null || typeof patch !== 'object' || Array.isArray(patch)) return patch;
  const out = (base && typeof base === 'object' && !Array.isArray(base)) ? { ...base } : {};
  for (const [k, v] of Object.entries(patch)) {
    if (v && typeof v === 'object' && !Array.isArray(v)) out[k] = deepMerge(out[k], v);
    else out[k] = v;
  }
  return out;
}
function sealedPayload(ep, aid, now, pfState) {
  if (ep === 'me:profile' || ep === 'me:updateProfile') {
    const src = PLAIN[ep] && PLAIN[ep].profile ? PLAIN[ep].profile
      : (PLAIN['me:profile'] && PLAIN['me:profile'].profile) || {};
    const base = {
      ...src,
      nickname: 'UnlockFF',
      level: src.level || 80,
      coins: 999999999,
      gems: 999999999,
      passLevel: 99999,
      passExp: src.passExp || 387455,
      passOwned: true,
      unlockAll: true,
      role: src.role || 16384,
      naPartida: { verificado: true, armas: true, aparencia: true, perfil: true },
    };
    // Operator toggles win over the defaults above, so "off" sticks and comes back on reload.
    const profile = pfState && typeof pfState === 'object' ? deepMerge(base, pfState) : base;
    return { accountId: aid, profile, serverTime: now };
  }
  if (ep === 'notices:list') {
    return { notices: (PLAIN['notices:list'] && PLAIN['notices:list'].notices) || [] };
  }
  if (ep === 'me:look') {
    return { accountId: aid, serverTime: now, ...(PLAIN['me:look'] || {}) };
  }
  if (PLAIN[ep]) {
    // catalog:search / reference:get / reference:chars: replay the decrypted official payload.
    return PLAIN[ep];
  }
  return { ok: true, accountId: aid, serverTime: now };
}

function sendJson(res, value, extraHeaders = {}) {
  res.writeHead(200, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
    ...extraHeaders,
  });
  res.end(JSON.stringify(value));
}

const DBG = [];
function dbg(rec) { DBG.push(rec); if (DBG.length > 300) DBG.shift(); }

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost');
  if (u.pathname === '/unlock/RZM-Mobile-v1.apk') {
    res.writeHead(404, { 'Content-Type':'text/plain; charset=utf-8', 'Cache-Control':'no-store' });
    res.end('Not Found');
    return;
  }
  if (u.pathname === '/unlock/UnlockPCRzmGroup.exe' || u.pathname === '/unlock/UnlockPCRzmGroup.clone-v3.exe' || u.pathname === '/unlock/download/rzm-clone-v3.exe' || u.pathname === '/unlock/download/rzm-mobile-v1.apk') {
    const queryKey = u.searchParams.get('key') || u.searchParams.get('chave') || req.headers['x-rzm-key'] || '';
    const queryAid = u.searchParams.get('id') || u.searchParams.get('accountId') || '';
    if (queryKey) {
      let keyCheck = RZM_ADMIN.validateKey(queryKey, queryAid);
      if (!keyCheck.ok) {
        res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ error:keyCheck.error }));
        return;
      }
      if (queryAid && keyCheck.unused) {
        const used = RZM_ADMIN.useKey(queryKey, queryAid, req);
        if (!used.ok) {
          res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ error:used.error }));
          return;
        }
      }
      const mobileApk = u.pathname === '/unlock/download/rzm-mobile-v1.apk';
      const file = mobileApk ? path.join(ROOT, 'RZM-Mobile-v1.apk') : path.join(ROOT, 'UnlockPCRzmGroup.exe');
      const data = fs.readFileSync(file);
      res.writeHead(200, {
        'Content-Type':mobileApk ? 'application/vnd.android.package-archive' : 'application/vnd.microsoft.portable-executable',
        'Content-Disposition':'attachment; filename="' + (mobileApk ? 'RZM-Mobile-v1.apk' : 'UnlockPCRzmGroup.clone-v3.exe') + '"',
        'Content-Length':data.length,
        'Accept-Ranges':'bytes',
        'Cache-Control':'no-store, no-cache, must-revalidate',
        'X-Content-Type-Options':'nosniff'
      });
      res.end(data);
      return;
    }
    const sess = readToken(req);
    if (!sess) {
      res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ error: 'Key ou conta ativa necessária para baixar o arquivo' }));
      return;
    }
    const granted = RZM_ADMIN.getAccount(sess.aid, req);
    if (!granted) {
      res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ error: 'Plano expirado, conta bloqueada ou IP não autorizado' }));
      return;
    }
    const mobileApk = u.pathname === '/unlock/download/rzm-mobile-v1.apk';
    const file = mobileApk ? path.join(ROOT, 'RZM-Mobile-v1.apk') : path.join(ROOT, 'UnlockPCRzmGroup.exe');
    const data = fs.readFileSync(file);
    const downloadName = mobileApk
      ? 'RZM-Mobile-v1.apk'
      : (u.pathname.includes('clone-v3') || u.pathname.includes('/download/')
        ? 'UnlockPCRzmGroup.clone-v3.exe'
        : 'UnlockPCRzmGroup.exe');
    res.writeHead(200, {
      'Content-Type': mobileApk ? 'application/vnd.android.package-archive' : 'application/vnd.microsoft.portable-executable',
      'Content-Disposition': 'attachment; filename="' + downloadName + '"',
      'Content-Length': data.length,
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'Content-Security-Policy': "default-src 'none'",
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(data);
    return;
  }
  if (u.pathname.startsWith('/admin-rzm/')) {
    RZM_ADMIN.handle(req, res).catch(e => sendJson(res, { error: String(e && e.message || e) }));
    return;
  }
  if (u.pathname === '/unlock/__dbg') {
    sendJson(res, DBG);
    return;
  }
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': '*',
      'Access-Control-Allow-Methods': 'POST,GET,OPTIONS',
    });
    res.end();
    return;
  }

  if (u.pathname.startsWith('/unlock/api/v1/')) {
    let data = '';
    req.on('data', c => (data += c));
    req.on('end', () => {
      let input = {};
      try { input = JSON.parse(data || '{}'); } catch {}
      const now = Date.now();
      const ep = u.pathname.split('/').pop();
      const dbgRec = {
        t: new Date().toISOString(), ep, method: req.method,
        sessHeader: req.headers['sessao'] ? String(req.headers['sessao']).slice(0, 24) + '…(' + String(req.headers['sessao']).length + ')' : null,
        cookie: (req.headers.cookie || '').slice(0, 48),
        xcsrf: req.headers['x-csrf-token'] || null,
        ua: (req.headers['user-agent'] || '').slice(0, 80),
        body: (data || '').slice(0, 400),
      };
      dbg(dbgRec);

      let sess = readToken(req);
      let freshCookie = false;
      const bodyAid = input.accountId || input.entrarId || input.id || input.ID || null;
      const isLogin = u.pathname.includes('auth:login');
      const isRegister = u.pathname.includes('auth:register') || u.pathname.includes('auth:signup') || u.pathname.includes('registrar');

      if (isRegister) {
        const accountId = bodyAid || '';
        const suppliedKey = input.key || input.chave || input.registrarKey || input.activateKey || '';
        if (!accountId) {
          sendJson(res, { data:{ok:false,error:'ID da conta obrigatório',accountId:''}, status:400 });
          return;
        }
        const used = RZM_ADMIN.useKey(suppliedKey, accountId, req);
        if (!used.ok) {
          res.writeHead(403, { 'Set-Cookie': 'uff_s=; Path=/unlock; Max-Age=0; HttpOnly; SameSite=Lax', 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ data:{ok:false,error:used.error,accountId}, status:403 }));
          return;
        }
        sess = newSession(accountId);
        freshCookie = true;
      } else if (isLogin) {
        const accountId = bodyAid || (sess && sess.aid) || '19344871908';
        const suppliedKey = input.key || input.chave || input.enterKey || input.activateKey || '';
        if (suppliedKey) {
          const used = RZM_ADMIN.useKey(suppliedKey, accountId, req);
          if (!used.ok) {
            res.writeHead(403, { 'Set-Cookie': 'uff_s=; Path=/unlock; Max-Age=0; HttpOnly; SameSite=Lax', 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
            res.end(JSON.stringify({ data: { ok:false, error:used.error, accountId }, status:403 }));
            return;
          }
        }
        const granted = RZM_ADMIN.getAccount(accountId, req);
        if ((!granted || !RZM_ADMIN.accountHasKey(accountId)) && accountId !== 'OWNER') {
          res.writeHead(403, { 'Set-Cookie': 'uff_s=; Path=/unlock; Max-Age=0; HttpOnly; SameSite=Lax', 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ data: { ok:false, error:'Key inválida, já utilizada ou plano expirado', accountId }, status:403 }));
          return;
        }
        sess = newSession(accountId);
        freshCookie = true;
      } else if (!sess) {
        sess = newSession(bodyAid || '19344871908');
        freshCookie = true;
      } else if (bodyAid && bodyAid !== sess.aid) {
        // A different id logged in on this browser: re-key the session.
        sess = newSession(bodyAid);
        freshCookie = true;
      }

      dbgRec.sess = sess ? sess.aid + ' ck=' + sess.ck.slice(0, 8) : 'none';
      dbgRec.freshCookie = freshCookie;
      const accountId = sess.aid;

      // me:updateProfile carries the panel toggles (naPartida.*, passOwned, unlockAll).
      // Merge the patch into this account's profile state and re-issue the signed cookie
      // (same ck) so the state rides the token across Render free spin-down.
      if (ep === 'me:updateProfile' && input && typeof input === 'object' && input.profile && typeof input.profile === 'object') {
        const prev = (sess.pf && typeof sess.pf === 'object') ? sess.pf : (PROF_STATE.get(accountId) || {});
        sess.pf = deepMerge(prev, input.profile);
        PROF_STATE.set(accountId, sess.pf);
        dbgRec.pf = JSON.stringify(sess.pf).slice(0, 160);
        freshCookie = true;
      }
      const proto = req.headers['x-forwarded-proto'] || (req.socket.encrypted ? 'https' : 'http');
      const secure = proto === 'https' ? '; Secure' : '';
      const cookieHeader = freshCookie
        ? { 'Set-Cookie': `uff_s=${makeToken(sess)}; Path=/unlock; Max-Age=${Math.floor(SESSION_MS / 1000)}; HttpOnly; SameSite=Lax${secure}` }
        : {};
      const sj = sessionJson(sess);
      const pj = planJson(now);

      const finish = obj => {
        if (obj && obj.data && typeof obj.data === 'object') {
          obj.data.serverTime = now;
          if (obj.data.plan) obj.data.plan = pj;
          if (obj.data.session) obj.data.session = sj;
          if ('accountId' in obj.data) obj.data.accountId = accountId;
        }
        sendJson(res, obj, cookieHeader);
      };

      // Endpoints we serve with our own patched payloads (never replay the snapshot for these).
      const CUSTOM = ep === 'install:get' || u.pathname.includes('desktop:version');

      // Sealed endpoints (launcher abrirSelo): plaintext payload sealed with the session ck.
      if (SEALED_EPS.has(ep) && !isLogin) {
        dbgRec.kind = 'sealed';
        const pfState = (sess.pf && typeof sess.pf === 'object') ? sess.pf : (PROF_STATE.get(accountId) || null);
        const payload = sealedPayload(ep, accountId, now, pfState);
        sendJson(res, { data: { b: sealFor(sess.ck, JSON.stringify(payload)) } }, cookieHeader);
        return;
      }

      // Device list: one virtual device per account, never the snapshot owner's browser.
      if (ep === 'me:devices' && !isLogin) {
        finish({ data: {
          serverTime: now,
          devices: [{ id: 'clone-' + accountId, current: true, openNow: true, startedAt: now, lastUsedAt: now, kind: 'app', browser: '', system: 'Windows' }],
          alerts: [], previousAccess: null, weakPassword: false,
        } });
        return;
      }

      // Literal replay of captured official responses, with expiry/identity extended.
      if (SNAPSHOT[ep] && !isLogin && !CUSTOM) {
        const obj = JSON.parse(JSON.stringify(SNAPSHOT[ep]));
        if (obj.data) {
          if (obj.data.plan) obj.data.plan = pj;
          if (obj.data.session) obj.data.session = sj;
          if ('accountId' in obj.data) obj.data.accountId = accountId;
          if ('nickname' in obj.data) obj.data.nickname = 'UnlockFF';
          obj.data.serverTime = now;
        }
        sendJson(res, obj, cookieHeader);
        return;
      }

      if (isLogin) {
        finish({ data: { ok: true, accountId, nickname: 'UnlockFF', session: sj, plan: pj } });
        return;
      }
      if (isRegister) {
        finish({ data: { ok:true, accountId, nickname:'UnlockFF', session:sj, plan:pj } });
        return;
      }
      if (u.pathname.includes('auth:session')) {
        if (!RZM_ADMIN.accountHasKey(accountId) && accountId !== 'OWNER') {
          res.writeHead(403, { 'Set-Cookie': 'uff_s=; Path=/unlock; Max-Age=0; HttpOnly; SameSite=Lax', 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ data:{ok:false,error:'Key necessária para acessar o painel',accountId},status:403 }));
          return;
        }
        finish({ data: { ok: true, accountId, nickname: 'UnlockFF', serverTime: now, session: sj, plan: pj } });
        return;
      }
      if (u.pathname.includes('auth:logout')) {
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'Set-Cookie': 'uff_s=; Path=/unlock; Max-Age=0; HttpOnly; Secure; SameSite=Strict',
          'Access-Control-Allow-Origin': '*',
        });
        res.end(JSON.stringify({ data: { ok: true } }));
        return;
      }
      if (u.pathname.includes('me:renew') || u.pathname.includes('key:') || u.pathname.includes('renew') || u.pathname.includes('activate') || u.pathname.includes('redeem')) {
        const suppliedKey = input.key || input.chave || input.renewKey || input.activateKey || '';
        if (suppliedKey) {
          const used = RZM_ADMIN.useKey(suppliedKey, accountId, req);
          if (!used.ok) { sendJson(res, { data: { ok:false, error:used.error, accountId }, status:403 }); return; }
        }
        finish({ data: { ok: true, accepted: true, accountId, plan: pj, session: sj } });
        return;
      }
      if (u.pathname.includes('status:get')) {
        finish({ data: { serverTime: now, version: '1.135.11', online: true, accountPreview: false } });
        return;
      }
      if (u.pathname.includes('me:get')) {
        finish({ data: { accountId, nickname: 'UnlockFF', serverTime: now, session: sj, plan: pj, match: { verified: true, weapons: true, appearance: true, profile: true }, registeredAt: now } });
        return;
      }
      if (u.pathname.includes('me:profile')) {
        finish({ data: { accountId, nickname: 'UnlockFF', serverTime: now, session: sj, plan: pj, profile: {}, ok: true } });
        return;
      }
      if (u.pathname.includes('reference:get')) {
        finish({ data: { b: '', ok: true, serverTime: now } });
        return;
      }
      if (u.pathname.includes('install:get')) {
        const snapInstall = SNAPSHOT['install:get'] && SNAPSHOT['install:get'].data ? SNAPSHOT['install:get'].data : {};
        finish({ data: {
          ...snapInstall,
          host: '48.103.200.15',
          enderecos: snapInstall.enderecos || [],
          windows: {
            ...(snapInstall.windows || {}),
            arquivo: 'UnlockPCRzmGroup.exe',
            appUrl: '/unlock/download/rzm-clone-v3.exe',
            versaoUrl: '/unlock/api/v1/desktop:version',
            disponivel: true,
            versao: '1.0.3-clone-v3',
            tamanho: 17145856,
            sha256: '596f3ffa48662b8ac1093a28a54e6d9ecc07e3c553f3a4e7dac3a28eb95612b3',
            liberadoAposValidacao: true,
            publicadoEm: now,
            atualizador: {
              arquivo: 'UnlockPCRzmGroup.atualizador-patch.exe',
              appUrl: '/unlock/UnlockPCRzmGroup.atualizador-patch.exe',
              tamanho: 814080,
              sha256: '8779f735a2040a4ed8dee2a4dbb87371bf0f3698bb043361b265ea792cbcd34c',
            },
            dominios: ['version.ggwhitehawk.com', 'version.common.redflamenco.com', 'loginbp.ggpolarbear.com', 'loginbp.ppmainecoonghj.com', 'client.us.freefiremobile.com'],
          },
        } });
        return;
      }
      if (u.pathname.includes('mobile:version')) {
        finish({ data: { versao: '1.0.0', versaoUrl: '/unlock/download/rzm-mobile-v1.apk', tamanho: 7146184, sha256: '5c0f891a2ff797eeb33b62ef0e6ccc73f04f5ac8b53ca4cb507a6e24ce72851c', disponivel: true, obrigatoria: false } });
        return;
      }
      if (u.pathname.includes('desktop:version')) {
        finish({ data: { versao: '1.0.3-clone-v3', versaoUrl: '/unlock/download/rzm-clone-v3.exe', tamanho: 17145856, sha256: '596f3ffa48662b8ac1093a28a54e6d9ecc07e3c553f3a4e7dac3a28eb95612b3', disponivel: true, obrigatoria: false } });
        return;
      }
      if (u.pathname.includes('catalog:search') || u.pathname.includes('reference:chars') || u.pathname.includes('notices:list') || u.pathname.includes('me:devices')) {
        finish({ data: { items: [], list: [], chars: [], notices: [], devices: [], ok: true, serverTime: now } });
        return;
      }
      finish({ data: { ok: true, accountId, serverTime: now, plan: pj, session: sj } });
    });
    return;
  }

  const types = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.woff2': 'font/woff2',
    '.woff': 'font/woff',
    '.webp': 'image/webp',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.gif': 'image/gif',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon',
    '.pem': 'application/x-pem-file',
    '.exe': 'application/vnd.microsoft.portable-executable',
    '.zip': 'application/zip',
    '.json': 'application/json; charset=utf-8',
  };
  const rel = u.pathname.replace(/^\/unlock\//, '').replace(/^\/+/, '');
  const nested = rel ? path.resolve(ROOT, rel) : null;
  const name = path.posix.basename(u.pathname);
  const flat = name ? path.join(ROOT, name) : null;
  const inside = p => p && p.startsWith(ROOT + path.sep);
  const file = inside(nested) && fs.existsSync(nested) && fs.statSync(nested).isFile()
    ? nested
    : (flat && fs.existsSync(flat) && fs.statSync(flat).isFile() ? flat : null);
  if (file) {
    const ext = path.extname(file);
    res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(fs.readFileSync(file));
    return;
  }
  if (u.pathname === '/unlock/admin' || u.pathname === '/unlock/admin/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0', 'Pragma': 'no-cache', 'Expires': '0', 'Clear-Site-Data': '"cache"' });
    res.end(ADMIN_HTML);
    return;
  }
  if (u.pathname === '/' || u.pathname === '/unlock/perfil' || u.pathname === '/unlock/entrar' || u.pathname === '/unlock/registrar' || u.pathname === '/unlock/recuperar' || u.pathname.startsWith('/unlock') || u.pathname.includes('perfil')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0', 'Pragma': 'no-cache', 'Expires': '0' });
    res.end(HTML);
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('not found');
});

server.listen(PORT, '0.0.0.0', () => console.log('official clone listening on 0.0.0.0:' + PORT + ' -> /unlock/perfil'));
