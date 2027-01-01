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
const SECRET = process.env.CLONE_SECRET || 'unlockff-clone-local-secret-2026';
const SESSION_MS = 12 * 60 * 60 * 1000;
const PLAN_DAYS = 3650;

function b64u(buf) { return Buffer.from(buf).toString('base64url'); }
function sign(v) { return crypto.createHmac('sha256', SECRET).update(v).digest('base64url'); }
function makeToken(s) {
  const body = b64u(JSON.stringify(s));
  return body + '.' + sign(body);
}
function readToken(req) {
  const raw = req.headers.cookie || '';
  const m = raw.match(/(?:^|;\s*)uff_s=([^;]+)/);
  if (!m) return null;
  const tok = decodeURIComponent(m[1]);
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

function sendJson(res, value, extraHeaders = {}) {
  res.writeHead(200, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
    ...extraHeaders,
  });
  res.end(JSON.stringify(value));
}

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost');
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

      let sess = readToken(req);
      let freshCookie = false;
      const bodyAid = input.accountId || input.entrarId || input.id || input.ID || null;
      const isLogin = u.pathname.includes('auth:login');

      if (isLogin) {
        sess = newSession(bodyAid || (sess && sess.aid) || '19344871908');
        freshCookie = true;
      } else if (!sess) {
        sess = newSession(bodyAid || '19344871908');
        freshCookie = true;
      } else if (bodyAid && bodyAid !== sess.aid) {
        // A different id logged in on this browser: re-key the session.
        sess = newSession(bodyAid);
        freshCookie = true;
      }

      const accountId = sess.aid;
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

      // Literal replay of captured official responses, with expiry/identity extended.
      if (SNAPSHOT[ep] && !isLogin && !CUSTOM) {
        const obj = JSON.parse(JSON.stringify(SNAPSHOT[ep]));
        if (obj.data) {
          if (obj.data.plan) obj.data.plan = pj;
          if (obj.data.session) obj.data.session = sj;
          if ('accountId' in obj.data) obj.data.accountId = accountId;
          obj.data.serverTime = now;
        }
        sendJson(res, obj, cookieHeader);
        return;
      }

      if (isLogin) {
        finish({ data: { ok: true, accountId, nickname: 'UnlockFF', session: sj, plan: pj } });
        return;
      }
      if (u.pathname.includes('auth:session')) {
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
            appUrl: '/unlock/UnlockPCRzmGroup.exe',
            versaoUrl: '/unlock/api/v1/desktop:version',
            disponivel: true,
            versao: '1.0.3-clone',
            tamanho: 17145856,
            sha256: 'e597bda117db3d8c72196e6a09a9ebe6e490d06403e1ad954b8bc0d3f8d00109',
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
      if (u.pathname.includes('desktop:version')) {
        finish({ data: { versao: '1.0.3-clone', versaoUrl: '/unlock/UnlockPCRzmGroup.exe', tamanho: 17145856, sha256: 'e597bda117db3d8c72196e6a09a9ebe6e490d06403e1ad954b8bc0d3f8d00109', disponivel: true, obrigatoria: false } });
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
  if (u.pathname === '/' || u.pathname.startsWith('/unlock') || u.pathname.includes('perfil')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(HTML);
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('not found');
});

server.listen(PORT, '0.0.0.0', () => console.log('official clone listening on 0.0.0.0:' + PORT + ' -> /unlock/perfil'));
