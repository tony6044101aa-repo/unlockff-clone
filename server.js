// language: JavaScript, file: deploy-render/server.js, runtime: Node 18+, target: Render Web Service
// Official ffunlock.com UI replay with unlimited plan. Reads only from ./ffclone2.
const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 8787;
const ROOT = path.join(__dirname, 'ffclone2');
const HTML = fs.readFileSync(path.join(ROOT, 'perfil.html'), 'utf8');

function reply(res, status, body, type = 'text/plain; charset=utf-8') {
  res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
  res.end(body);
}
function json(res, value) {
  reply(res, 200, JSON.stringify(value), 'application/json; charset=utf-8');
}
function okPlan(now, plan) {
  return { days: 3650, minutes: 5256000, startedAt: now, expiresAt: plan, remainingMs: plan - now, source: 'key', status: 'active' };
}
function okSession(now, session) {
  return { csrfToken: 'local-official', issuedAt: now, expiresAt: session, ck: 'local-ck', alerts: 0, weakPassword: false };
}

const SNAP_FILE = path.join(ROOT, 'api_snapshot.json');
let SNAPSHOT = {};
try { SNAPSHOT = JSON.parse(fs.readFileSync(SNAP_FILE, 'utf8')); } catch {}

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
      const session = now + 12 * 60 * 60 * 1000;
      const plan = now + 3650 * 24 * 60 * 60 * 1000;
      const accountId = String(input.accountId || input.entrarId || '19344871908');

      // Literal replay of captured official responses, with expiry extended.
      const ep = u.pathname.split('/').pop();
      if (SNAPSHOT[ep]) {
        const obj = JSON.parse(JSON.stringify(SNAPSHOT[ep]));
        if (obj.data) {
          if (obj.data.plan) {
            obj.data.plan.expiresAt = plan;
            obj.data.plan.remainingMs = plan - now;
            obj.data.plan.status = 'active';
            obj.data.plan.days = 3650;
            obj.data.plan.minutes = 5256000;
          }
          if (obj.data.session) {
            obj.data.session.expiresAt = session;
            obj.data.session.issuedAt = now;
          }
          obj.data.serverTime = now;
        }
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'Access-Control-Allow-Origin': '*',
        });
        res.end(JSON.stringify(obj));
        return;
      }

      if (u.pathname.includes('me:renew') || u.pathname.includes('key:') || u.pathname.includes('renew') || u.pathname.includes('activate')) {
        json(res, { data: { ok: true, accepted: true, accountId, plan: okPlan(now, plan), session: okSession(now, session) } });
        return;
      }
      if (u.pathname.includes('auth:login')) {
        json(res, { data: { ok: true, accountId, session: okSession(now, session), plan: okPlan(now, plan) } });
        return;
      }
      if (u.pathname.includes('status:get')) {
        json(res, { data: { serverTime: now, version: '1.135.11', online: true, accountPreview: false } });
        return;
      }
      if (u.pathname.includes('me:get')) {
        json(res, { data: { accountId, nickname: '★彡[ꜱᴛᴏʀᴍ]彡★', serverTime: now, session: okSession(now, session), plan: okPlan(now, plan), match: { verified: true, weapons: true, appearance: true, profile: true }, registeredAt: now } });
        return;
      }
      if (u.pathname.includes('me:profile')) {
        json(res, { data: { accountId, nickname: '★彡[ꜱᴛᴏʀᴍ]彡★', serverTime: now, session: okSession(now, session), plan: okPlan(now, plan), profile: {}, ok: true } });
        return;
      }
      if (u.pathname.includes('reference:get')) {
        json(res, { data: { b: '', ok: true, serverTime: now } });
        return;
      }
      if (u.pathname.includes('catalog:search') || u.pathname.includes('reference:chars') || u.pathname.includes('notices:list') || u.pathname.includes('install:get') || u.pathname.includes('me:devices')) {
        json(res, { data: { items: [], list: [], chars: [], notices: [], devices: [], ok: true, serverTime: now } });
        return;
      }
      json(res, { data: { ok: true, accountId, serverTime: now, plan: okPlan(now, plan), session: okSession(now, session) } });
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
    reply(res, 200, fs.readFileSync(file), types[ext] || 'application/octet-stream');
    return;
  }
  if (u.pathname === '/' || u.pathname.startsWith('/unlock') || u.pathname.includes('perfil')) {
    reply(res, 200, HTML, 'text/html; charset=utf-8');
    return;
  }
  reply(res, 404, 'not found');
});

server.listen(PORT, '0.0.0.0', () => console.log('official clone listening on 0.0.0.0:' + PORT + ' -> /unlock/perfil'));
