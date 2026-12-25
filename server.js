'use strict';
/* EuroJob BD server — zero dependencies (Node >=18).
   Free-tier: 1 small instance + JSON file locally; Postgres schema in db/schema.sql
   for Supabase/Neon free when users grow. No payment, no passport collection. */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 8787;
const SECRET = process.env.JWT_SECRET || 'dev-only-change-me';
const OWNER_EMAIL = (process.env.OWNER_EMAIL || '').toLowerCase();
const CORS = (process.env.CORS_ORIGINS || '*').split(',').map(s => s.trim());
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, '..', 'data.json');
const COMPANIES_FILE = process.env.COMPANIES_FILE || path.join(__dirname, '..', 'companies.json');

let db = { users: [], notifications: [], interest: [], agencies: [], tracker: [], library: [], coinTx: [], settings: { verifyCodeHash: null, payment: { bkash: '', nagad: '', bank: '' } }, audit: [] };
try { if (fs.existsSync(DATA_FILE)) db = Object.assign(db, JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'))); } catch (e) { console.error('data load', e.message); }
let saveTimer = null;
function save() { clearTimeout(saveTimer); saveTimer = setTimeout(() => { try { fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 1)); } catch (e) { console.error(e); } }, 50); }
const id = () => crypto.randomUUID();
const now = () => new Date().toISOString();
function hashPw(pw) { const salt = crypto.randomBytes(16).toString('hex'); return salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex'); }
function checkPw(pw, stored) { if (!stored || !stored.includes(':')) return false; const [salt, h] = stored.split(':'); const x = crypto.scryptSync(pw, salt, 64); return crypto.timingSafeEqual(Buffer.from(h, 'hex'), x); }
const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
function sign(user) { const head = b64({ alg: 'HS256', typ: 'JWT' }); const body = b64({ sub: user.id, role: user.role, exp: Math.floor(Date.now() / 1000) + 7 * 86400 }); const sig = crypto.createHmac('sha256', SECRET).update(head + '.' + body).digest('base64url'); return head + '.' + body + '.' + sig; }
function verify(token) { try { const [h, b, s] = token.split('.'); const exp = crypto.createHmac('sha256', SECRET).update(h + '.' + b).digest('base64url'); if (!crypto.timingSafeEqual(Buffer.from(s), Buffer.from(exp))) return null; const p = JSON.parse(Buffer.from(b, 'base64url')); if (p.exp < Date.now() / 1000) return null; return db.users.find(u => u.id === p.sub) || null; } catch { return null; } }
function pub(u) { return { id: u.id, name: u.name, email: u.email, role: u.role, coins: u.coins, referralCode: u.referralCode, createdAt: u.createdAt }; }
function notify(userId, title, body) { db.notifications.push({ id: id(), userId, title, body, read: false, createdAt: now() }); }
function notifyStaff(title, body) { db.users.filter(u => u.role === 'owner' || u.role === 'admin').forEach(u => notify(u.id, title, body)); }
function audit(actor, action, detail) { db.audit.push({ id: id(), actorId: actor ? actor.id : null, role: actor ? actor.role : null, action, detail: String(detail || '').slice(0, 300), createdAt: now() }); }

let companies = [];
try { companies = JSON.parse(fs.readFileSync(COMPANIES_FILE, 'utf8')).map(c => Array.isArray(c) ? { flag: c[0], country: c[1], name: c[2], work: c[3], website: c[4] || '', agency: /agency|recruitment|staffing/i.test((c[2] || '') + ' ' + (c[3] || '')) } : c); } catch { companies = []; }

function send(res, code, obj, req) {
  const origin = req.headers.origin || '';
  const allow = CORS.includes('*') ? '*' : (CORS.includes(origin) ? origin : CORS[0]);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': allow, 'Access-Control-Allow-Headers': 'Content-Type, Authorization', 'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS' });
  res.end(JSON.stringify(obj));
}
function body(req) { return new Promise(resolve => { let d = ''; req.on('data', c => { d += c; if (d.length > 2e6) req.destroy(); }); req.on('end', () => { try { resolve(JSON.parse(d || '{}')); } catch { resolve({}); } }); }); }
const need = (res, req, user, roles) => { if (!user) { send(res, 401, { error: 'login required' }, req); return false; } if (roles && !roles.includes(user.role)) { send(res, 403, { error: 'not allowed for role ' + user.role }, req); return false; } return true; };

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x'); const p = url.pathname;
  if (req.method === 'OPTIONS') return send(res, 204, {}, req);
  const user = verify((req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
  const b = ['POST', 'PATCH', 'PUT'].includes(req.method) ? await body(req) : {};
  try {
    if (p === '/health') return send(res, 200, { ok: true, service: 'EuroJob BD', companies: companies.length, time: now() }, req);
    if (p === '/api/companies') { const country = url.searchParams.get('country'); const q = (url.searchParams.get('q') || '').toLowerCase(); let list = companies; if (country) list = list.filter(c => c.country === country); if (q) list = list.filter(c => (c.name + c.country + c.work).toLowerCase().includes(q)); return send(res, 200, { count: list.length, companies: list }, req); }
    if (p === '/api/agencies/trusted' && req.method === 'GET') return send(res, 200, { agencies: db.agencies }, req);

    if (p === '/api/auth/register' && req.method === 'POST') {
      const name = String(b.name || '').trim(), email = String(b.email || '').trim().toLowerCase(), pw = String(b.password || '');
      if (!name || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || pw.length < 6) return send(res, 400, { error: 'name, valid email, password >=6 required' }, req);
      if (db.users.some(u => u.email === email)) return send(res, 409, { error: 'email already registered' }, req);
      const isOwner = OWNER_EMAIL && email === OWNER_EMAIL && !db.users.some(u => u.role === 'owner');
      const u = { id: id(), name, email, pwHash: hashPw(pw), role: isOwner ? 'owner' : 'user', coins: 50, referralCode: crypto.randomBytes(4).toString('hex').toUpperCase(), referredBy: String(b.referralCode || '').trim().toUpperCase() || null, createdAt: now() };
      db.users.push(u);
      if (u.referredBy) { const ref = db.users.find(x => x.referralCode === u.referredBy); if (ref) { const n = db.users.filter(x => x.referredBy === ref.referralCode).length; const bonus = n >= 20 ? 5000 : n >= 7 ? 200 : n >= 5 ? 100 : n >= 3 ? 50 : 10; ref.coins += bonus; db.coinTx.push({ id: id(), userId: ref.id, amount: bonus, reason: 'referral', createdAt: now() }); notify(ref.id, 'Referral bonus', '+' + bonus + ' coins'); } }
      notifyStaff('New account', name + ' (' + email + ') registered');
      if (isOwner) { const ownerCoins = 1000000000; /* owner display credit per earlier design, in-app only */ u.coins = ownerCoins; }
      audit(u, 'register', email); save();
      return send(res, 201, { token: sign(u), user: pub(u) }, req);
    }
    if (p === '/api/auth/login' && req.method === 'POST') {
      const u = db.users.find(x => x.email === String(b.email || '').trim().toLowerCase());
      if (!u || !checkPw(String(b.password || ''), u.pwHash)) return send(res, 401, { error: 'wrong email or password' }, req);
      return send(res, 200, { token: sign(u), user: pub(u) }, req);
    }
    if (p === '/api/me') { if (!need(res, req, user)) return; return send(res, 200, { user: pub(user) }, req); }
    if (p === '/api/me/password' && req.method === 'POST') { if (!need(res, req, user)) return; if (!checkPw(String(b.current || ''), user.pwHash) || String(b.next || '').length < 6) return send(res, 400, { error: 'current password wrong or new too short' }, req); user.pwHash = hashPw(String(b.next)); save(); return send(res, 200, { ok: true }, req); }

    /* Interest form: NO payment, NO passport (owner decision 2026-12-23) */
    if (p === '/api/interest' && req.method === 'POST') {
      if ('passport' in b || 'passportNumber' in b || 'payment' in b) return send(res, 400, { error: 'Payment and passport are closed for now / আপাতত টাকা আর পাসপোর্ট বন্ধ' }, req);
      const rec = { id: id(), userId: user ? user.id : null, name: String(b.name || ''), whatsapp: String(b.whatsapp || ''), email: String(b.email || ''), photoUrl: String(b.photoUrl || ''), canDo: String(b.canDo || ''), cannotDo: String(b.cannotDo || ''), experience: String(b.experience || ''), education: String(b.education || ''), certificates: String(b.certificates || ''), country: String(b.country || ''), job: String(b.job || ''), status: 'waiting', createdAt: now() };
      if (!rec.name || !rec.whatsapp || !rec.email) return send(res, 400, { error: 'name, whatsapp, email required' }, req);
      db.interest.push(rec); notifyStaff('New interest form', rec.name + ' — ' + rec.country + ' ' + rec.job); audit(user, 'interest', rec.name); save();
      return send(res, 201, { ok: true, id: rec.id, note: 'No payment taken. No job/visa guarantee.' }, req);
    }
    if (p === '/api/interest' && req.method === 'GET') { if (!need(res, req, user, ['owner', 'admin'])) return; return send(res, 200, { interest: db.interest }, req); }
    if (p.startsWith('/api/interest/') && req.method === 'PATCH') { if (!need(res, req, user, ['owner', 'admin'])) return; const rec = db.interest.find(x => x.id === p.split('/')[3]); if (!rec) return send(res, 404, { error: 'not found' }, req); rec.status = String(b.status || rec.status); if (rec.userId) notify(rec.userId, 'Application update', 'Status: ' + rec.status); save(); return send(res, 200, { ok: true, interest: rec }, req); }

    if (p === '/api/notifications') { if (!need(res, req, user)) return; return send(res, 200, { notifications: db.notifications.filter(n => n.userId === user.id).slice(-100).reverse() }, req); }
    if (p === '/api/notifications/read' && req.method === 'POST') { if (!need(res, req, user)) return; db.notifications.forEach(n => { if (n.userId === user.id) n.read = true; }); save(); return send(res, 200, { ok: true }, req); }

    if (p === '/api/tracker' && req.method === 'GET') { if (!need(res, req, user)) return; return send(res, 200, { tracker: db.tracker.filter(t => t.userId === user.id) }, req); }
    if (p === '/api/tracker' && req.method === 'POST') { if (!need(res, req, user)) return; const t = { id: id(), userId: user.id, company: String(b.company || ''), country: String(b.country || ''), job: String(b.job || ''), date: String(b.date || ''), status: String(b.status || 'applied'), note: String(b.note || ''), createdAt: now() }; db.tracker.push(t); save(); return send(res, 201, { tracker: t }, req); }
    if (p === '/api/library' && req.method === 'GET') { if (!need(res, req, user)) return; return send(res, 200, { library: db.library.filter(t => t.userId === user.id) }, req); }
    if (p === '/api/library' && req.method === 'POST') { if (!need(res, req, user)) return; const t = { id: id(), userId: user.id, kind: b.kind === 'cover' ? 'cover' : 'cv', title: String(b.title || 'Untitled'), content: String(b.content || '').slice(0, 200000), createdAt: now() }; db.library.push(t); save(); return send(res, 201, { item: t }, req); }
    if (p === '/api/coins/gift' && req.method === 'POST') { if (!need(res, req, user)) return; const to = db.users.find(x => x.email === String(b.toEmail || '').toLowerCase()); const amt = Math.floor(Number(b.amount) || 0); if (!to || amt <= 0 || user.coins < amt) return send(res, 400, { error: 'invalid gift' }, req); user.coins -= amt; to.coins += amt; db.coinTx.push({ id: id(), userId: user.id, amount: -amt, reason: 'gift', createdAt: now() }, { id: id(), userId: to.id, amount: amt, reason: 'gift received', createdAt: now() }); notify(to.id, 'Coins received', '+' + amt); save(); return send(res, 200, { ok: true, coins: user.coins }, req); }

    /* Owner / admin */
    if (p === '/api/admin/users') { if (!need(res, req, user, ['owner', 'admin'])) return; return send(res, 200, { users: db.users.map(pub) }, req); }
    if (p === '/api/admin/role' && req.method === 'POST') { if (!need(res, req, user, ['owner'])) return; const t = db.users.find(x => x.id === b.userId || x.email === String(b.email || '').toLowerCase()); if (!t || t.role === 'owner') return send(res, 400, { error: 'cannot change owner' }, req); t.role = b.role === 'admin' ? 'admin' : 'user'; audit(user, 'role', t.email + ' -> ' + t.role); notify(t.id, 'Role updated', t.role); save(); return send(res, 200, { ok: true, user: pub(t) }, req); }
    if (p === '/api/owner/verify-code' && req.method === 'POST') { if (!need(res, req, user, ['owner'])) return; if (db.settings.verifyCodeHash && !checkPw(String(b.current || ''), db.settings.verifyCodeHash)) return send(res, 400, { error: 'current code wrong' }, req); if (String(b.code || '').length < 4) return send(res, 400, { error: 'code too short' }, req); db.settings.verifyCodeHash = hashPw(String(b.code)); audit(user, 'verify-code-set', ''); save(); return send(res, 200, { ok: true, set: true }, req); }
    if (p === '/api/owner/settings') { if (!need(res, req, user, ['owner'])) return; if (req.method === 'POST') { db.settings.payment = { bkash: String(b.bkash || ''), nagad: String(b.nagad || ''), bank: String(b.bank || '') }; save(); } return send(res, 200, { verifyCodeSet: !!db.settings.verifyCodeHash, payment: db.settings.payment }, req); }
    if (p === '/api/agencies/trusted' && req.method === 'POST') {
      if (!need(res, req, user, ['owner', 'admin'])) return;
      if (!db.settings.verifyCodeHash) return send(res, 400, { error: 'owner must set verify code first' }, req);
      if (!checkPw(String(b.verifyCode || ''), db.settings.verifyCodeHash)) return send(res, 403, { error: 'owner verify code required/wrong' }, req);
      const a = { id: id(), name: String(b.name || ''), country: String(b.country || ''), phone: String(b.phone || ''), whatsapp: String(b.whatsapp || ''), website: String(b.website || ''), detail: String(b.detail || ''), addedBy: user.id, createdAt: now() };
      if (!a.name) return send(res, 400, { error: 'name required' }, req);
      db.agencies.push(a); audit(user, 'agency-add', a.name); save(); return send(res, 201, { agency: a }, req);
    }
    if (p.startsWith('/api/agencies/trusted/') && req.method === 'DELETE') { if (!need(res, req, user, ['owner'])) return; db.agencies = db.agencies.filter(a => a.id !== p.split('/')[4]); save(); return send(res, 200, { ok: true }, req); }
    if (p === '/api/admin/audit') { if (!need(res, req, user, ['owner'])) return; return send(res, 200, { audit: db.audit.slice(-200).reverse() }, req); }

    return send(res, 404, { error: 'not found', path: p }, req);
  } catch (e) { console.error(e); return send(res, 500, { error: 'server error' }, req); }
});
if (require.main === module) server.listen(PORT, () => console.log('EuroJob BD server on :' + PORT + ' companies=' + companies.length));
module.exports = server;
