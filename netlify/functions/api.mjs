import express from 'express'; import serverless from 'serverless-http';
import { getStore, connectLambda } from '@netlify/blobs';
import bcrypt from 'bcryptjs'; import jwt from 'jsonwebtoken'; import { randomUUID } from 'node:crypto';
const { JWT_SECRET } = process.env;
const RANK = { user: 0, mod: 1, admin: 2, coowner: 3, owner: 4 }, DAY = 864e5;
const LIM = { owner: [30, 30], coowner: [25, 20], admin: [15, 1], mod: [1, 0] }; // [max mute days, max temp-ban days]

// ---- Netlify Blobs storage helpers (S is set on every invocation) ----
let S;
const J = k => S.get(k, { type: 'json' }), W = (k, v) => S.setJSON(k, v), D = k => S.delete(k);
const claim = async (k, v) => { if (await J(k)) return false; const r = await S.setJSON(k, v, { onlyIfNew: true }); return !(r && r.modified === false); };
const okId = s => /^[\w-]{1,60}$/.test(s || '');
const pub = u => ({ name: u.name, role: u.role, pfp: u.pfp || '' });
async function rebuildPub() {
  const { blobs } = await S.list({ prefix: 'users/' }), o = {};
  await Promise.all(blobs.map(async b => { const u = await J(b.key); if (u) o[b.key.slice(6)] = pub(u); }));
  await W('pub', o); return o;
}

const app = express();
app.use((q, s, n) => { q.url = q.url.replace(/^\/\.netlify\/functions\/api/, '/api'); n(); });
app.use((q, s, n) => JWT_SECRET ? n() : s.status(500).json({ error: 'Server is not configured (JWT_SECRET missing).' }));
app.use(express.json({ limit: '80kb' }));

const ipKey = r => String(r.headers['x-nf-client-connection-ip'] || String(r.headers['x-forwarded-for'] || '').split(',')[0] || '').trim().replace(/^::ffff:/, '').replace(/[.:]/g, '_');
const banMsg = b => b.ip ? 'Your IP address is banned.' : b.until === 0 ? 'You are permanently banned.' : 'You are banned until ' + new Date(b.until).toLocaleString() + '.';
const h = f => (q, s, n) => f(q, s, n).catch(e => { console.error(e); s.status(400).json({ error: e.message || 'Bad request.' }); });
const tok = uid => jwt.sign({ uid }, JWT_SECRET, { expiresIn: '30d' });
async function tooMany(req) { // soft limit: 30 sign-in/sign-up attempts per IP per 15 minutes
  const k = 'rl/' + (ipKey(req) || 'unknown'), r = await J(k), now = Date.now(), live = r && r.exp > now;
  const n = live ? r.n + 1 : 1; await W(k, { n, exp: live ? r.exp : now + 9e5 }); return n > 30;
}
async function banned(uid, ip) {
  const b = uid && await J('bans/' + uid);
  if (b && (b.until === 0 || b.until > Date.now())) return b;
  return ip && await J('ipbans/' + ip) ? { ip: 1, until: 0 } : null;
}
async function auth(req, res, next) {
  try {
    const { uid } = jwt.verify((req.headers.authorization || '').slice(7), JWT_SECRET);
    if (!okId(uid)) throw 0;
    const u = await J('users/' + uid); if (!u) throw 0;
    const ip = ipKey(req), b = await banned(uid, ip);
    if (b) return res.status(403).json({ error: banMsg(b), kick: true });
    if (u.ip !== ip) { u.ip = ip; await W('users/' + uid, u); }
    req.u = { uid, name: u.name, role: u.role }; next();
  } catch (e) { res.status(401).json({ error: 'Session expired. Please sign in again.' }); }
}

app.post('/api/signup', h(async (req, res) => {
  if (await tooMany(req)) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  const { name, password } = req.body || {};
  if (!/^[A-Za-z0-9_]{3,16}$/.test(name || '') || typeof password !== 'string' || password.length < 6 || password.length > 72)
    return res.status(400).json({ error: 'Invalid username or password.' });
  const ip = ipKey(req);
  if (await J('ipbans/' + ip)) return res.status(403).json({ error: banMsg({ ip: 1 }) });
  const uid = randomUUID();
  if (!await claim('names/' + name.toLowerCase(), { uid })) return res.status(409).json({ error: 'That username is taken.' });
  const u = { name, lname: name.toLowerCase(), hash: await bcrypt.hash(password, 10), role: 'user', pfp: '', ip, created: Date.now() };
  if (await claim('meta/owner', { uid })) u.role = 'owner'; // first account only
  await W('users/' + uid, u); await rebuildPub();
  res.json({ uid, token: tok(uid) });
}));

app.post('/api/login', h(async (req, res) => {
  if (await tooMany(req)) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  const { name, password } = req.body || {};
  const n = typeof name === 'string' && /^[A-Za-z0-9_]{3,16}$/.test(name) && await J('names/' + name.toLowerCase());
  const u = n && await J('users/' + n.uid);
  if (!u || typeof password !== 'string' || !await bcrypt.compare(password, u.hash)) return res.status(401).json({ error: 'Wrong username or password.' });
  const b = await banned(n.uid, ipKey(req)); if (b) return res.status(403).json({ error: banMsg(b) });
  res.json({ uid: n.uid, token: tok(n.uid) });
}));

async function read(p, { uid, role }, since) {
  const [a, b] = String(p).split('/');
  if (a === 'users' && !b) return (await J('pub')) || await rebuildPub();
  if (a === 'users' && okId(b)) { const x = await J('users/' + b); return x ? pub(x) : null; }
  if (a === 'chat') {
    const { blobs } = await S.list({ prefix: 'chat/' });
    let ks = blobs.map(x => x.key.slice(5)).sort();
    ks = (since ? ks.filter(k => k > since) : ks).slice(-100);
    if (!ks.length) return null;
    const v = {}; await Promise.all(ks.map(async k => { const m = await J('chat/' + k); if (m) v[k] = m; }));
    return v;
  }
  if (a === 'mutes' && b === uid) { const m = await J('mutes/' + uid); return m && m.until > Date.now() ? m.until : null; }
  if (a === 'bans' && b === uid) { const x = await J('bans/' + uid); return x && (x.until === 0 || x.until > Date.now()) ? { until: x.until, by: x.by, t: x.t } : null; }
  if (a === 'ipbans' && /^[0-9a-fA-F_]{1,45}$/.test(b || '')) return (await J('ipbans/' + b)) ? { ok: 1 } : null;
  if (a === 'ips' && okId(b) && role === 'owner') { const x = await J('users/' + b); return x ? x.ip || null : null; }
  return null;
}
app.get('/api/r', auth, h(async (q, s) => s.json({ v: await read(q.query.path, q.u, '') })));
app.get('/api/sync', auth, h(async (q, s) => {
  const v = {}, since = String(q.query.since || '');
  await Promise.all(String(q.query.paths || '').split(',').slice(0, 8).map(async p => { v[p] = await read(p, q.u, since); }));
  s.json({ v });
}));

app.post('/api/w', auth, h(async (req, res) => {
  const { op, path, value } = req.body || {}, [a, b, c] = String(path || '').split('/'), me = req.u, now = Date.now();
  const fail = (m, code = 403) => res.status(code).json({ error: m }), ok = () => res.json({ ok: 1 });
  if (op === 'push' && a === 'chat' && !b) {
    const t = String(value && value.text || '').trim().slice(0, 500); if (!t) return fail('Empty message.', 400);
    const m = await J('mutes/' + me.uid); if (m && m.until > now) return fail('You are muted.');
    await W('chat/' + String(now).padStart(13, '0') + '-' + randomUUID().slice(0, 6), { uid: me.uid, name: me.name, text: t, t: now });
    if (Math.random() < 0.03) { // occasionally trim old messages
      const { blobs } = await S.list({ prefix: 'chat/' });
      await Promise.all(blobs.map(x => x.key).sort().slice(0, -300).map(D));
    }
    return ok();
  }
  if (op !== 'set') return fail('Not allowed.');
  if (a === 'users' && b && !c) return ok();   // account docs are created by the server
  if (a === 'ips') return ok();                // IPs are recorded by the server
  if (a === 'users' && c === 'pfp' && b === me.uid) {
    if (typeof value !== 'string' || value.length > 40000 || (value !== '' && !/^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/.test(value))) return fail('Bad image.', 400);
    const u = await J('users/' + me.uid); u.pfp = value; await W('users/' + me.uid, u); await rebuildPub(); return ok();
  }
  if (a === 'users' && c === 'role') {
    if (me.role !== 'owner' || !okId(b) || b === me.uid || !['user', 'mod', 'admin', 'coowner'].includes(value)) return fail('Not allowed.');
    const u = await J('users/' + b); if (!u) return fail('No such user.', 404);
    u.role = value; await W('users/' + b, u); await rebuildPub(); return ok();
  }
  if ((a === 'mutes' || a === 'bans') && okId(b)) {
    const t = await J('users/' + b);
    if (!t || b === me.uid || RANK[me.role] <= RANK[t.role]) return fail('You can only act on lower ranks.');
    const [mm, bm] = LIM[me.role] || [0, 0];
    if (value === null) { if (a === 'bans' && !bm) return fail('Not allowed.'); await D(a + '/' + b); return ok(); }
    if (a === 'mutes') {
      const n = (+value - now) / DAY; if (!(n > 0 && n <= mm + 0.01)) return fail('Your rank allows mutes of 1–' + mm + ' day(s).');
      await W('mutes/' + b, { until: +value }); return ok();
    }
    const u = +(value && value.until), perma = u === 0;
    if (!bm || (perma && me.role !== 'owner') || (!perma && !(u > now && (u - now) / DAY <= bm + 0.01))) return fail('Your rank allows bans of 1–' + bm + ' day(s).');
    await W('bans/' + b, { until: u, by: me.name, t: now }); return ok();
  }
  if (a === 'ipbans' && /^[0-9a-fA-F_]{1,45}$/.test(b || '')) {
    if (me.role !== 'owner') return fail('Owner only.');
    if (b === ipKey(req) && value !== null) return fail('You cannot ban your own IP.');
    if (value === null) await D('ipbans/' + b); else await W('ipbans/' + b, { by: me.name, t: now, name: String(value.name || '').slice(0, 16) });
    return ok();
  }
  fail('Not allowed.');
}));

const sh = serverless(app);
export const handler = async (event, context) => {
  connectLambda(event);                                   // lets Netlify Blobs work inside this function
  S = getStore({ name: 'gylexo', consistency: 'strong' });
  return sh(event, context);
};
