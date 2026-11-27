'use strict';
const path = require('path');
const fs = require('fs');
const express = require('express');
const store = require('./store');
const auth = require('./auth');
const otp = require('./otp');
const jobs = require('./jobs');
const reports = require('./report');
const { buildDocx } = require('./docx');
const v = require('./validate');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 'loopback'); // nginx on this machine passes the real client IP and protocol
// Only JSON bodies are accepted on writes; anything else is refused before it is parsed.
app.use((req, res, next) => {
  const hasBody = Number(req.headers['content-length']) > 0 || req.headers['transfer-encoding'];
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) && hasBody && !req.is('application/json')) {
    return res.status(415).json({ error: 'Content-Type must be application/json' });
  }
  next();
});
// Object keys that could poison prototypes are dropped while parsing.
app.use(express.json({ limit: '50kb', strict: true, reviver: (k, val) => (k === '__proto__' || k === 'constructor' || k === 'prototype' ? undefined : val) }));

// Security headers on every response. The CSP lets the page load only its own scripts and styles.
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  if (req.secure) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  if (req.path.startsWith('/api')) res.setHeader('Cache-Control', 'no-store');
  next();
});

// Simple per-IP request limits (in memory). Sign-in related endpoints get a tighter limit on top of the lock-outs in auth.js.
function limiter({ windowMs, max, match }) {
  const hits = new Map();
  setInterval(() => { const now = Date.now(); for (const [k, l] of hits) if (!l.some((t) => now - t < windowMs)) hits.delete(k); }, windowMs).unref();
  return (req, res, next) => {
    if (match && !match(req)) return next();
    const now = Date.now();
    const l = (hits.get(req.ip) || []).filter((t) => now - t < windowMs);
    l.push(now); hits.set(req.ip, l);
    if (l.length > max) { res.setHeader('Retry-After', Math.ceil(windowMs / 1000)); return res.status(429).json({ error: 'Too many requests. Slow down and try again shortly.' }); }
    next();
  };
}
app.use('/api', limiter({ windowMs: 10 * 60 * 1000, max: 4000 }));
app.use('/api', limiter({ windowMs: 10 * 60 * 1000, max: 300, match: (r) => r.method !== 'GET' }));
app.use('/api/auth', limiter({ windowMs: 10 * 60 * 1000, max: 60, match: (r) => r.method === 'POST' }));

// Identifiers in URLs must look like identifiers (no paths, quotes or operators).
app.param('id', v.paramGuard);
app.param('job', v.paramGuard);

const wrap = (fn) => (req, res) => {
  try { fn(req, res); } catch (e) { fail(res, e); }
};

// Errors never expose file paths; unexpected ones (no status) are logged in full on the server.
const fail = (res, e) => {
  const status = e.status || 400;
  if (!e.status && /ENOENT|EACCES|EPERM|EISDIR|Cannot read|undefined/.test(String(e.message))) console.error('[error]', e);
  res.status(status).json({ error: v.publicMessage(e), ...(e.code && /^OTP_/.test(e.code) ? { code: e.code } : {}) });
};
const awrap = (fn) => (req, res) => Promise.resolve(fn(req, res)).catch((e) => fail(res, e));

const auditLog = (req, event, c) => console.log(`[audit] ${event} ${c ? `${c.clientName} (${c.accountId})` : ''} by ${req.user?.email} from ${req.ip}`);

/* sign-in: everything under /api except login/logout/me needs a signed-in user */
app.use('/api', auth.sameOrigin, auth.attach);

// Step 1: password. If it is right, a code is e-mailed and no session exists yet.
const signIn = (req, res, user) => {
  auth.touchLogin(user.id);
  auth.setSessionCookie(req, res, auth.createSession(user.id));
  res.json(auth.getUser(user.id));
};
app.post('/api/auth/login', v.body({ email: 's', password: 's' }), awrap(async (req, res) => {
  const { email, password } = req.body || {};
  const user = await auth.login(email, password, req.ip, { touch: false });
  if (otp.DISABLED) return signIn(req, res, user);
  res.json({ otpRequired: true, ...(await otp.issue({ purpose: 'login', user, ip: req.ip })) });
}));
// Step 2: the code from the e-mail. Only now is a session created.
app.post('/api/auth/login/verify', v.body({ challengeId: 's', code: 's' }), awrap(async (req, res) => {
  const { challengeId, code } = req.body || {};
  const ch = otp.verify({ challengeId, code, purpose: 'login' });
  const user = auth.getUser(ch.userId);
  if (!user) throw Object.assign(new Error('This account is not available'), { status: 403 });
  signIn(req, res, user);
}));
app.post('/api/auth/login/resend', v.body({ challengeId: 's' }), awrap(async (req, res) => {
  res.json(await otp.resend({ challengeId: (req.body || {}).challengeId, purpose: 'login', ip: req.ip }));
}));
/* forgot password: e-mailed code, then a one-time ticket to set a new password */
const forgotHits = new Map(); // ip -> timestamps (stops the form being used to spam inboxes)
const forgotLimited = (ip) => {
  const now = Date.now();
  const l = (forgotHits.get(ip) || []).filter((t) => now - t < 3600 * 1000);
  l.push(now); forgotHits.set(ip, l);
  return l.length > 20;
};
const noReset = () => { if (otp.DISABLED) throw Object.assign(new Error('Password reset by e-mail is unavailable. Ask an administrator to reset it.'), { status: 503 }); };
app.post('/api/auth/forgot', v.body({ email: 's' }), awrap(async (req, res) => {
  noReset();
  if (forgotLimited(req.ip)) throw Object.assign(new Error('Too many requests. Try again later.'), { status: 429 });
  const email = String((req.body || {}).email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 254) throw Object.assign(new Error('Enter a valid email address'), { status: 400 });
  const user = auth.findActiveByEmail(email);
  // The answer is identical whether or not the account exists, so addresses cannot be probed.
  res.json(await otp.issue({ purpose: 'reset', user: user || { id: `decoy:${email}`, email }, ip: req.ip, decoy: !user }));
}));
app.post('/api/auth/forgot/resend', v.body({ challengeId: 's' }), awrap(async (req, res) => {
  noReset();
  res.json(await otp.resend({ challengeId: (req.body || {}).challengeId, purpose: 'reset', ip: req.ip }));
}));
app.post('/api/auth/forgot/verify', v.body({ challengeId: 's', code: 's' }), awrap(async (req, res) => {
  const { challengeId, code } = req.body || {};
  const ch = otp.verify({ challengeId, code, purpose: 'reset' });
  res.json({ resetToken: otp.grantReset(ch.userId) });
}));
app.post('/api/auth/forgot/reset', v.body({ resetToken: 's', newPassword: 's' }), awrap(async (req, res) => {
  const { resetToken, newPassword } = req.body || {};
  const userId = otp.redeemReset(resetToken);
  const user = auth.getUser(userId);
  if (!user) throw Object.assign(new Error('This account is not available'), { status: 403 });
  await auth.resetPassword(userId, newPassword); // validates the password, ends every session of that user
  console.log(`[audit] password reset by e-mail code for ${user.email} from ${req.ip}`);
  res.json({ ok: true });
}));
app.post('/api/auth/logout', v.body({}), (req, res) => {
  if (req.sessionToken) auth.destroySession(req.sessionToken);
  auth.clearSessionCookie(req, res);
  res.status(204).end();
});
app.get('/api/auth/me', (req, res) => (req.user ? res.json(req.user) : res.status(401).json({ error: 'Not signed in' })));
app.post('/api/auth/change-password', auth.requireAuth, v.body({ currentPassword: 's', newPassword: 's' }), awrap(async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  const user = await auth.changeOwnPassword(req.user.id, currentPassword, newPassword);
  auth.setSessionCookie(req, res, auth.createSession(user.id)); // other sessions were ended; keep this one signed in
  res.json(user);
}));

app.use('/api', auth.requireAuth);

/* user administration (admins only) */
app.get('/api/users', auth.requireAdmin, wrap((req, res) => res.json(auth.list())));
app.post('/api/users', auth.requireAdmin, v.body({ name: 's', email: 's', password: 's', role: 's' }), awrap(async (req, res) => res.status(201).json(await auth.createUser(req.body || {}))));
app.put('/api/users/:id', auth.requireAdmin, v.body({ name: 's', email: 's', role: 's', disabled: 'b' }), wrap((req, res) => res.json(auth.updateUser(req.params.id, req.body || {}, req.user.id))));
app.post('/api/users/:id/reset-password', auth.requireAdmin, v.body({ password: 's' }), awrap(async (req, res) => res.json(await auth.resetPassword(req.params.id, (req.body || {}).password))));
app.delete('/api/users/:id', auth.requireAdmin, v.body({}), wrap((req, res) => { auth.removeUser(req.params.id, req.user.id); res.status(204).end(); }));

/* clients (stored in data/clients.json). Everyone signed in can read; only admins add, change or delete.
   The External ID (a shared secret with the customer's role) is sent to admins only. */
const isAdmin = (req) => req.user?.role === 'admin';
const CLIENT_FIELDS = { clientName: 's', accountId: 's', roleArn: 's', externalId: 's' };
app.get('/api/clients', wrap((req, res) => res.json(store.list().map((c) => store.view(c, isAdmin(req))))));
app.post('/api/clients', auth.requireAdmin, v.body(CLIENT_FIELDS), wrap((req, res) => {
  const c = store.create(req.body); auditLog(req, 'client-add', c); res.status(201).json(store.view(c, true));
}));
app.put('/api/clients/:id', auth.requireAdmin, v.body(CLIENT_FIELDS), wrap((req, res) => {
  const c = store.update(req.params.id, req.body); auditLog(req, 'client-update', c); res.json(store.view(c, true));
}));
app.put('/api/clients/:id/partner', v.body({ partnerType: 's' }), wrap((req, res) => res.json(store.view(store.setPartnerType(req.params.id, req.body.partnerType), isAdmin(req)))));
app.delete('/api/clients/:id', auth.requireAdmin, v.body({}), wrap((req, res) => {
  const c = store.get(req.params.id); store.remove(req.params.id); auditLog(req, 'client-delete', c); res.status(204).end();
}));

/* AMC console data and logs (AMC partners only) */
const logs = require('./logs');
const amcClient = (id) => {
  const c = store.get(id);
  if (!c) throw Object.assign(new Error('Client not found'), { status: 404 });
  if (c.partnerType !== 'amc') throw Object.assign(new Error('This account is not an AMC partner'), { status: 400 });
  return c;
};
app.get('/api/clients/:id/amc', wrap((req, res) => {
  const c = amcClient(req.params.id);
  const ls = c.lastScan;
  if (!ls || !ls.folder) return res.json({ amc: null, message: 'No scan yet. Run a scan to collect server details.' });
  const p = reports.reportPath(ls.folder, ls.file, 'json');
  if (!p) return res.json({ amc: null, message: 'The latest report file was not found.' });
  const r = JSON.parse(fs.readFileSync(p, 'utf8'));
  res.json({ amc: r.amc || null, scannedAt: r.scan.finishedAt, message: r.amc ? '' : 'The latest scan ran before this account was marked as AMC partner. Run a new scan.' });
}));
app.get('/api/clients/:id/amc/history', awrap(async (req, res) => {
  const c = amcClient(req.params.id);
  const { region, instanceId } = req.query;
  if (typeof region !== 'string' || typeof instanceId !== 'string' || !/^[a-z]{2}(-[a-z]+)+-\d$/.test(region) || !/^i-[0-9a-f]{8,20}$/.test(instanceId)) throw Object.assign(new Error('region and instanceId are required'), { status: 400 });
  const days = Math.min(Math.max(parseInt(String(req.query.days), 10) || 7, 7), 31);
  res.json(await require('./amc').instanceHistory({ credentials: require('./aws').createCredentialProvider(c, 'infosprint-monitoring-history'), region, instanceId, days }));
}));
// An export can be cancelled or downloaded only by the person who started it, or by an admin.
const ownJob = (req, j) => { if (j.userId !== req.user.id && !isAdmin(req)) throw Object.assign(new Error('Job not found'), { status: 404 }); };
app.get('/api/clients/:id/logs/sources', awrap(async (req, res) => {
  const c = amcClient(req.params.id);
  res.json(await logs.listSources(c));
}));
app.post('/api/clients/:id/logs/fetch', v.body({ selections: 'o', duration: 's' }), wrap((req, res) => {
  const c = amcClient(req.params.id);
  res.status(202).json(logs.publicJob(logs.createJob({ client: c, user: req.user, request: req.body || {} })));
}));
app.get('/api/clients/:id/logs/jobs/:job', wrap((req, res) => {
  amcClient(req.params.id);
  const j = logs.getJob(req.params.job, req.params.id);
  if (!j) throw Object.assign(new Error('Job not found (exports are kept for 24 hours)'), { status: 404 });
  res.json(logs.publicJob(j));
}));
app.post('/api/clients/:id/logs/jobs/:job/cancel', v.body({}), wrap((req, res) => {
  amcClient(req.params.id);
  const j = logs.getJob(req.params.job, req.params.id);
  if (!j) throw Object.assign(new Error('Job not found'), { status: 404 });
  ownJob(req, j);
  j.cancelled = true;
  res.json(logs.publicJob(j));
}));
app.get('/api/clients/:id/logs/jobs/:job/download', wrap((req, res) => {
  const c = amcClient(req.params.id);
  const j = logs.getJob(req.params.job, req.params.id);
  if (!j) throw Object.assign(new Error('Export not ready or expired'), { status: 404 });
  ownJob(req, j);
  const p = logs.downloadPath(j);
  if (!p || !fs.existsSync(p)) throw Object.assign(new Error('Export not ready or expired'), { status: 404 });
  logs.audit({ event: 'download', user: req.user.email, client: c.clientName, jobId: j.id, file: j.download });
  res.download(p, j.download);
}));

/* scanning */
// mode (amc | billing) and range (1w | 1m) are chosen in the console every time a scan starts
const scanOptions = (body, allowMode) => {
  const b = body || {};
  const mode = allowMode && ['amc', 'billing'].includes(b.mode) ? b.mode : undefined;
  const range = ['1w', '1m'].includes(b.range) ? b.range : '1w';
  return { mode, range };
};
// Every scan needs a fresh e-mailed code, for admins and users alike.
// POST /api/scan/otp {target: 'all' | clientId} sends it; the scan request then carries otpChallenge + otpCode.
const scanTarget = (req) => (req.params.id || 'all');
const scanLabel = (target) => (target === 'all' ? 'Scan of all accounts' : `Scan of ${store.get(target)?.clientName || 'an account'}`);
app.post('/api/scan/otp', v.body({ target: 's', challengeId: 's' }), awrap(async (req, res) => {
  const target = String((req.body || {}).target || '');
  if (target !== 'all' && !v.ID.test(target)) throw Object.assign(new Error('Invalid target'), { status: 400 });
  if (target !== 'all' && !store.get(target)) throw Object.assign(new Error('Client not found'), { status: 404 });
  const detail = `${scanLabel(target)}, requested by ${req.user.name}.`;
  if ((req.body || {}).challengeId) return res.json(await otp.resend({ challengeId: req.body.challengeId, purpose: 'scan', userId: req.user.id, ip: req.ip, detail }));
  res.json(await otp.issue({ purpose: 'scan', user: req.user, target, ip: req.ip, detail }));
}));
const requireScanOtp = (req, res, next) => {
  if (otp.DISABLED) return next();
  try {
    const { otpChallenge, otpCode } = req.body || {};
    otp.verify({ challengeId: otpChallenge, code: otpCode, purpose: 'scan', userId: req.user.id, target: scanTarget(req) });
    console.log(`[audit] scan ${scanTarget(req)} confirmed with OTP by ${req.user.email}`);
    next();
  } catch (e) { res.status(e.status || 403).json({ error: e.message, code: e.code }); }
};
app.post('/api/scan/all', v.body({ otpChallenge: 's', otpCode: 's', mode: 's', range: 's' }), requireScanOtp, wrap((req, res) => {
  const clients = store.list().filter((c) => !jobs.running(c.id));
  if (!clients.length) throw new Error('No clients to scan (none registered, or all are already being scanned)');
  res.status(202).json(jobs.startJob(clients, scanOptions(req.body, false)));
}));
app.post('/api/scan/:id', v.body({ otpChallenge: 's', otpCode: 's', mode: 's', range: 's' }), requireScanOtp, wrap((req, res) => {
  const client = store.get(req.params.id);
  if (!client) throw Object.assign(new Error('Client not found'), { status: 404 });
  const existing = jobs.running(client.id);
  if (existing) return res.status(202).json(existing);
  res.status(202).json(jobs.startJob([client], scanOptions(req.body, true)));
}));
app.get('/api/jobs/:id', wrap((req, res) => {
  const j = jobs.get(req.params.id);
  if (!j) throw Object.assign(new Error('Job not found'), { status: 404 });
  res.json(j);
}));

/* reports */
app.get('/api/reports', wrap((req, res) => res.json(reports.listReports())));
app.get('/api/reports/:folder/:file.html', wrap((req, res) => {
  // Rendered from the saved JSON on every request, so older reports always use the current layout
  const p = reports.reportPath(req.params.folder, req.params.file, 'json');
  if (!p) throw Object.assign(new Error('Report not found'), { status: 404 });
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'");
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.type('html').send(reports.renderHtml(JSON.parse(fs.readFileSync(p, 'utf8'))));
}));
app.get('/api/reports/:folder/:file.json', wrap((req, res) => {
  const p = reports.reportPath(req.params.folder, req.params.file, 'json');
  if (!p) throw Object.assign(new Error('Report not found'), { status: 404 });
  res.download(p, `${req.params.folder}-${req.params.file}.json`);
}));

app.get('/api/reports/:folder/:file.docx', async (req, res) => {
  try {
    const p = reports.reportPath(req.params.folder, req.params.file, 'json');
    if (!p) return res.status(404).json({ error: 'Report not found' });
    const buf = await buildDocx(JSON.parse(fs.readFileSync(p, 'utf8')));
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
    res.setHeader('Content-Disposition', `attachment; filename="${req.params.folder}-${req.params.file}.docx"`);
    res.send(buf);
  } catch (e) { console.error('[error] docx', e); res.status(500).json({ error: 'Could not build the Word document' }); }
});

/* built React app */
const dist = path.resolve(__dirname, '..', '..', 'client', 'dist');
if (fs.existsSync(dist)) {
  app.use(express.static(dist));
  app.get(/^(?!\/api).*/, (req, res) => res.sendFile(path.join(dist, 'index.html')));
}

// Body-parser and any other uncaught errors: never a stack trace or file path.
app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON' });
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Request is too large' });
  console.error('[error]', err);
  res.status(err.status || 500).json({ error: err.status && err.status < 500 ? v.publicMessage(err) : 'Something went wrong' });
});

const PORT = process.env.PORT || 4000;
// Bound to localhost only (nginx fronts it). All /api routes require a signed-in user.
const server = app.listen(PORT, '127.0.0.1', () => {
  console.log(`Infosprint Monitoring running on http://127.0.0.1:${PORT}`);
  if (!auth.count()) console.warn('No users exist yet, so nobody can sign in. Create the first admin with:  npm run create-admin');
});
server.on('error', (e) => {
  if (e.code === 'EADDRINUSE') {
    console.error(`\nPort ${PORT} is already in use - an older copy of this app is probably still running.\nStop it (Ctrl+C in its window, or in PowerShell run:\n  Get-NetTCPConnection -LocalPort ${PORT} -State Listen | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }\n) and run npm start again, or use another port: $env:PORT=4100; npm start\n`);
    process.exit(1);
  }
  throw e;
});
