'use strict';
// Offline tests for sign-in and user management, including a real HTTP run against the Express app.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'im-auth-'));
process.env.USERS_FILE = path.join(dir, 'users.json');
const auth = require('./auth');

const rejects = async (p, re, msg) => { try { await p; } catch (e) { assert(re.test(e.message), `${msg}: got "${e.message}"`); return e; } assert.fail(`${msg}: expected an error`); };

(async () => {
  /* hashing */
  const h = await auth.hashPassword('correct horse battery');
  assert(!h.includes('correct horse'), 'hash must not contain the password');
  assert(await auth.verifyPassword('correct horse battery', h));
  assert(!(await auth.verifyPassword('wrong password!!', h)));
  assert(!(await auth.verifyPassword('x', 'garbage')));

  /* create + validation */
  const admin = await auth.createUser({ name: 'Admin One', email: 'Admin@Infosprint.com ', password: 'Sup3rSecret!!', role: 'admin' });
  assert.strictEqual(admin.email, 'admin@infosprint.com', 'email lower-cased and trimmed');
  assert(!('passwordHash' in admin), 'public user has no hash');
  assert(!fs.readFileSync(process.env.USERS_FILE, 'utf8').includes('Sup3rSecret'), 'plain password is never stored');
  await rejects(auth.createUser({ name: 'X', email: 'admin@infosprint.com', password: 'Sup3rSecret!!' }), /already exists/, 'duplicate email');
  await rejects(auth.createUser({ name: 'X', email: 'bad', password: 'Sup3rSecret!!' }), /valid email/, 'bad email');
  await rejects(auth.createUser({ name: 'X', email: 'x@infosprint.com', password: 'short' }), /at least 10/, 'short password');
  await rejects(auth.createUser({ name: '  ', email: 'x@infosprint.com', password: 'Sup3rSecret!!' }), /Name is required/, 'empty name');
  await rejects(auth.createUser({ name: 'X', email: 'x@infosprint.com', password: 'Sup3rSecret!!', role: 'root' }), /Role/, 'bad role');
  const emp = await auth.createUser({ name: 'Emp Two', email: 'emp@infosprint.com', password: 'EmployeePass1' });
  assert.strictEqual(emp.role, 'user');

  /* only @infosprint.com addresses */
  for (const bad of ['a@gmail.com', 'a@infosprint.com.evil.com', 'a@sub.infosprint.com', 'a@evil.com@infosprint.com', 'a@infosprint.co', 'infosprint.com', 'a b@infosprint.com']) {
    await rejects(auth.createUser({ name: 'Bad', email: bad, password: 'Sup3rSecret!!' }), /Only @infosprint.com|valid email/, `domain: ${bad}`);
  }
  assert.strictEqual((await auth.createUser({ name: 'Upper', email: 'UPPER@INFOSPRINT.COM', password: 'Sup3rSecret!!' })).email, 'upper@infosprint.com', 'domain check ignores case');
  auth.removeUser((auth.list().find((u) => u.email === 'upper@infosprint.com')).id, admin.id);
  await rejects(auth.createUser({ name: 'Bad<script>', email: 'ok1@infosprint.com', password: 'Sup3rSecret!!' }), /Name may only contain/, 'name charset');
  await rejects(auth.createUser({ name: "Robert'); DROP TABLE users;--", email: 'ok2@infosprint.com', password: 'Sup3rSecret!!' }), /Name may only contain/, 'sql-looking name');
  await rejects(auth.createUser({ name: 'Ok Name', email: { $ne: '' }, password: 'Sup3rSecret!!' }), /valid email/, 'object email');
  // an account that already exists with another domain can neither sign in nor keep a session
  const stray = JSON.parse(fs.readFileSync(process.env.USERS_FILE, 'utf8'));
  stray.users.push({ id: 'stray-1', name: 'Stray', email: 'stray@gmail.com', role: 'admin', disabled: false, passwordHash: await auth.hashPassword('StrayPassword1'), createdAt: '', updatedAt: '', lastLogin: null });
  fs.writeFileSync(process.env.USERS_FILE, JSON.stringify(stray));
  await rejects(auth.login('stray@gmail.com', 'StrayPassword1', '9.9.9.9'), /Invalid email or password/, 'other-domain account cannot sign in');
  assert.strictEqual(auth.getUser('stray-1'), null, 'other-domain account has no user');
  assert.strictEqual(auth.findActiveByEmail('stray@gmail.com'), null);
  await rejects(auth.upsertAdmin({ name: 'Stray', email: 'stray@gmail.com', password: 'StrayPassword1' }), /Only @infosprint.com/, 'create-admin refuses other domains');
  stray.users = stray.users.filter((u) => u.id !== 'stray-1');
  fs.writeFileSync(process.env.USERS_FILE, JSON.stringify(stray));

  /* login */
  const ok = await auth.login('EMP@infosprint.com', 'EmployeePass1', '1.1.1.1');
  assert.strictEqual(ok.email, 'emp@infosprint.com');
  const e1 = await rejects(auth.login('emp@infosprint.com', 'nope-nope-nope', '1.1.1.1'), /Invalid email or password/, 'wrong password');
  const e2 = await rejects(auth.login('ghost@infosprint.com', 'nope-nope-nope', '1.1.1.1'), /Invalid email or password/, 'unknown email');
  assert.strictEqual(e1.message, e2.message, 'same message for unknown email and wrong password');

  /* rate limiting: 5 failures lock that account+ip, other ip still works */
  for (let i = 0; i < 5; i++) await rejects(auth.login('emp@infosprint.com', 'bad-bad-bad-1', '2.2.2.2'), /Invalid/, 'fail');
  const locked2 = await rejects(auth.login('emp@infosprint.com', 'EmployeePass1', '2.2.2.2'), /Too many/, 'correct password refused while locked');
  assert.strictEqual(locked2.status, 429);
  await auth.login('emp@infosprint.com', 'EmployeePass1', '3.3.3.3');

  /* sessions */
  const tok = auth.createSession(emp.id);
  assert(auth.getSession(tok));
  assert(!auth.getSession('made-up-token'));
  const typed = await auth.resetPassword(emp.id, 'BrandNewPass99');
  assert(!('temporaryPassword' in typed), 'a typed password is not echoed back');
  const gen = await auth.resetPassword(emp.id);
  assert.strictEqual(gen.temporaryPassword.length, 16);
  await auth.resetPassword(emp.id, 'BrandNewPass99');
  assert(!auth.getSession(tok), 'reset ends existing sessions');
  await rejects(auth.login('emp@infosprint.com', 'EmployeePass1', '4.4.4.4'), /Invalid/, 'old password no longer works');
  await auth.login('emp@infosprint.com', 'BrandNewPass99', '4.4.4.4');
  await rejects(auth.changeOwnPassword(emp.id, 'wrong-current', 'AnotherPass123'), /incorrect/, 'wrong current password');
  await auth.changeOwnPassword(emp.id, 'BrandNewPass99', 'AnotherPass123');

  const tok2 = auth.createSession(emp.id);
  auth.updateUser(emp.id, { disabled: true }, admin.id);
  assert(!auth.getSession(tok2), 'disable ends sessions');
  await rejects(auth.login('emp@infosprint.com', 'AnotherPass123', '5.5.5.5'), /Invalid/, 'disabled user cannot sign in');
  auth.updateUser(emp.id, { disabled: false, name: 'Emp Renamed', email: 'emp2@infosprint.com' }, admin.id);
  assert(auth.list().some((u) => u.email === 'emp2@infosprint.com' && u.name === 'Emp Renamed'));

  /* admin safety rules */
  assert.throws(() => auth.updateUser(admin.id, { disabled: true }, admin.id), /own admin/);
  assert.throws(() => auth.updateUser(admin.id, { role: 'user' }, admin.id), /own admin/);
  assert.throws(() => auth.removeUser(admin.id, admin.id), /own account/);
  const admin2 = await auth.createUser({ name: 'Admin Two', email: 'a2@infosprint.com', password: 'AdminTwoPass1', role: 'admin' });
  auth.updateUser(admin2.id, { disabled: true }, admin.id); // fine: admin one stays active
  assert.throws(() => auth.removeUser(admin.id, 'someone-else'), /At least one active admin/);
  auth.removeUser(admin2.id, admin.id);

  /* create-admin recovery */
  const r = await auth.upsertAdmin({ name: 'Admin One', email: 'admin@infosprint.com', password: 'RecoveredPass1' });
  assert.strictEqual(r.created, false);
  await auth.login('admin@infosprint.com', 'RecoveredPass1', '6.6.6.6');

  /* ---------- HTTP end to end ---------- */
  const port = 4900 + Math.floor(Math.random() * 90);
  const outbox = path.join(dir, 'outbox.jsonl');
  const child = spawn(process.execPath, [path.join(__dirname, 'index.js')], { env: { ...process.env, PORT: String(port), NODE_ENV: 'test', OTP_OUTBOX: outbox, CLIENTS_DATA_DIR: path.join(dir, 'cdata') }, stdio: 'ignore' });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 40; i++) { try { await fetch(base + '/api/auth/me'); break; } catch { await new Promise((r) => setTimeout(r, 150)); } }
  try {
    const call = async (method, url, body, cookie, extra = {}) => {
      const res = await fetch(base + url, { method, headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), ...(cookie ? { Cookie: cookie } : {}), ...extra }, body: body ? JSON.stringify(body) : undefined });
      return { res, data: await res.json().catch(() => null) };
    };
    const lastMail = () => { const l = fs.readFileSync(outbox, 'utf8').trim().split('\n'); return JSON.parse(l[l.length - 1]); };
    // password step, then the code from the "e-mail"; returns the verify response (which carries the session cookie)
    const signIn = async (email, password) => {
      const step1 = await call('POST', '/api/auth/login', { email, password });
      assert.strictEqual(step1.res.status, 200);
      assert(step1.data.otpRequired && step1.data.challengeId, 'password step asks for a code');
      assert(!step1.res.headers.get('set-cookie'), 'no session before the code is entered');
      const mail = lastMail();
      assert.strictEqual(mail.to, email, "code goes to the user's own address");
      assert.strictEqual(mail.from, 'Infosprint Security <security@infosprint.io>');
      assert(!JSON.stringify(step1.data).includes(mail.code), 'code is never returned to the browser');
      const done = await call('POST', '/api/auth/login/verify', { challengeId: step1.data.challengeId, code: mail.code });
      return { ...done, cookie: (done.res.headers.get('set-cookie') || '').split(';')[0], step1, mail };
    };
    for (const u of ['/api/clients', '/api/reports', '/api/users', '/api/auth/me', '/api/reports/a/b.html', '/api/reports/a/b.docx']) {
      assert.strictEqual((await call('GET', u)).res.status, 401, `${u} requires sign-in`);
    }
    assert.strictEqual((await call('POST', '/api/scan/all')).res.status, 401, 'scan requires sign-in');
    assert.strictEqual((await call('POST', '/api/auth/login', { email: 'admin@infosprint.com', password: 'wrong-wrong-1' })).res.status, 401);

    const login = await signIn('admin@infosprint.com', 'RecoveredPass1');
    assert.strictEqual(login.res.status, 200);
    const setCookie = login.res.headers.get('set-cookie');
    assert(/HttpOnly/i.test(setCookie) && /SameSite=Strict/i.test(setCookie), 'cookie is HttpOnly + SameSite=Strict');
    assert(!/Secure/i.test(setCookie), 'no Secure flag over plain http');
    const cookie = setCookie.split(';')[0];
    assert.strictEqual((await call('GET', '/api/auth/me', null, cookie)).data.email, 'admin@infosprint.com');
    assert.strictEqual((await call('GET', '/api/clients', null, cookie)).res.status, 200);

    const secure = await call('POST', '/api/auth/login', { email: 'admin@infosprint.com', password: 'RecoveredPass1' }, null, { 'X-Forwarded-Proto': 'https' });
    assert.strictEqual(secure.res.status, 200); // header ignored unless it comes from the local proxy; still must work

    // cross-site writes are refused even with a valid cookie
    assert.strictEqual((await call('POST', '/api/users', { name: 'E', email: 'e@infosprint.com', password: 'LongEnough123' }, cookie, { Origin: 'https://evil.example' })).res.status, 403);

    // admin API: add employee, then the employee signs in but cannot reach admin routes
    const add = await call('POST', '/api/users', { name: 'New Hire', email: 'hire@infosprint.com', password: 'HirePassword1' }, cookie);
    assert.strictEqual(add.res.status, 201);
    assert(!JSON.stringify(add.data).includes('passwordHash'), 'API never returns hashes');
    const emp = await signIn('hire@infosprint.com', 'HirePassword1');
    const empCookie = emp.cookie;
    assert.strictEqual((await call('GET', '/api/clients', null, empCookie)).res.status, 200, 'employee can use the console');
    assert.strictEqual((await call('GET', '/api/users', null, empCookie)).res.status, 403, 'employee cannot list users');
    assert.strictEqual((await call('POST', '/api/users', { name: 'x', email: 'x@infosprint.com', password: 'LongEnough123' }, empCookie)).res.status, 403);
    assert.strictEqual((await call('POST', `/api/users/${add.data.id}/reset-password`, { password: 'LongEnough123' }, empCookie)).res.status, 403);

    // admin resets the employee's password: their session dies, new password works
    // one-click reset: no password typed, the server generates one and returns it once
    const reset = await call('POST', `/api/users/${add.data.id}/reset-password`, {}, cookie);
    assert.strictEqual(reset.res.status, 200);
    const temp = reset.data.temporaryPassword;
    assert(typeof temp === 'string' && temp.length >= 16, 'temporary password returned');
    assert(!JSON.stringify(reset.data.user).includes('passwordHash'));
    assert.strictEqual((await call('GET', '/api/auth/me', null, empCookie)).res.status, 401, 'old session ended');
    assert.strictEqual((await call('POST', '/api/auth/login', { email: 'hire@infosprint.com', password: 'HirePassword1' })).res.status, 401, 'old password dead');
    assert.strictEqual((await call('POST', '/api/auth/login', { email: 'hire@infosprint.com', password: temp })).res.status, 200, 'temporary password works');
    // an admin can reset another admin the same way
    const a2 = await call('POST', '/api/users', { name: 'Second Admin', email: 'second@infosprint.com', password: 'SecondAdmin123', role: 'admin' }, cookie);
    const r2 = await call('POST', `/api/users/${a2.data.id}/reset-password`, {}, cookie);
    assert.strictEqual(r2.res.status, 200);
    assert.strictEqual((await call('POST', '/api/auth/login', { email: 'second@infosprint.com', password: r2.data.temporaryPassword })).res.status, 200, 'reset admin signs in with temporary password');
    // two generated passwords differ
    const r3 = await call('POST', `/api/users/${a2.data.id}/reset-password`, {}, cookie);
    assert.notStrictEqual(r3.data.temporaryPassword, r2.data.temporaryPassword);


    /* ---------- one-time codes ---------- */
    const p1 = await call('POST', '/api/auth/login', { email: 'admin@infosprint.com', password: 'RecoveredPass1' });
    assert.strictEqual((await call('GET', '/api/auth/me')).res.status, 401, 'still signed out after the password step');
    const realCode = lastMail().code;
    const bad = realCode === '000000' ? '111111' : '000000';
    const w1 = await call('POST', '/api/auth/login/verify', { challengeId: p1.data.challengeId, code: bad });
    assert.strictEqual(w1.res.status, 403); assert(/Incorrect code. 4/.test(w1.data.error));
    assert.strictEqual((await call('POST', '/api/auth/login/verify', { challengeId: 'nope', code: realCode })).res.status, 403, 'unknown challenge');
    assert.strictEqual((await call('POST', '/api/auth/login/resend', { challengeId: p1.data.challengeId })).res.status, 429, 'resend is rate limited');
    const ok1 = await call('POST', '/api/auth/login/verify', { challengeId: p1.data.challengeId, code: realCode });
    assert.strictEqual(ok1.res.status, 200); assert(ok1.res.headers.get('set-cookie'), 'right code gives a session');
    assert.strictEqual((await call('POST', '/api/auth/login/verify', { challengeId: p1.data.challengeId, code: realCode })).res.status, 403, 'a code works only once');
    const p2 = await call('POST', '/api/auth/login', { email: 'admin@infosprint.com', password: 'RecoveredPass1' });
    const code2 = lastMail().code; const bad2 = code2 === '000000' ? '111111' : '000000';
    for (let i = 0; i < 5; i++) await call('POST', '/api/auth/login/verify', { challengeId: p2.data.challengeId, code: bad2 });
    assert.strictEqual((await call('POST', '/api/auth/login/verify', { challengeId: p2.data.challengeId, code: code2 })).res.status, 403, 'locked after 5 wrong codes');

    const empSession = (await signIn('hire@infosprint.com', temp)).cookie;
    // scans: nobody (admin or user) can start one without a code for that target
    const adminSession = (await signIn('admin@infosprint.com', 'RecoveredPass1')).cookie;
    for (const [who, ck] of [['admin', adminSession], ['user', empSession]]) {
      assert.strictEqual((await call('POST', '/api/scan/all', {}, ck)).res.status, 403, `${who}: scan without a code is refused`);
      assert.strictEqual((await call('POST', '/api/scan/abc', { otpChallenge: 'x', otpCode: '123456' }, ck)).res.status, 403, `${who}: scan with a made-up code is refused`);
    }
    assert.strictEqual((await call('POST', '/api/scan/otp', { target: 'missing-client' }, adminSession)).res.status, 404);
    assert.strictEqual((await call('POST', '/api/scan/otp', { target: 'all' })).res.status, 401, 'requesting a scan code needs sign-in');
    const so = await call('POST', '/api/scan/otp', { target: 'all' }, empSession);
    assert.strictEqual(so.res.status, 200); assert(!JSON.stringify(so.data).includes(lastMail().code), 'code not returned');
    const sm = lastMail(); assert.strictEqual(sm.to, 'hire@infosprint.com'); assert.strictEqual(sm.purpose, 'scan');
    assert.strictEqual((await call('POST', '/api/scan/otp', { target: 'all', challengeId: so.data.challengeId }, empSession)).res.status, 429, 'scan code resend cooldown');
    assert.strictEqual((await call('POST', '/api/scan/all', { otpChallenge: so.data.challengeId, otpCode: sm.code }, adminSession)).res.status, 403, 'a code only works for the person it was sent to');
    assert.strictEqual((await call('POST', '/api/scan/someclient', { otpChallenge: so.data.challengeId, otpCode: sm.code }, empSession)).res.status, 403, 'a code only works for its own target');
    const go = await call('POST', '/api/scan/all', { otpChallenge: so.data.challengeId, otpCode: sm.code }, empSession);
    assert.strictEqual(go.res.status, 400); assert(/No clients/.test(go.data.error), 'passed the code check (test data has no clients)');
    assert.strictEqual((await call('POST', '/api/scan/all', { otpChallenge: so.data.challengeId, otpCode: sm.code }, empSession)).res.status, 403, 'scan code is single use');


    /* ---------- forgot password ---------- */
    const mails = () => fs.readFileSync(outbox, 'utf8').trim().split('\n').length;
    const before = mails();
    const unk = await call('POST', '/api/auth/forgot', { email: 'ghost@infosprint.com' });
    assert.strictEqual(unk.res.status, 200); assert(unk.data.challengeId, 'unknown email gets the same-looking answer');
    assert.strictEqual(mails(), before, 'no e-mail is sent for an unknown address');
    assert.strictEqual((await call('POST', '/api/auth/forgot/verify', { challengeId: unk.data.challengeId, code: '123456' })).res.status, 403, 'unknown address can never verify');
    assert.strictEqual((await call('POST', '/api/auth/forgot', { email: 'not-an-email' })).res.status, 400);
    const fg = await call('POST', '/api/auth/forgot', { email: 'Hire@Infosprint.com' });
    assert.strictEqual(fg.res.status, 200);
    const fm = lastMail(); assert.strictEqual(fm.purpose, 'reset'); assert.strictEqual(fm.to, 'hire@infosprint.com');
    assert(!JSON.stringify(fg.data).includes(fm.code));
    assert.strictEqual((await call('POST', '/api/auth/forgot/reset', { resetToken: 'made-up', newPassword: 'BrandNewSecret99' })).res.status, 403, 'no token, no reset');
    const fbad = fm.code === '000000' ? '111111' : '000000';
    assert.strictEqual((await call('POST', '/api/auth/forgot/verify', { challengeId: fg.data.challengeId, code: fbad })).res.status, 403);
    const fv = await call('POST', '/api/auth/forgot/verify', { challengeId: fg.data.challengeId, code: fm.code });
    assert.strictEqual(fv.res.status, 200); assert(fv.data.resetToken);
    assert.strictEqual((await call('POST', '/api/auth/forgot/verify', { challengeId: fg.data.challengeId, code: fm.code })).res.status, 403, 'reset code is single use');
    assert.strictEqual((await call('POST', '/api/auth/forgot/reset', { resetToken: fv.data.resetToken, newPassword: 'short' })).res.status, 400, 'weak password refused');
    // the ticket was consumed by the failed attempt above, so ask again
    const fg2 = await call('POST', '/api/auth/forgot', { email: 'hire@infosprint.com' });
    const fv2 = await call('POST', '/api/auth/forgot/verify', { challengeId: fg2.data.challengeId, code: lastMail().code });
    const done2 = await call('POST', '/api/auth/forgot/reset', { resetToken: fv2.data.resetToken, newPassword: 'BrandNewSecret99' });
    assert.strictEqual(done2.res.status, 200);
    assert.strictEqual((await call('POST', '/api/auth/forgot/reset', { resetToken: fv2.data.resetToken, newPassword: 'AnotherSecret99' })).res.status, 403, 'ticket works once');
    assert.strictEqual((await call('GET', '/api/auth/me', null, empSession)).res.status, 401, 'old sessions end after a reset');
    assert.strictEqual((await call('POST', '/api/auth/login', { email: 'hire@infosprint.com', password: temp })).res.status, 401, 'old password dead');
    const nl = await signIn('hire@infosprint.com', 'BrandNewSecret99');
    assert.strictEqual(nl.res.status, 200, 'new password works (and still needs the sign-in code)');


    /* ---------- input validation, authorization, headers ---------- */
    const adminCk = (await signIn('admin@infosprint.com', 'RecoveredPass1')).cookie;
    const userCk = nl.cookie;
    const good = { clientName: 'Acme Corp (India) Pvt. Ltd.', accountId: '123456789012', roleArn: 'InfosprintReadOnly', externalId: 'ext-id_123' };
    // other domain: no sign-in code is even sent
    const mailsBefore = mails();
    assert.strictEqual((await call('POST', '/api/auth/login', { email: 'someone@gmail.com', password: 'whatever-whatever' })).res.status, 401);
    assert.strictEqual(mails(), mailsBefore, 'no code for other domains');
    assert.strictEqual((await call('POST', '/api/auth/forgot', { email: 'someone@gmail.com' })).res.status, 200, 'forgot answers the same for other domains');
    assert.strictEqual(mails(), mailsBefore, 'and sends nothing');
    // a normal employee cannot add, change or delete clients; an admin can
    assert.strictEqual((await call('POST', '/api/clients', good, userCk)).res.status, 403, 'user cannot add a client');
    const made = await call('POST', '/api/clients', good, adminCk);
    assert.strictEqual(made.res.status, 201); assert.strictEqual(made.data.externalId, 'ext-id_123', 'admin sees the External ID');
    assert.strictEqual(made.data.roleArn, 'arn:aws:iam::123456789012:role/InfosprintReadOnly');
    const listU = (await call('GET', '/api/clients', null, userCk)).data;
    assert(listU.length === 1 && !('externalId' in listU[0]) && listU[0].hasExternalId === true, 'users never receive the External ID');
    assert(!JSON.stringify(listU).includes('ext-id_123'));
    assert.strictEqual((await call('GET', '/api/clients', null, adminCk)).data[0].externalId, 'ext-id_123');
    assert.strictEqual((await call('PUT', `/api/clients/${made.data.id}`, good, userCk)).res.status, 403, 'user cannot edit');
    assert.strictEqual((await call('DELETE', `/api/clients/${made.data.id}`, null, userCk)).res.status, 403, 'user cannot delete');
    // every client field is validated against an allow-list
    const evil = [
      ['name with html', { ...good, accountId: '210987654321', clientName: '<script>alert(1)</script>' }],
      ['name with sql', { ...good, accountId: '210987654321', clientName: "x'; DROP TABLE clients;--" }],
      ['name too long', { ...good, accountId: '210987654321', clientName: 'a'.repeat(101) }],
      ['account id letters', { ...good, accountId: '12345678901a' }],
      ['account id 13 digits', { ...good, accountId: '1234567890123' }],
      ['role with spaces', { ...good, accountId: '210987654321', roleArn: 'Role Name; rm -rf /' }],
      ['role for another account', { ...good, accountId: '210987654321', roleArn: 'arn:aws:iam::111111111111:role/X' }],
      ['role not iam', { ...good, accountId: '210987654321', roleArn: 'arn:aws:s3:::bucket' }],
      ['external id quotes', { ...good, accountId: '210987654321', externalId: 'a"b\'c' }],
      ['external id too short', { ...good, accountId: '210987654321', externalId: 'a' }],
      ['extra field', { ...good, accountId: '210987654321', isAdmin: true }],
      ['field wrong type', { ...good, accountId: 210987654321 }],
      ['object field', { ...good, accountId: '210987654321', clientName: { $gt: '' } }],
      ['control chars', { ...good, accountId: '210987654321', clientName: 'bad\u0000name' }],
    ];
    for (const [label, body] of evil) assert.strictEqual((await call('POST', '/api/clients', body, adminCk)).res.status, 400, `rejected: ${label}`);
    assert.strictEqual((await call('GET', '/api/clients', null, adminCk)).data.length, 1, 'nothing invalid was stored');
    assert.strictEqual((await call('POST', '/api/clients', [good], adminCk)).res.status, 400, 'array body refused');
    assert.strictEqual((await call('POST', '/api/clients', good, adminCk, { 'Content-Type': 'text/plain' })).res.status, 415, 'non-JSON body refused');
    const raw = await fetch(base + '/api/clients', { method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: adminCk }, body: '{"clientName": ' });
    assert.strictEqual(raw.status, 400, 'broken JSON refused cleanly'); assert(!/at |node_modules/.test(await raw.text()), 'no stack trace');
    const big = await fetch(base + '/api/clients', { method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: adminCk }, body: JSON.stringify({ clientName: 'a'.repeat(80000) }) });
    assert.strictEqual(big.status, 413, 'oversized body refused');
    const proto = await call('POST', '/api/clients', JSON.parse('{"clientName":"Proto Co","accountId":"210987654321","roleArn":"R","__proto__":{"isAdmin":true}}'), adminCk);
    assert(({}).isAdmin === undefined, 'prototype not polluted'); assert.strictEqual(proto.res.status, 201);
    await call('DELETE', `/api/clients/${proto.data.id}`, null, adminCk);
    // identifiers in URLs and query strings
    assert.strictEqual((await call('GET', `/api/clients/${encodeURIComponent("1' OR '1'='1")}/amc`, null, adminCk)).res.status, 400, 'bad id refused');
    assert.strictEqual((await call('PUT', '/api/clients/..%2F..%2Fetc/partner', { partnerType: 'amc' }, adminCk)).res.status, 400);
    assert.strictEqual((await call('POST', '/api/clients/x/partner', { partnerType: 'amc' }, adminCk)).res.status, 404);
    assert.strictEqual((await call('PUT', `/api/clients/${made.data.id}/partner`, { partnerType: { $ne: 1 } }, adminCk)).res.status, 400);
    assert.strictEqual((await call('PUT', `/api/clients/${made.data.id}/partner`, { partnerType: 'root' }, adminCk)).res.status, 400);
    assert.strictEqual((await call('GET', '/api/reports/..%2F..%2Fdata/users.json', null, adminCk)).res.status, 404, 'report path traversal');
    assert.strictEqual((await call('GET', '/api/reports/a/..%2Fb.html', null, adminCk)).res.status, 404);
    assert.strictEqual((await call('POST', '/api/auth/login', { email: { $ne: '' }, password: { $ne: '' } })).res.status, 400, 'operator objects refused at login');
    assert.strictEqual((await call('POST', '/api/users', { name: 'New Admin', email: 'na@infosprint.com', password: 'LongEnough123', role: 'superuser' }, adminCk)).res.status, 400, 'role allow-list');
    assert.strictEqual((await call('POST', '/api/users', { name: 'New Admin', email: 'na@gmail.com', password: 'LongEnough123' }, adminCk)).res.status, 403, 'admin cannot add other domains either');
    assert.strictEqual((await call('PUT', `/api/users/${add.data.id}`, { disabled: 'yes' }, adminCk)).res.status, 400, 'boolean field type');
    // log export requests: only known types, clean selections, real durations
    assert.strictEqual((await call('POST', `/api/clients/${made.data.id}/logs/fetch`, { selections: { vpc: ['x'] }, duration: '1h' }, adminCk)).res.status, 400, 'not an AMC account');
    await call('PUT', `/api/clients/${made.data.id}/partner`, { partnerType: 'amc' }, adminCk);
    for (const [label, b] of [['unknown type', { selections: { s3: ['x'] }, duration: '1h' }], ['array', { selections: [], duration: '1h' }], ['proto duration', { selections: { vpc: ['a'] }, duration: 'constructor' }], ['huge list', { selections: { vpc: Array(600).fill('a') }, duration: '1h' }], ['non-string', { selections: { vpc: [{ a: 1 }] }, duration: '1h' }], ['extra', { selections: { vpc: ['a'] }, duration: '1h', bucket: 'x' }]]) {
      assert.strictEqual((await call('POST', `/api/clients/${made.data.id}/logs/fetch`, b, adminCk)).res.status, 400, `logs: ${label}`);
    }
    assert.strictEqual((await call('GET', `/api/clients/${made.data.id}/amc/history?region=us-east-1&instanceId=i-0123456789abcdef0%27%3B`, null, adminCk)).res.status, 400);
    assert.strictEqual((await call('GET', `/api/clients/${made.data.id}/amc/history?region[]=a&instanceId=i-0123456789abcdef0`, null, adminCk)).res.status, 400, 'array query value');
    assert.strictEqual((await call('GET', `/api/clients/${made.data.id}/logs/jobs/..%2F..`, null, adminCk)).res.status, 400);
    await call('DELETE', `/api/clients/${made.data.id}`, null, adminCk);
    // security headers
    const hdr = (await fetch(base + '/api/auth/me')).headers;
    assert(/default-src 'self'/.test(hdr.get('content-security-policy')) && /frame-ancestors 'none'/.test(hdr.get('content-security-policy')), 'CSP set');
    assert.strictEqual(hdr.get('x-frame-options'), 'DENY'); assert.strictEqual(hdr.get('x-content-type-options'), 'nosniff');
    assert.strictEqual(hdr.get('cache-control'), 'no-store'); assert(!hdr.get('x-powered-by'));

    // logout
    assert.strictEqual((await call('POST', '/api/auth/logout', null, cookie)).res.status, 204);
    assert.strictEqual((await call('GET', '/api/auth/me', null, cookie)).res.status, 401, 'logged out');
  } finally { child.kill(); }

  fs.rmSync(dir, { recursive: true, force: true });
  console.log('authtest passed');
})().catch((e) => { console.error(e); process.exit(1); });
