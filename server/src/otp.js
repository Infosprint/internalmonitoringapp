'use strict';
// One-time codes e-mailed to the signed-in person: 6 digits, 5 minutes, single use, 5 wrong tries.
// Used for sign-in (after the password) and before every scan. Held in memory: a restart voids pending codes.
const crypto = require('crypto');
const mailer = require('./mailer');

const TTL_MS = 5 * 60 * 1000;
const MAX_TRIES = 5;
const RESEND_MS = 30 * 1000;
const MAX_SENDS_PER_HOUR = 8;
const DISABLED = process.env.OTP_DISABLED === '1'; // emergency switch for whoever controls the server
if (DISABLED) console.warn('[otp] OTP_DISABLED=1: one-time codes are OFF. Remove it as soon as SES is working.');

const fail = (message, status = 400, code) => Object.assign(new Error(message), { status, code });
const challenges = new Map(); // id -> { purpose, userId, email, target, hash, salt, expires, tries, sentAt, resends }
const sends = new Map(); // userId -> [timestamps]

const hash = (code, salt) => crypto.createHash('sha256').update(salt).update(code).digest();
const mask = (e) => e.replace(/^(.)(.*)(@.*)$/, (m, a, b, c) => `${a}${'*'.repeat(Math.min(b.length, 6))}${c}`);

function throttle(userId) {
  const now = Date.now();
  const list = (sends.get(userId) || []).filter((t) => now - t < 3600 * 1000);
  if (list.length >= MAX_SENDS_PER_HOUR) throw fail('Too many codes requested. Try again in an hour.', 429);
  list.push(now);
  sends.set(userId, list);
}

async function deliver(ch, ip, detail) {
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  ch.salt = crypto.randomBytes(8);
  ch.hash = hash(code, ch.salt);
  ch.expires = Date.now() + TTL_MS;
  ch.tries = 0;
  ch.sentAt = Date.now();
  if (ch.decoy) return; // unknown e-mail on the forgot-password screen: look the same, send nothing
  try {
    await mailer.sendCode({ to: ch.email, code, purpose: ch.purpose, minutes: TTL_MS / 60000, detail, ip });
  } catch (e) {
    console.error(`[otp] SES send failed for ${ch.email}: ${e.name || ''} ${e.message}`);
    throw fail('Could not send the verification code. Please try again, or contact the administrator.', 503);
  }
}

// Starts a challenge and e-mails the code. purpose: 'login' | 'scan'. target: what a scan code is valid for.
async function issue({ purpose, user, target = '', ip, detail, decoy = false }) {
  throttle(user.id);
  const id = crypto.randomBytes(16).toString('hex');
  const ch = { purpose, userId: user.id, email: user.email, target, resends: 0, decoy };
  await deliver(ch, ip, detail);
  challenges.set(id, ch);
  return view(id, ch);
}
const view = (id, ch) => ({ challengeId: id, email: mask(ch.email), expiresInSeconds: Math.round((ch.expires - Date.now()) / 1000), resendInSeconds: RESEND_MS / 1000 });

async function resend({ challengeId, purpose, userId, ip, detail }) {
  const ch = challenges.get(challengeId);
  if (!ch || ch.purpose !== purpose || (userId && ch.userId !== userId)) throw fail('This request has expired. Start again.', 400, 'OTP_GONE');
  const wait = ch.sentAt + RESEND_MS - Date.now();
  if (wait > 0) throw fail(`Please wait ${Math.ceil(wait / 1000)} seconds before asking for another code.`, 429);
  throttle(ch.userId);
  await deliver(ch, ip, detail);
  return view(challengeId, ch);
}

// Checks and consumes the code. Returns the challenge (userId, email, target) on success.
function verify({ challengeId, code, purpose, userId, target }) {
  const ch = challenges.get(String(challengeId || ''));
  if (!ch || ch.purpose !== purpose || (userId && ch.userId !== userId) || (purpose === 'scan' && ch.target !== target)) {
    throw fail('Verification code required. Request a new code.', 403, 'OTP_GONE');
  }
  if (Date.now() > ch.expires) { challenges.delete(challengeId); throw fail('That code has expired. Request a new code.', 403, 'OTP_EXPIRED'); }
  const got = hash(String(code || '').replace(/\s/g, ''), ch.salt);
  if (!crypto.timingSafeEqual(got, ch.hash)) {
    ch.tries += 1;
    if (ch.tries >= MAX_TRIES) { challenges.delete(challengeId); throw fail('Too many incorrect codes. Request a new code.', 403, 'OTP_LOCKED'); }
    throw fail(`Incorrect code. ${MAX_TRIES - ch.tries} attempt(s) left.`, 403, 'OTP_INVALID');
  }
  challenges.delete(challengeId); // single use
  return ch;
}

setInterval(() => {
  const now = Date.now();
  for (const [k, c] of challenges) if (now > c.expires + 10 * 60 * 1000) challenges.delete(k);
}, 5 * 60 * 1000).unref();

// After a verified reset code: a short-lived, single-use ticket that allows exactly one password change.
const tickets = new Map(); // sha256(token) -> { userId, expires }
const tid = (t) => crypto.createHash('sha256').update(String(t)).digest('hex');
function grantReset(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  tickets.set(tid(token), { userId, expires: Date.now() + 10 * 60 * 1000 });
  return token;
}
function redeemReset(token) {
  const t = tickets.get(tid(token));
  tickets.delete(tid(token));
  if (!t || Date.now() > t.expires) throw fail('This reset link has expired. Start again from "Forgot password".', 403, 'OTP_EXPIRED');
  return t.userId;
}

module.exports = { issue, resend, verify, grantReset, redeemReset, DISABLED, TTL_MS };
