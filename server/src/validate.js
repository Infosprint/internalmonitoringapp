'use strict';
// Central input validation. Every value that reaches the server is checked against an allow-list
// (type, length, characters) before it is used. There is no SQL database in this app (JSON files only),
// but the same rule applies: only known-good input is accepted, everything else is rejected.
const fail = (message, status = 400) => Object.assign(new Error(message), { status });
const CTRL = /[\u0000-\u001F\u007F\u2028\u2029]/;

const PATTERNS = {
  clientName: { re: /^[\p{L}\p{N}][\p{L}\p{N} .,&()_\-/]{0,99}$/u, hint: 'may only contain letters, digits, spaces and . , & ( ) _ - / (max 100 characters)' },
  personName: { re: /^[\p{L}][\p{L} .'\-]{0,99}$/u, hint: "may only contain letters, spaces and . ' - (max 100 characters)" },
  accountId: { re: /^\d{12}$/, hint: 'must be exactly 12 digits' },
  roleName: { re: /^[\w+=,.@/-]{1,512}$/, hint: 'may only contain letters, digits and + = , . @ / _ -' },
  roleArn: { re: /^arn:aws[a-z-]*:iam::\d{12}:role\/[\w+=,.@/-]{1,512}$/, hint: 'must be a role name or a full IAM role ARN' },
  externalId: { re: /^[\w+=,.@:/-]{2,1224}$/, hint: 'may only contain letters, digits and + = , . @ : / _ - (2-1224 characters)' },
};

// Returns the trimmed text, or throws a clear 400 message.
function text(v, label, { min = 1, max = 200, pattern } = {}) {
  if (typeof v !== 'string') throw fail(`${label} must be text`);
  const s = v.normalize('NFC').trim();
  if (CTRL.test(s)) throw fail(`${label} contains invalid characters`);
  if (s.length < min) throw fail(`${label} is required`);
  if (s.length > max) throw fail(`${label} is too long (max ${max} characters)`);
  if (pattern) { const p = PATTERNS[pattern]; if (!p.re.test(s)) throw fail(`${label} ${p.hint}`); }
  return s;
}

// Request body must be a plain object with only the listed fields, each of the stated type:
// s = string, b = boolean, o = object. Anything else (arrays, extra fields, nested operators) is refused.
function checkBody(body, schema) {
  const b = body === undefined || body === null ? {} : body;
  if (typeof b !== 'object' || Array.isArray(b)) throw fail('Request body must be a JSON object');
  for (const [k, v] of Object.entries(b)) {
    const t = schema[k];
    if (!t) throw fail(`Unexpected field "${String(k).slice(0, 40)}"`);
    if (v === undefined) continue;
    if (t === 's' && (typeof v !== 'string' || v.length > 2000)) throw fail(`"${k}" must be text`);
    if (t === 'b' && typeof v !== 'boolean') throw fail(`"${k}" must be true or false`);
    if (t === 'o' && (typeof v !== 'object' || v === null || Array.isArray(v))) throw fail(`"${k}" must be an object`);
  }
  return b;
}
const body = (schema) => (req, res, next) => {
  try { req.body = checkBody(req.body, schema); next(); } catch (e) { res.status(e.status || 400).json({ error: e.message }); }
};

const ID = /^[A-Za-z0-9-]{1,64}$/;
function paramGuard(req, res, next, value) {
  if (ID.test(String(value))) return next();
  return res.status(400).json({ error: 'Invalid identifier' });
}

// Redacts file-system paths from messages before they leave the server.
const publicMessage = (e) => String(e && e.message ? e.message : 'Request failed').replace(/(?:[A-Za-z]:)?(?:[\\/][\w.@+-]+){2,}/g, '[path]').slice(0, 400);

module.exports = { fail, text, PATTERNS, checkBody, body, paramGuard, publicMessage, ID };
