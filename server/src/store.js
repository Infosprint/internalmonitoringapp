'use strict';
// JSON-file storage. No database: everything lives in <project>/data/clients.json
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = path.resolve(__dirname, '..', '..');
const DATA_DIR = process.env.CLIENTS_DATA_DIR || path.join(ROOT, 'data');
const FILE = path.join(DATA_DIR, 'clients.json');

const { text } = require('./validate');

const PARTNER_TYPES = ['general', 'amc', 'billing'];

function ensure() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(FILE)) fs.writeFileSync(FILE, JSON.stringify({ clients: [] }, null, 2));
}

function readAll() {
  ensure();
  const parsed = JSON.parse(fs.readFileSync(FILE, 'utf8') || '{"clients":[]}');
  return Array.isArray(parsed.clients) ? parsed.clients : [];
}

function writeAll(clients) {
  ensure();
  const tmp = FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify({ clients }, null, 2));
  fs.renameSync(tmp, FILE); // atomic replace so a crash never leaves a half-written file
}

function normalize(input, existing) {
  const i = input && typeof input === 'object' ? input : {};
  const clientName = text(i.clientName, 'Client name', { max: 100, pattern: 'clientName' });
  const accountId = text(i.accountId, 'AWS account ID', { min: 12, max: 12, pattern: 'accountId' });
  let role = text(i.roleArn, 'IAM role', { max: 600 });
  // AWS STS only accepts these characters in an External ID (2-1224 chars); blank means none
  const externalId = i.externalId === undefined || i.externalId === null || i.externalId === '' ? '' : text(i.externalId, 'External ID', { min: 2, max: 1224, pattern: 'externalId' });

  if (!role.startsWith('arn:')) {
    text(role, 'IAM role name', { max: 512, pattern: 'roleName' });
    role = `arn:aws:iam::${accountId}:role/${role.replace(/^\//, '')}`;
  }
  text(role, 'IAM role', { max: 700, pattern: 'roleArn' });
  const m = role.match(/^arn:aws[a-z-]*:iam::(\d{12}):role\/.+$/);
  if (!m) throw new Error('IAM role must be a role name or a full role ARN');
  if (m[1] !== accountId) throw new Error(`Role ARN belongs to account ${m[1]}, but account ID is ${accountId}`);

  const now = new Date().toISOString();
  return {
    id: existing?.id || crypto.randomUUID(),
    clientName,
    accountId,
    roleArn: role,
    externalId,
    createdAt: existing?.createdAt || now,
    updatedAt: now,
    lastScan: existing?.lastScan || null,
    partnerType: PARTNER_TYPES.includes(existing?.partnerType) ? existing.partnerType : 'general',
  };
}

// What leaves the server: the External ID is a shared secret, so only admins ever receive it.
const view = (c, isAdmin) => { if (!c) return c; const { externalId, ...rest } = c; return isAdmin ? { ...rest, externalId } : { ...rest, hasExternalId: Boolean(externalId) }; };

const store = {
  view,
  list: () => readAll(),
  get: (id) => readAll().find((c) => c.id === id) || null,
  create(input) {
    const clients = readAll();
    const c = normalize(input);
    if (clients.some((x) => x.accountId === c.accountId)) {
      throw new Error(`Account ${c.accountId} is already registered`);
    }
    clients.push(c);
    writeAll(clients);
    return c;
  },
  update(id, input) {
    const clients = readAll();
    const i = clients.findIndex((c) => c.id === id);
    if (i < 0) throw Object.assign(new Error('Client not found'), { status: 404 });
    const c = normalize(input, clients[i]);
    if (clients.some((x) => x.id !== id && x.accountId === c.accountId)) {
      throw new Error(`Account ${c.accountId} is already registered`);
    }
    clients[i] = c;
    writeAll(clients);
    return c;
  },
  remove(id) {
    const clients = readAll();
    const next = clients.filter((c) => c.id !== id);
    if (next.length === clients.length) throw Object.assign(new Error('Client not found'), { status: 404 });
    writeAll(next);
  },
  setPartnerType(id, partnerType) {
    if (typeof partnerType !== 'string' || !PARTNER_TYPES.includes(partnerType)) throw new Error('Partner type must be general, amc or billing');
    const clients = readAll();
    const c = clients.find((x) => x.id === id);
    if (!c) throw Object.assign(new Error('Client not found'), { status: 404 });
    c.partnerType = partnerType;
    c.updatedAt = new Date().toISOString();
    writeAll(clients);
    return c;
  },
  setLastScan(id, lastScan) {
    const clients = readAll();
    const c = clients.find((x) => x.id === id);
    if (!c) return;
    c.lastScan = lastScan;
    writeAll(clients);
  },
  PARTNER_TYPES,
  paths: { ROOT, DATA_DIR, FILE, REPORTS_DIR: path.join(ROOT, 'reports') },
};

module.exports = store;
