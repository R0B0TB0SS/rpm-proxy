import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(crypto.scrypt);

export const randomId = (bytes = 24) => crypto.randomBytes(bytes).toString('base64url');

export async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString('base64')}$${hash.toString('base64')}`;
}

export async function verifyPassword(password, stored) {
  if (!stored || !stored.startsWith('scrypt$')) return false;
  const [, saltB64, hashB64] = stored.split('$');
  const expected = Buffer.from(hashB64, 'base64');
  const actual = await scrypt(password, Buffer.from(saltB64, 'base64'), expected.length, { N: 16384, r: 8, p: 1 });
  return crypto.timingSafeEqual(expected, actual);
}

// Jetons signés HMAC (sessions SSO des hôtes protégés, sans état côté serveur)
export function signToken(payload, secret) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  return `${body}.${sig}`;
}

export function verifyToken(token, secret) {
  if (typeof token !== 'string') return null;
  const dot = token.indexOf('.');
  if (dot < 1) return null;
  const body = token.slice(0, dot);
  const sig = Buffer.from(token.slice(dot + 1));
  const expected = Buffer.from(crypto.createHmac('sha256', secret).update(body).digest('base64url'));
  if (sig.length !== expected.length || !crypto.timingSafeEqual(sig, expected)) return null;
  try {
    return JSON.parse(Buffer.from(body, 'base64url').toString());
  } catch {
    return null;
  }
}

// ---------- Validation ----------
export class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.statusCode = 400;
  }
}

const DOMAIN_RE = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const HOST_RE = /^(([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|\d{1,3}(\.\d{1,3}){3}|\[[0-9a-f:.]+\])$/i;
const PATH_RE = /^\/[A-Za-z0-9._~\-\/%@+=:,]*$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+$/;

export function domainList(value, field = 'domaines') {
  const list = (Array.isArray(value) ? value : String(value || '').split(/[\s,]+/))
    .map((d) => String(d).trim().toLowerCase())
    .filter(Boolean);
  if (!list.length) throw new ValidationError(`Au moins un nom de domaine est requis (${field})`);
  for (const d of list) {
    if (d.length > 253 || !DOMAIN_RE.test(d)) throw new ValidationError(`Nom de domaine invalide : ${d}`);
  }
  return [...new Set(list)];
}

export function hostValue(value, field = 'hôte') {
  const v = String(value || '').trim();
  if (!HOST_RE.test(v)) throw new ValidationError(`${field} invalide : ${v || '(vide)'}`);
  return v;
}

export function port(value, field = 'port') {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1 || n > 65535) throw new ValidationError(`${field} invalide : ${value}`);
  return n;
}

export function scheme(value) {
  const v = String(value || 'http').toLowerCase();
  if (!['http', 'https'].includes(v)) throw new ValidationError(`Schéma invalide : ${value}`);
  return v;
}

export function urlPath(value, field = 'chemin') {
  const v = String(value || '').trim();
  if (!PATH_RE.test(v)) throw new ValidationError(`${field} invalide : ${v || '(vide)'}`);
  return v;
}

export function stringList(value) {
  return [...new Set((Array.isArray(value) ? value : String(value || '').split(/[\n,]+/))
    .map((s) => String(s).trim())
    .filter(Boolean))];
}

export function emailList(value) {
  const list = stringList(value).map((e) => e.toLowerCase());
  for (const e of list) if (!EMAIL_RE.test(e)) throw new ValidationError(`Adresse e-mail invalide : ${e}`);
  return list;
}

export function email(value) {
  const v = String(value || '').trim().toLowerCase();
  if (!EMAIL_RE.test(v)) throw new ValidationError(`Adresse e-mail invalide : ${v || '(vide)'}`);
  return v;
}

export const bool = (v) => v === true || v === 'true' || v === 1 || v === '1' || v === 'on';

export function rawConfig(value) {
  const v = String(value || '');
  if (v.length > 20000) throw new ValidationError('Configuration avancée trop longue');
  return v;
}

// Teste si un nom d'hôte correspond à un domaine (y compris joker *.exemple.fr)
export function domainMatches(pattern, host) {
  host = String(host || '').toLowerCase().replace(/:\d+$/, '');
  if (pattern === host) return true;
  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(1);
    return host.endsWith(suffix) && !host.slice(0, -suffix.length).includes('.');
  }
  return false;
}

export const escapeHtml = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// Clé de la ligne de commande « rpm-proxy host|stream|cert|link|export » (src/cli.js) : dérivée du secret
// de l'instance (secret.key, lisible par root et l'utilisateur rpm-proxy seulement)
export const cliKeyOf = (secret) => crypto.createHmac('sha256', String(secret)).update('rpm-proxy:cli').digest('hex');
