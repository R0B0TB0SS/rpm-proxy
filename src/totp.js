// Double authentification : codes TOTP (RFC 6238, 6 chiffres, 30 s, HMAC-SHA1 — compatible avec Google
// Authenticator, Aegis, 2FAS, Bitwarden…) et codes de secours à usage unique.
import crypto from 'node:crypto';

const ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of buf) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += ALPHA[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHA[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(s) {
  const clean = String(s).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const c of clean) {
    value = (value << 5) | ALPHA.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export const newSecret = () => base32Encode(crypto.randomBytes(20));

// Code à 6 chiffres pour un compteur donné (pas de 30 s)
export function codeAt(secret, counter) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1e6).padStart(6, '0');
}

export const counterNow = (t = Date.now()) => Math.floor(t / 30000);

// Vérifie un code (décalage d'horloge toléré : ±1 pas). Renvoie le compteur utilisé, ou null.
// Un code déjà utilisé (compteur ≤ lastCounter) est refusé : pas de rejeu.
export function verify(secret, code, lastCounter = -1, t = Date.now()) {
  const c = String(code || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(c)) return null;
  const now = counterNow(t);
  for (const k of [now, now - 1, now + 1]) {
    if (k <= lastCounter) continue;
    const expected = codeAt(secret, k);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(c))) return k;
  }
  return null;
}

export const otpauthUrl = (secret, account, issuer = 'RPM') =>
  `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;

// Codes de secours : 10 codes « xxxx-xxxx », stockés en empreinte SHA-256
const RC_ALPHA = 'abcdefghjkmnpqrstuvwxyz23456789';
export function newRecoveryCodes(n = 10) {
  return Array.from({ length: n }, () => {
    const b = crypto.randomBytes(8);
    const s = [...b].map((x) => RC_ALPHA[x % RC_ALPHA.length]).join('');
    return `${s.slice(0, 4)}-${s.slice(4)}`;
  });
}
export const hashRecovery = (c) => crypto.createHash('sha256').update(String(c).trim().toLowerCase().replace(/[^a-z0-9]/g, '')).digest('hex');
