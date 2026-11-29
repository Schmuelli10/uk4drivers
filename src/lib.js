// Shared helpers: crypto, keys, responses

const enc = new TextEncoder();

export const now = () => Math.floor(Date.now() / 1000);

export function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toHex(await crypto.subtle.sign('HMAC', key, enc.encode(message)));
}

export async function sha256Hex(message) {
  return toHex(await crypto.subtle.digest('SHA-256', enc.encode(message)));
}

// Constant-time string compare
export function safeEqual(a, b) {
  a = String(a ?? ''); b = String(b ?? '');
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

// Licence keys: UK4-XXXXX-XXXXX-XXXXX-XXXXX (no 0/O/1/I/L/U to avoid misreading)
const KEY_ALPHABET = '23456789ABCDEFGHJKMNPQRSTVWXYZ';
export function newLicenceKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  let s = '';
  for (let i = 0; i < 20; i++) s += KEY_ALPHABET[bytes[i] % KEY_ALPHABET.length];
  return `UK4-${s.slice(0, 5)}-${s.slice(5, 10)}-${s.slice(10, 15)}-${s.slice(15, 20)}`;
}

export function normaliseKey(k) {
  const raw = String(k || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (!raw.startsWith('UK4') || raw.length !== 23) return null;
  const s = raw.slice(3);
  return `UK4-${s.slice(0, 5)}-${s.slice(5, 10)}-${s.slice(10, 15)}-${s.slice(15, 20)}`;
}

export function normaliseMac(m) {
  const raw = String(m || '').toUpperCase().replace(/[^0-9A-F]/g, '');
  return raw.length === 12 ? raw : null;
}

export function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extraHeaders },
  });
}

export function html(body, status = 200, extraHeaders = {}) {
  return new Response(body, {
    status,
    headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', ...extraHeaders },
  });
}

export function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

export async function logEvent(env, kind, detail) {
  try {
    await env.DB.prepare('INSERT INTO events (at, kind, detail) VALUES (?, ?, ?)')
      .bind(now(), kind, typeof detail === 'string' ? detail : JSON.stringify(detail)).run();
  } catch (_) { /* never fail a request because of logging */ }
}

export const fmtDate = (t) => (t ? new Date(t * 1000).toISOString().replace('T', ' ').slice(0, 16) : '—');
export const fmtGBP = (p) => '£' + (Number(p || 0) / 100).toFixed(2);

// Project codes: 8 characters shown as XXXX-XXXX (same unambiguous alphabet as licence keys)
export function newProjectCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  let s = '';
  for (let i = 0; i < 8; i++) s += KEY_ALPHABET[bytes[i] % KEY_ALPHABET.length];
  return `${s.slice(0, 4)}-${s.slice(4)}`;
}
export function normaliseProjectCode(c) {
  const raw = String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  return raw.length === 8 ? `${raw.slice(0, 4)}-${raw.slice(4)}` : null;
}
export async function ensureControllersTable(env) {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS controllers (
    mac TEXT PRIMARY KEY, project_code TEXT NOT NULL UNIQUE, controller_host TEXT, project_name TEXT,
    first_seen INTEGER NOT NULL, last_seen INTEGER)`).run();
}
