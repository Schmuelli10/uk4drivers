// Dealer subscription: accounts, Stripe subscriptions, customer projects and licence cover.
//
// A dealer pays monthly or annually. While subscribed they can add any number of customer
// projects (by the Project Code shown in the Licence Manager). Every uk4drivers driver on a
// dealer project is licensed. Projects stay licensed for good after the subscription ends,
// for every driver released before it ended (the user's decision, 1 Dec 2026).
import { html, now, toHex, sha256Hex, safeEqual, esc, logEvent, normaliseProjectCode, ensureControllersTable } from './lib.js';
import { stripe } from './stripe.js';

const COOKIE = 'uk4_dealer';
const SESSION_DAYS = 30;
const GRACE = 3 * 86400;            // Stripe retries a failed renewal for a few days
const PBKDF2_ITER = 100000;         // the Workers maximum
const enc = new TextEncoder();

export const planPrice = (env, plan) => Number(plan === 'annual' ? env.DEALER_ANNUAL_PENCE || 25000 : env.DEALER_MONTHLY_PENCE || 2500);
const gbp = (p) => '£' + (p % 100 ? (p / 100).toFixed(2) : String(p / 100));
const ukDate = (t) => (t ? new Date(t * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'Europe/London' }) : '—');
const clip = (s, n) => String(s ?? '').trim().slice(0, n);

// ---------------------------------------------------------------------------
// Tables (created on first use, like the controllers and messages tables)
// ---------------------------------------------------------------------------
let tablesReady = false;
export async function ensureDealerTables(env) {
  if (tablesReady) return;
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS dealers (
      id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, name TEXT, company TEXT, phone TEXT,
      pass TEXT NOT NULL, created_at INTEGER NOT NULL, last_login_at INTEGER,
      stripe_customer_id TEXT, stripe_subscription_id TEXT, plan TEXT, sub_status TEXT NOT NULL DEFAULT 'none',
      paid_through INTEGER NOT NULL DEFAULT 0, cancel_at_period_end INTEGER NOT NULL DEFAULT 0,
      comp_until INTEGER NOT NULL DEFAULT 0, blocked INTEGER NOT NULL DEFAULT 0, notes TEXT)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS dealer_sessions (
      token_hash TEXT PRIMARY KEY, dealer_id INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS dealer_resets (
      token_hash TEXT PRIMARY KEY, dealer_id INTEGER NOT NULL, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS dealer_projects (
      id INTEGER PRIMARY KEY AUTOINCREMENT, dealer_id INTEGER NOT NULL, project_code TEXT NOT NULL,
      customer_name TEXT, customer_email TEXT, customer_phone TEXT, site_address TEXT, notes TEXT,
      added_at INTEGER NOT NULL, removed_at INTEGER)`),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_dealer_projects_code ON dealer_projects(project_code)'),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_dealer_projects_dealer ON dealer_projects(dealer_id)'),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS dealer_verify (
      dealer_id INTEGER PRIMARY KEY, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, sent_at INTEGER NOT NULL)`),
  ]);
  // Email verification (added 1 Dec 2026). Accounts made before then count as verified.
  try {
    await env.DB.prepare('ALTER TABLE dealers ADD COLUMN email_verified_at INTEGER').run();
    await env.DB.prepare('UPDATE dealers SET email_verified_at = created_at WHERE email_verified_at IS NULL').run();
  } catch (e) { if (!/duplicate column/i.test(String(e?.message || e))) throw e; }
  tablesReady = true;
}

// Can this dealer add projects right now (paid up, or given free access by admin)?
export function dealerActive(d, t = now()) {
  if (!d || d.blocked) return false;
  return t < (d.paid_through || 0) + GRACE || t < (d.comp_until || 0);
}
const coverUntil = (d) => Math.max(d.paid_through || 0, d.comp_until || 0);

// Used by the licence check: which products does a dealer subscription license on this controller?
// Returns null when no dealer project covers it, else a function product -> boolean.
export async function dealerCover(env, mac, t = now()) {
  await ensureDealerTables(env);
  const d = await env.DB.prepare(`SELECT d.* FROM controllers c
      JOIN dealer_projects dp ON dp.project_code = c.project_code AND dp.removed_at IS NULL
      JOIN dealers d ON d.id = dp.dealer_id
    WHERE c.mac = ? AND d.blocked = 0 ORDER BY d.paid_through DESC LIMIT 1`).bind(mac).first();
  if (!d) return null;
  if (dealerActive(d, t)) return () => true;
  const until = coverUntil(d);
  return (product) => (product?.created_at || Infinity) <= until;
}

// ---------------------------------------------------------------------------
// Passwords and sessions
// ---------------------------------------------------------------------------
const fromHex = (h) => new Uint8Array(h.match(/../g).map((b) => parseInt(b, 16)));
async function pbkdf2(password, salt, iter) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return toHex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, key, 256));
}
export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `pbkdf2$${PBKDF2_ITER}$${toHex(salt)}$${await pbkdf2(password, salt, PBKDF2_ITER)}`;
}
async function checkPassword(password, stored) {
  const [kind, iter, salt, hash] = String(stored || '').split('$');
  if (kind !== 'pbkdf2' || !salt || !hash) return false;
  return safeEqual(await pbkdf2(password, fromHex(salt), Number(iter)), hash);
}
const randomToken = () => toHex(crypto.getRandomValues(new Uint8Array(32)));

// ---------------------------------------------------------------------------
// Email verification: a 6-digit code, valid 30 minutes, 5 tries per code
// ---------------------------------------------------------------------------
const CODE_MINUTES = 30;
const CODE_TRIES = 5;
const codeHash = (dealerId, code) => sha256Hex(`verify|${dealerId}|${code}`);
function newCode() {
  const n = crypto.getRandomValues(new Uint32Array(1))[0] % 1000000;
  return String(n).padStart(6, '0');
}
async function sendVerifyCode(env, d) {
  const code = newCode();
  const t = now();
  await env.DB.prepare(`INSERT INTO dealer_verify (dealer_id, code_hash, expires_at, attempts, sent_at) VALUES (?, ?, ?, 0, ?)
    ON CONFLICT(dealer_id) DO UPDATE SET code_hash = excluded.code_hash, expires_at = excluded.expires_at, attempts = 0, sent_at = excluded.sent_at`)
    .bind(d.id, await codeHash(d.id, code), t + CODE_MINUTES * 60, t).run();
  await note(env, 'dealer_verify_send', String(d.id));
  try {
    const sent = await sendEmail(env, d.email, `${code} is your uk4drivers verification code`,
      `<p>Hi ${esc((d.name || '').split(' ')[0])},</p><p>Enter this code to finish setting up your uk4drivers dealer account:</p>
      <p style="font-size:30px;font-weight:700;letter-spacing:6px;margin:18px 0">${code}</p>
      <p>It works for ${CODE_MINUTES} minutes. If you didn't create an account, you can ignore this email.</p><p>uk4drivers</p>`);
    if (!sent) await logEvent(env, 'email_not_configured', 'dealer verification code');
    return sent;
  } catch (e) {
    await logEvent(env, 'email_failed', String(e));
    return false;
  }
}

function cookieValue(request) {
  const c = (request.headers.get('cookie') || '').split(';').map((s) => s.trim()).find((s) => s.startsWith(COOKIE + '='));
  return c ? c.slice(COOKIE.length + 1) : '';
}
async function currentDealer(request, env) {
  const tok = cookieValue(request);
  if (!/^[0-9a-f]{64}$/.test(tok)) return null;
  return env.DB.prepare(`SELECT d.* FROM dealer_sessions s JOIN dealers d ON d.id = s.dealer_id
    WHERE s.token_hash = ? AND s.expires_at > ?`).bind(await sha256Hex(tok), now()).first();
}
async function startSession(env, dealerId) {
  const tok = randomToken();
  const t = now();
  await env.DB.prepare('INSERT INTO dealer_sessions (token_hash, dealer_id, created_at, expires_at) VALUES (?, ?, ?, ?)')
    .bind(await sha256Hex(tok), dealerId, t, t + SESSION_DAYS * 86400).run();
  await env.DB.prepare('UPDATE dealers SET last_login_at = ? WHERE id = ?').bind(t, dealerId).run();
  return `${COOKIE}=${tok}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`;
}
const clearCookie = `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;

// Simple rate limits using the events table (detail = hashed IP)
async function ipKey(request) { return (await sha256Hex('ip|' + (request.headers.get('cf-connecting-ip') || ''))).slice(0, 16); }
async function tooMany(env, kind, key, max, seconds) {
  const r = await env.DB.prepare('SELECT COUNT(*) AS n FROM events WHERE kind = ? AND detail = ? AND at > ?').bind(kind, key, now() - seconds).first();
  return (r?.n || 0) >= max;
}
const note = (env, kind, key) => env.DB.prepare('INSERT INTO events (at, kind, detail) VALUES (?, ?, ?)').bind(now(), kind, key).run();

// ---------------------------------------------------------------------------
// Page layout (matches the static site)
// ---------------------------------------------------------------------------
const redirect = (to, headers = {}) => new Response(null, { status: 303, headers: { location: to, ...headers } });

function layout(title, body, { signedIn = false, status = 200, headers = {} } = {}) {
  return html(`<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} – uk4drivers</title>
<meta name="robots" content="noindex">
<meta name="theme-color" content="#edefee">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/style.css">
<style>
/* account area: a quieter, denser layout than the marketing pages */
.acct h1{max-width:none}
.acct .msg{background:var(--paper);border:1px solid var(--line);border-left:5px solid var(--earth-g);border-radius:6px;padding:13px 18px;margin:0 0 24px;font-size:16px}
.acct .msg.err{border-left-color:var(--red)}
.acct .muted{color:var(--muted)}
.acct .mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:15px;letter-spacing:.02em}
.acct .panel{background:var(--paper);border:1px solid var(--line);border-radius:10px;padding:26px 28px}
.acct .btn.sm{padding:10px 16px;font-size:15px}
.acct .btn.danger{background:transparent;color:var(--red);border-color:var(--red)}
.acct .btn.danger:hover{background:var(--red);color:#fff}
.acct .linkbtn{background:none;border:0;padding:0;font:inherit;color:var(--neutral);text-decoration:underline;text-underline-offset:3px;cursor:pointer}
.acct .form{display:grid;gap:18px;align-content:start}
.acct .form .row2{display:grid;grid-template-columns:1fr 1fr;gap:18px}
@media(max-width:640px){.acct .form .row2{grid-template-columns:1fr}}
.acct label{font-size:15px}
.acct label .opt{font-weight:400;color:var(--muted)}
.acct input,.acct textarea{font-size:16px;padding:10px 12px}
.acct .actions{display:flex;flex-wrap:wrap;gap:12px;align-items:center}
.acct .hp{position:absolute;left:-9999px}
/* account header */
.acct-head{background:var(--paper);border-bottom:1px solid var(--line)}
.acct-id{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px 24px;padding:34px 0 22px}
.acct-id h1{font-size:40px;line-height:1.05}
.acct-id p{margin:6px 0 0;color:var(--muted);font-size:16px}
.state{display:inline-flex;align-items:center;gap:8px;font-size:15px;font-weight:600;padding:6px 14px;border-radius:30px;background:#e6e9e7;color:var(--ink)}
.state::before{content:"";width:9px;height:9px;border-radius:50%;background:var(--muted)}
.state.on{background:#e1efe3;color:#1f5f2a}.state.on::before{background:var(--earth-g)}
.state.warn{background:#f6e7e5;color:#86271f}.state.warn::before{background:var(--red)}
.acct-tabs{display:flex;gap:28px;align-items:flex-end}
.acct-tabs a,.acct-tabs button{font:500 16px/1 var(--body);color:var(--muted);text-decoration:none;padding:12px 0 14px;border:0;border-bottom:3px solid transparent;background:none;cursor:pointer}
.acct-tabs a:hover,.acct-tabs button:hover{color:var(--ink)}
.acct-tabs a[aria-current]{color:var(--ink);border-bottom-color:var(--live)}
.acct-tabs form{margin-left:auto}
.acct-body{padding:36px 0 88px}
.acct .acct-sec{padding:0}
.acct-sec+.acct-sec{margin-top:48px}
.sec-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:12px 24px;margin-bottom:18px}
.sec-head h2{font-size:30px;margin:0}
.sec-head p{margin:6px 0 0;color:var(--muted);font-size:16px}
/* subscription summary */
.acct .summary{display:grid;grid-template-columns:repeat(3,1fr) auto;gap:0;padding:0;overflow:hidden}
.summary .stat{padding:22px 26px;border-right:1px solid var(--line)}
.summary .stat span{display:block}
.summary .k{font-size:14px;color:var(--muted)}
.summary .v{font-family:var(--display);font-weight:600;font-size:26px;line-height:1.2;margin-top:4px}
.summary .s{font-size:14px;color:var(--muted);margin-top:2px}
.summary .go{padding:22px 26px;display:flex;flex-direction:column;justify-content:center;gap:6px}
.summary .go .note{margin:0;font-size:13px}
@media(max-width:860px){.acct .summary{grid-template-columns:1fr 1fr}.summary .stat{border-bottom:1px solid var(--line)}.summary .go{grid-column:1/-1}}
@media(max-width:520px){.acct .summary{grid-template-columns:1fr}.summary .stat{border-right:0}}
/* plans */
.plans{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:20px;max-width:820px}
@media(max-width:700px){.plans{grid-template-columns:1fr}}
.plan{display:flex;flex-direction:column}
.plan h3{font-size:24px}
.plan .price{font-family:var(--display);font-weight:700;font-size:44px;line-height:1;margin:14px 0 4px}
.plan .price span{font-family:var(--body);font-weight:400;font-size:17px;color:var(--muted)}
.plan p{font-size:16px;color:var(--muted)}
.plan form{margin-top:auto}
.plan.best{border:2px solid var(--live)}
.plan .save{display:inline-block;font-size:14px;font-weight:600;color:var(--live);margin:0 0 10px}
/* add project */
.addproj{border:0!important;padding:0!important;margin:0 0 20px}
.addproj>summary{display:inline-flex;font:600 15px/1 var(--body);background:var(--live);color:#fff;border-radius:6px;padding:12px 18px}
.addproj>summary::after{content:none!important}
.addproj>summary:hover{background:var(--live-dk)}
.addproj[open]>summary{background:transparent;color:var(--ink);border:2px solid var(--line);padding:10px 16px}
.addproj .panel{margin-top:14px}
.addproj .note{margin:0;font-size:15px}
/* tables */
.tbl{width:100%;border-collapse:collapse;font-size:16px}
.tblwrap{background:var(--paper);border:1px solid var(--line);border-radius:10px;overflow-x:auto}
.tbl th{text-align:left;font-size:14px;font-weight:600;color:var(--muted);padding:13px 18px;border-bottom:1px solid var(--line);white-space:nowrap}
.tbl td{padding:15px 18px;border-bottom:1px solid var(--line);vertical-align:top}
.tbl tr:last-child td{border-bottom:0}
.tbl td .sub{display:block;font-size:14px;color:var(--muted);margin-top:2px}
.tbl a.name{font-weight:600;color:var(--ink);text-decoration:none}
.tbl a.name:hover{color:var(--live);text-decoration:underline}
.tbl .go{text-align:right;white-space:nowrap}
.code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px;background:#e6e9e7;border-radius:4px;padding:3px 7px;white-space:nowrap}
@media(max-width:720px){.tbl thead{display:none}.tbl,.tbl tbody,.tbl tr,.tbl td{display:block;width:100%}
.tbl tr{padding:14px 18px;border-bottom:1px solid var(--line)}.tbl tr:last-child{border-bottom:0}
.tbl td{border:0!important;padding:5px 0}.tbl td[data-label]::before{content:attr(data-label);display:block;font-size:13px;color:var(--muted);margin-bottom:2px}
.tbl .go{text-align:left;padding-top:8px}}
.chips{display:flex;flex-wrap:wrap;gap:6px}
.chips span{font-size:13px;background:#e6e9e7;border-radius:20px;padding:3px 10px;white-space:nowrap}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--earth-g);margin-right:7px;vertical-align:1px}
.dot.off{background:#b4bbb8}
.empty{text-align:center;padding:40px 28px}
.empty h3{font-size:22px;margin-bottom:8px}.empty p{color:var(--muted);max-width:48ch;margin:0 auto 18px;font-size:16px}
/* settings rows */
.set-row{display:grid;grid-template-columns:280px minmax(0,1fr);gap:32px;padding:30px 0;border-top:1px solid var(--line);max-width:980px}
.set-row:first-of-type{border-top:0;padding-top:0}
.set-row h2{font-size:24px;margin:0 0 6px}
.set-row .info p{color:var(--muted);font-size:15px;margin:0}
.set-row .panel{max-width:620px}
@media(max-width:820px){.set-row{grid-template-columns:1fr;gap:14px}}
/* project page */
.crumbs{font-size:15px;margin:0 0 14px;color:var(--muted)}.crumbs a{color:var(--muted)}
.proj-head{display:flex;flex-wrap:wrap;align-items:baseline;gap:8px 16px;margin-bottom:26px}
.proj-head h2{font-size:34px;margin:0}
.two{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(0,1fr);gap:24px;align-items:start}
@media(max-width:860px){.two{grid-template-columns:1fr}}
.side{display:grid;gap:20px}
.side h3{font-size:20px;margin:0 0 12px}
.facts{display:grid;grid-template-columns:auto 1fr;gap:8px 18px;font-size:15px;margin:0}
.facts dt{color:var(--muted)}.facts dd{margin:0}
/* sign in, sign up, verify */
.auth{padding:56px 0 96px}
.auth-box{max-width:480px;margin:0 auto}
.auth-box.wide{max-width:980px}
.auth h1{font-size:40px;margin:0 0 8px}
.auth .lead{font-size:17px;margin:0 0 24px;color:var(--muted);max-width:none}
.auth-grid{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(0,1fr);gap:28px;align-items:start}
@media(max-width:820px){.auth-grid{grid-template-columns:1fr}}
.auth .after{text-align:center;font-size:15px;color:var(--muted);margin:18px 0 0}
.perks h3{font-size:22px;margin:0 0 14px}
.perks ul{list-style:none;margin:0 0 18px;padding:0;display:grid;gap:10px;font-size:16px}
.perks li{padding-left:26px;position:relative}
.perks li::before{content:"";position:absolute;left:2px;top:7px;width:12px;height:7px;border-left:2.5px solid var(--earth-g);border-bottom:2.5px solid var(--earth-g);transform:rotate(-45deg)}
.perks .price{font-family:var(--display);font-weight:600;font-size:20px;margin:0 0 14px}
.codein{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:28px!important;letter-spacing:10px;text-align:center;padding:12px!important}
.more{border:0!important;padding:0!important;margin-top:4px}
.more>summary{font-size:15px;font-weight:500;color:var(--neutral)}
.more>summary::after{content:none!important}
.more .form{margin-top:12px}
.verify-foot{display:flex;flex-wrap:wrap;justify-content:space-between;gap:10px;align-items:center;border-top:1px solid var(--line);margin-top:22px;padding-top:18px;font-size:15px}
</style>
</head>
<body class="acct">
<a class="skip" href="#main">Skip to content</a>
<header class="top"><div class="wrap"><a class="logo" href="/" aria-label="uk4drivers home">uk<b>4</b>drivers</a><nav aria-label="Main"><a href="/#drivers">Drivers</a><a href="/dealers.html">Dealers</a><a href="/how-it-works.html">How it works</a><a href="/contact.html">Contact</a><a href="/account" aria-current=page>${signedIn ? 'Account' : 'Sign in'}</a></nav></div></header>
<main id="main">
${body}
</main>
<footer><div class="wrap">
<div class="f-brand"><a class="logo" href="/">uk<b>4</b>drivers</a><p>Control4 drivers for the systems in UK homes.</p></div>
<nav class="f-links" aria-label="Footer"><a href="/#drivers">Drivers</a><a href="/dealers.html">Dealers</a><a href="/how-it-works.html">How it works</a><a href="/contact.html">Contact</a><a href="/terms.html">Terms</a><a href="/privacy.html">Privacy</a></nav>
<p class="f-small">Prices are final: we're not VAT registered, so no VAT is added. Control4 is a trademark of Snap One, LLC. Other product names are trademarks of their respective owners. uk4drivers is independent and isn't affiliated with or endorsed by any of them.</p>
</div></footer>
</body>
</html>`, status, headers);
}

const box = (kind, text) => (text ? `<div class="msg ${kind}" role="status">${text}</div>` : '');
const opt = '<span class="opt">(optional)</span>';

// Centred page for sign in, sign up, password reset and verification
function authPage(title, lead, formHtml, aside = '') {
  return `<div class="auth"><div class="wrap"><div class="auth-box${aside ? ' wide' : ''}">
<h1>${esc(title)}</h1>${lead ? `<p class="lead">${lead}</p>` : ''}
${aside ? `<div class="auth-grid"><div>${formHtml}</div><aside>${aside}</aside></div>` : formHtml}
</div></div></div>`;
}
const planAside = (env) => `<div class="panel perks"><h3>Dealer subscription</h3>
<p class="price">${gbp(planPrice(env, 'monthly'))} a month <span class="muted" style="font-weight:400;font-family:var(--body);font-size:16px">or ${gbp(planPrice(env, 'annual'))} a year</span></p>
<ul><li>Every uk4drivers driver, for every customer</li><li>Add as many projects as you like</li><li>New drivers included as they're released</li><li>Projects you add stay licensed if you cancel</li></ul>
<a href="/dealers.html">How the dealer subscription works</a></div>`;

// Header and tabs shown on every signed-in page
function stateOf(d) {
  if (d.sub_status === 'past_due') return '<span class="state warn">Payment overdue</span>';
  if (dealerActive(d)) {
    if (['active', 'trialing', 'past_due'].includes(d.sub_status)) return d.cancel_at_period_end ? `<span class="state">Ends ${ukDate(d.paid_through)}</span>` : '<span class="state on">Subscription active</span>';
    return '<span class="state on">Free dealer access</span>';
  }
  return coverUntil(d) ? '<span class="state">Subscription ended</span>' : '<span class="state">Not subscribed</span>';
}
function shell(d, tab, title, body, { status = 200 } = {}) {
  return layout(title, `<div class="acct-head"><div class="wrap">
  <div class="acct-id"><div><h1>${esc(d.company || 'Your account')}</h1><p>${esc(d.name || '')}${d.name ? ' · ' : ''}${esc(d.email)}</p></div>${stateOf(d)}</div>
  <nav class="acct-tabs" aria-label="Account"><a href="/account"${tab === 'dash' ? ' aria-current="page"' : ''}>Dashboard</a><a href="/account/details"${tab === 'details' ? ' aria-current="page"' : ''}>Account details</a>
  <form method="post" action="/account/logout"><button>Sign out</button></form></nav>
</div></div>
<div class="acct-body"><div class="wrap">${body}</div></div>`, { signedIn: true, status });
}
function ago(t) {
  if (!t) return '';
  const s = now() - t;
  if (s < 120) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} minutes ago`;
  if (s < 86400) { const h = Math.round(s / 3600); return `${h} hour${h === 1 ? '' : 's'} ago`; }
  const dd = Math.round(s / 86400);
  return dd < 14 ? `${dd} day${dd === 1 ? '' : 's'} ago` : ukDate(t);
}

function signupForm(env, v = {}, err = '') {
  return authPage('Create a dealer account', 'One account for your company. Verify your email, choose a plan, then add your customers\' projects.',
    `${box('err', err)}<form class="panel form" method="post" action="/account/signup">
  <div class="row2"><label>Your name<input name="name" required maxlength="100" autocomplete="name" value="${esc(v.name)}"></label>
  <label>Company<input name="company" required maxlength="120" autocomplete="organization" value="${esc(v.company)}"></label></div>
  <div class="row2"><label>Work email<input name="email" type="email" required maxlength="200" autocomplete="email" value="${esc(v.email)}"></label>
  <label><span>Phone ${opt}</span><input name="phone" maxlength="40" autocomplete="tel" value="${esc(v.phone)}"></label></div>
  <label><span>Password <span class="opt">(at least 10 characters)</span></span><input name="password" type="password" required minlength="10" maxlength="200" autocomplete="new-password"></label>
  <label style="display:flex;gap:10px;align-items:flex-start;font-weight:400"><input type="checkbox" name="terms" value="1" required style="width:auto;margin-top:5px"> <span>I agree to the <a href="/terms.html">terms</a>, including the dealer subscription terms, and the <a href="/privacy.html">privacy notice</a>.</span></label>
  <label class="hp" aria-hidden="true">Leave this empty<input name="website" tabindex="-1" autocomplete="off"></label>
  <div class="actions"><button class="btn">Create account</button><span class="muted" style="font-size:15px">We'll email you a code to confirm your address.</span></div>
</form><p class="after">Already have an account? <a href="/account/login">Sign in</a></p>`, planAside(env));
}

function loginForm(env, email = '', err = '', ok = '') {
  return authPage('Dealer sign in', 'Manage your subscription and your customers\' projects.', `${box('err', err)}${box('ok', ok)}<form class="panel form" method="post" action="/account/login">
  <label>Email<input name="email" type="email" required maxlength="200" autocomplete="email" value="${esc(email)}" autofocus></label>
  <label><span style="display:flex;justify-content:space-between">Password <a href="/account/forgot" style="font-weight:400">Forgotten it?</a></span><input name="password" type="password" required maxlength="200" autocomplete="current-password"></label>
  <div><button class="btn" style="width:100%">Sign in</button></div>
</form><p class="after">New here? <a href="/account/signup">Create a dealer account</a></p>`);
}

// ---------------------------------------------------------------------------
// Router for /account/*
// ---------------------------------------------------------------------------
export async function handleAccount(request, env) {
  await ensureDealerTables(env);
  await ensureControllersTable(env);
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/$/, '') || '/account';
  const method = request.method;
  if (method === 'POST') {
    const origin = request.headers.get('origin');
    if (origin && origin !== url.origin) return html('Forbidden', 403);
  }
  const form = method === 'POST' ? await request.formData().catch(() => null) : null;
  const f = (k, n = 200) => clip(form?.get(k), n);
  const DB = env.DB;

  // ----- sign up -----
  if (path === '/account/signup') {
    if (method === 'GET') return layout('Create a dealer account', signupForm(env));
    const v = { name: f('name', 100), company: f('company', 120), email: f('email').toLowerCase(), phone: f('phone', 40) };
    if (f('website')) return redirect('/account/login');
    const ip = await ipKey(request);
    if (await tooMany(env, 'dealer_signup', ip, 5, 3600)) return layout('Create a dealer account', signupForm(env, v, 'Too many sign-ups from here. Please try again later.'), { status: 429 });
    const pw = String(form?.get('password') || '');
    let err = '';
    if (!v.name || !v.company) err = 'Please enter your name and company.';
    else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v.email)) err = "That email address doesn't look right.";
    else if (pw.length < 10) err = 'Please choose a password of at least 10 characters.';
    else if (!form?.get('terms')) err = 'Please agree to the terms to continue.';
    if (err) return layout('Create a dealer account', signupForm(env, v, err), { status: 400 });
    await note(env, 'dealer_signup', ip);
    let exists = await DB.prepare('SELECT id, email_verified_at, created_at, stripe_customer_id FROM dealers WHERE email = ?').bind(v.email).first();
    if (exists && !exists.email_verified_at && !exists.stripe_customer_id && exists.created_at < now() - 86400) {
      // never verified and over a day old: someone else (or a typo) took this email; let the real owner sign up
      await DB.batch([DB.prepare('DELETE FROM dealer_sessions WHERE dealer_id = ?').bind(exists.id), DB.prepare('DELETE FROM dealer_verify WHERE dealer_id = ?').bind(exists.id),
        DB.prepare('DELETE FROM dealer_projects WHERE dealer_id = ?').bind(exists.id), DB.prepare('DELETE FROM dealers WHERE id = ?').bind(exists.id)]);
      await logEvent(env, 'dealer_unverified_removed', { id: exists.id, email: v.email });
      exists = null;
    }
    if (exists) return layout('Create a dealer account', signupForm(env, v, 'There\'s already an account with that email. <a href="/account/login">Sign in</a> or <a href="/account/forgot">reset your password</a>.'), { status: 400 });
    const r = await DB.prepare('INSERT INTO dealers (email, name, company, phone, pass, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(v.email, v.name, v.company, v.phone || null, await hashPassword(pw), now()).run();
    const id = r.meta?.last_row_id || (await DB.prepare('SELECT id FROM dealers WHERE email = ?').bind(v.email).first()).id;
    await logEvent(env, 'dealer_signup_ok', { id, email: v.email, company: v.company });
    await sendVerifyCode(env, { id, email: v.email, name: v.name });
    return redirect('/account/verify', { 'set-cookie': await startSession(env, id) });
  }

  // ----- sign in / out -----
  if (path === '/account/login') {
    if (method === 'GET') return layout('Dealer sign in', loginForm(env, '', '', url.searchParams.get('reset') ? 'Your password has been changed. Please sign in.' : ''));
    const email = f('email').toLowerCase();
    const ip = await ipKey(request);
    if (await tooMany(env, 'dealer_login_fail', ip, 10, 900)) return layout('Dealer sign in', loginForm(env, email, 'Too many attempts. Please wait 15 minutes and try again.'), { status: 429 });
    const d = await DB.prepare('SELECT * FROM dealers WHERE email = ?').bind(email).first();
    const ok = d ? await checkPassword(String(form?.get('password') || ''), d.pass) : (await hashPassword('x'), false);
    if (!ok) {
      await note(env, 'dealer_login_fail', ip);
      return layout('Dealer sign in', loginForm(env, email, "That email and password don't match."), { status: 400 });
    }
    return redirect('/account', { 'set-cookie': await startSession(env, d.id) });
  }
  if (path === '/account/logout') {
    const tok = cookieValue(request);
    if (/^[0-9a-f]{64}$/.test(tok)) await DB.prepare('DELETE FROM dealer_sessions WHERE token_hash = ?').bind(await sha256Hex(tok)).run();
    return redirect('/account/login', { 'set-cookie': clearCookie });
  }

  // ----- forgotten password -----
  if (path === '/account/forgot') {
    const page = (msg = '', kind = 'ok') => layout('Reset your password', authPage('Reset your password', 'Enter your account email and we\'ll send you a link to choose a new password.',
      `${box(kind, msg)}<form class="panel form" method="post" action="/account/forgot"><label>Email<input name="email" type="email" required maxlength="200" autocomplete="email"></label><div><button class="btn" style="width:100%">Send reset link</button></div></form>
      <p class="after"><a href="/account/login">Back to sign in</a></p>`));
    if (method === 'GET') return page();
    const ip = await ipKey(request);
    if (await tooMany(env, 'dealer_forgot', ip, 5, 3600)) return page('Too many requests. Please try again later.', 'err');
    await note(env, 'dealer_forgot', ip);
    const d = await DB.prepare('SELECT * FROM dealers WHERE email = ?').bind(f('email').toLowerCase()).first();
    if (d) {
      const tok = randomToken();
      await DB.prepare('INSERT INTO dealer_resets (token_hash, dealer_id, expires_at) VALUES (?, ?, ?)').bind(await sha256Hex(tok), d.id, now() + 3600).run();
      const link = `${env.SITE_URL.replace(/\/$/, '')}/account/reset?token=${tok}`;
      await sendEmail(env, d.email, 'Reset your uk4drivers password',
        `<p>Hi ${esc((d.name || '').split(' ')[0])},</p><p>Use this link to choose a new password for your uk4drivers dealer account. It works once, for the next hour:</p>
        <p><a href="${esc(link)}">${esc(link)}</a></p><p>If you didn't ask for this, you can ignore this email.</p><p>uk4drivers</p>`).catch((e) => logEvent(env, 'email_failed', String(e)));
    }
    return page('If there\'s an account with that email, we\'ve sent it a reset link. It works for one hour.');
  }
  if (path === '/account/reset') {
    const tok = method === 'POST' ? f('token', 80) : String(url.searchParams.get('token') || '');
    const row = /^[0-9a-f]{64}$/.test(tok) ? await DB.prepare('SELECT * FROM dealer_resets WHERE token_hash = ? AND used = 0 AND expires_at > ?').bind(await sha256Hex(tok), now()).first() : null;
    const page = (err = '') => layout('Choose a new password', authPage('Choose a new password', '', row ? `${box('err', err)}<form class="panel form" method="post" action="/account/reset">
      <input type="hidden" name="token" value="${esc(tok)}"><label><span>New password <span class="opt">(at least 10 characters)</span></span><input name="password" type="password" required minlength="10" maxlength="200" autocomplete="new-password" autofocus></label>
      <div><button class="btn" style="width:100%">Save password</button></div></form>` : `${box('err', 'That reset link has expired or has already been used.')}<p><a class="btn ghost" href="/account/forgot">Send a new link</a></p>`));
    if (method === 'GET' || !row) return page();
    const pw = String(form?.get('password') || '');
    if (pw.length < 10) return page('Please choose a password of at least 10 characters.');
    await DB.batch([
      DB.prepare('UPDATE dealers SET pass = ?, email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?').bind(await hashPassword(pw), now(), row.dealer_id),
      DB.prepare('UPDATE dealer_resets SET used = 1 WHERE dealer_id = ?').bind(row.dealer_id),
      DB.prepare('DELETE FROM dealer_sessions WHERE dealer_id = ?').bind(row.dealer_id),
    ]);
    await logEvent(env, 'dealer_password_reset', { id: row.dealer_id });
    return redirect('/account/login?reset=1');
  }

  // ----- everything below needs a signed-in dealer -----
  const d = await currentDealer(request, env);
  if (!d) return redirect('/account/login');
  if (d.blocked) return layout('Account suspended', authPage('Account suspended', 'This dealer account has been suspended. Please <a href="/contact.html">contact us</a>.', '<p class="after"><a href="/account/logout">Sign out</a></p>'), { signedIn: true });
  // ----- email verification: nothing else works until the code is entered -----
  if (!d.email_verified_at) return verifyRoutes(request, env, d, path, method, f);
  if (path.startsWith('/account/verify')) return redirect('/account');
  const active = dealerActive(d);

  // ----- subscribe -----
  if (path === '/account/subscribe' && method === 'POST') {
    const plan = f('plan') === 'annual' ? 'annual' : 'monthly';
    if (['active', 'trialing', 'past_due'].includes(d.sub_status)) return redirect('/account');
    let customer = d.stripe_customer_id;
    if (!customer) {
      const c = await stripe(env, 'POST', '/customers', { email: d.email, name: d.company || d.name || '', 'metadata[dealer_id]': String(d.id) });
      customer = c.id;
      await DB.prepare('UPDATE dealers SET stripe_customer_id = ? WHERE id = ?').bind(customer, d.id).run();
    }
    const site = env.SITE_URL.replace(/\/$/, '');
    const params = {
      mode: 'subscription', customer, client_reference_id: String(d.id),
      'line_items[0][price_data][currency]': 'gbp',
      'line_items[0][price_data][unit_amount]': String(planPrice(env, plan)),
      'line_items[0][price_data][recurring][interval]': plan === 'annual' ? 'year' : 'month',
      'line_items[0][price_data][product_data][name]': `uk4drivers dealer subscription (${plan === 'annual' ? 'annual' : 'monthly'})`,
      'line_items[0][quantity]': '1',
      'metadata[dealer_id]': String(d.id), 'metadata[kind]': 'dealer',
      'subscription_data[metadata][dealer_id]': String(d.id),
      success_url: `${site}/account/subscribed?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${site}/account`,
      'custom_text[submit][message]': 'Renews automatically until you cancel. Cancel any time from your uk4drivers account. Projects you add stay licensed after you cancel.',
    };
    if (env.STRIPE_REQUIRE_TERMS === 'true') params['consent_collection[terms_of_service]'] = 'required';
    const s = await stripe(env, 'POST', '/checkout/sessions', params);
    await logEvent(env, 'dealer_checkout', { id: d.id, plan });
    return Response.redirect(s.url, 303);
  }
  if (path === '/account/subscribed') {
    const sid = String(url.searchParams.get('session_id') || '');
    if (/^cs_[A-Za-z0-9_]{10,200}$/.test(sid)) {
      try {
        const s = await stripe(env, 'GET', `/checkout/sessions/${encodeURIComponent(sid)}`);
        if (String(s.client_reference_id) === String(d.id) && s.subscription) await syncSubscription(env, typeof s.subscription === 'string' ? s.subscription : s.subscription.id, s.customer);
      } catch (e) { await logEvent(env, 'dealer_sync_failed', String(e)); }
    }
    return redirect('/account?welcome=1');
  }
  if (path === '/account/billing' && method === 'POST') {
    if (!d.stripe_customer_id) return redirect('/account');
    try {
      const p = await stripe(env, 'POST', '/billing_portal/sessions', { customer: d.stripe_customer_id, return_url: `${env.SITE_URL.replace(/\/$/, '')}/account` });
      return Response.redirect(p.url, 303);
    } catch (e) {
      await logEvent(env, 'dealer_portal_failed', String(e));
      return redirect('/account?billing_error=1');
    }
  }

  // ----- projects -----
  if (path === '/account/projects' && method === 'POST') {
    const back = (err, v = {}) => dashboard(env, d, { err, v, status: 400 });
    if (!active) return back('Your subscription isn\'t active, so you can\'t add projects at the moment.');
    const pc = normaliseProjectCode(f('project_code'));
    const v = { project_code: f('project_code', 20), customer_name: f('customer_name', 120), customer_email: f('customer_email', 200), customer_phone: f('customer_phone', 40), site_address: f('site_address', 300), notes: f('notes', 1000) };
    if (!pc) return back("That project code doesn't look right. It's 8 characters, like K7MQ-4XPD, shown in the Licence Manager's Project Code property.", v);
    if (!v.customer_name) return back('Please enter the customer\'s name, so you can find the project again.', v);
    const ctl = await DB.prepare('SELECT * FROM controllers WHERE project_code = ?').bind(pc).first();
    if (!ctl) return back(`We haven't seen a controller with project code ${esc(pc)} yet. Check the uk4drivers Licence Manager is installed in that project and the controller is online, then try again.`, v);
    const taken = await DB.prepare('SELECT dealer_id FROM dealer_projects WHERE project_code = ? AND removed_at IS NULL').bind(pc).first();
    if (taken) return back(taken.dealer_id === d.id ? 'That project is already on your account.' : 'That project is linked to another dealer account. Please <a href="/contact.html">contact us</a> if it should be yours.', v);
    await DB.prepare(`INSERT INTO dealer_projects (dealer_id, project_code, customer_name, customer_email, customer_phone, site_address, notes, added_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).bind(d.id, pc, v.customer_name, v.customer_email || null, v.customer_phone || null, v.site_address || null, v.notes || null, now()).run();
    await logEvent(env, 'dealer_project_added', { dealer: d.id, project: pc });
    return redirect('/account?added=' + encodeURIComponent(pc) + '#projects');
  }
  const pm = path.match(/^\/account\/projects\/(\d+)(?:\/(remove))?$/);
  if (pm) {
    const p = await DB.prepare(`SELECT dp.*, c.project_name, c.controller_host, c.last_seen, c.mac FROM dealer_projects dp
      LEFT JOIN controllers c ON c.project_code = dp.project_code WHERE dp.id = ? AND dp.dealer_id = ? AND dp.removed_at IS NULL`).bind(Number(pm[1]), d.id).first();
    if (!p) return redirect('/account#projects');
    if (method === 'POST' && pm[2] === 'remove') {
      await DB.prepare('UPDATE dealer_projects SET removed_at = ? WHERE id = ?').bind(now(), p.id).run();
      await logEvent(env, 'dealer_project_removed', { dealer: d.id, project: p.project_code });
      return redirect('/account?removed=1#projects');
    }
    if (method === 'POST') {
      const name = f('customer_name', 120);
      if (name) {
        await DB.prepare('UPDATE dealer_projects SET customer_name=?, customer_email=?, customer_phone=?, site_address=?, notes=? WHERE id=?')
          .bind(name, f('customer_email') || null, f('customer_phone', 40) || null, f('site_address', 300) || null, f('notes', 1000) || null, p.id).run();
      }
      return redirect('/account?saved=1#projects');
    }
    const drivers = await driversOn(env, p.mac);
    return shell(d, 'dash', p.customer_name || p.project_code, `<p class="crumbs"><a href="/account#projects">Customer projects</a> / ${esc(p.customer_name || p.project_code)}</p>
      <div class="proj-head"><h2>${esc(p.customer_name || p.project_code)}</h2><span class="code">${esc(p.project_code)}</span></div>
      <div class="two"><form class="panel form" method="post">
        <h3 style="font-size:22px;margin:0">Customer details</h3>
        <label>Customer name<input name="customer_name" required maxlength="120" value="${esc(p.customer_name)}"></label>
        <div class="row2"><label><span>Email ${opt}</span><input name="customer_email" type="email" maxlength="200" value="${esc(p.customer_email)}"></label>
        <label><span>Phone ${opt}</span><input name="customer_phone" maxlength="40" value="${esc(p.customer_phone)}"></label></div>
        <label><span>Site address ${opt}</span><textarea name="site_address" rows="3" maxlength="300">${esc(p.site_address)}</textarea></label>
        <label><span>Notes ${opt}</span><textarea name="notes" rows="3" maxlength="1000">${esc(p.notes)}</textarea></label>
        <div><button class="btn">Save changes</button></div></form>
      <div class="side"><div class="panel"><h3>Controller</h3><dl class="facts">
        <dt>Project</dt><dd>${esc(p.project_name || p.controller_host || 'Not named yet')}</dd>
        <dt>Last checked in</dt><dd>${p.last_seen ? `<span class="dot${now() - p.last_seen > 3 * 86400 ? ' off' : ''}"></span>${ago(p.last_seen)}` : 'Not yet'}</dd>
        <dt>Added</dt><dd>${ukDate(p.added_at)}</dd></dl>
        <h3 style="margin-top:22px">Drivers on this controller</h3>${drivers.length ? `<div class="chips">${drivers.map((x) => `<span>${esc(x)}</span>`).join('')}</div>` : '<p class="muted" style="margin:0;font-size:15px">None seen yet. They show here once installed and the controller checks in.</p>'}</div>
        <div class="panel"><h3>Remove project</h3><p class="muted" style="font-size:15px">Your subscription will stop licensing the uk4drivers drivers on this controller.</p>
        <form method="post" action="/account/projects/${p.id}/remove" onsubmit="return confirm('Remove this project from your account? The uk4drivers drivers on that controller will no longer be licensed by your subscription.')"><button class="btn danger sm">Remove project</button></form></div></div>
      </div>`);
  }

  // ----- account details -----
  if (path === '/account/details') {
    let msg = '', kind = 'ok';
    if (method === 'POST') {
      if (f('action') === 'password') {
        if (!(await checkPassword(String(form?.get('current') || ''), d.pass))) { msg = 'Your current password is wrong.'; kind = 'err'; }
        else if (String(form?.get('password') || '').length < 10) { msg = 'Please choose a new password of at least 10 characters.'; kind = 'err'; }
        else {
          await DB.prepare('UPDATE dealers SET pass = ? WHERE id = ?').bind(await hashPassword(String(form.get('password'))), d.id).run();
          msg = 'Password changed.';
        }
      } else {
        if (!f('name', 100) || !f('company', 120)) { msg = 'Please enter your name and company.'; kind = 'err'; }
        else {
          await DB.prepare('UPDATE dealers SET name = ?, company = ?, phone = ? WHERE id = ?').bind(f('name', 100), f('company', 120), f('phone', 40) || null, d.id).run();
          Object.assign(d, { name: f('name', 100), company: f('company', 120), phone: f('phone', 40) });
          msg = 'Details saved.';
        }
      }
    }
    return shell(d, 'details', 'Account details', `${box(kind, esc(msg))}
      <section class="set-row"><div class="info"><h2>Your details</h2><p>Your name and company appear on your account and invoices.</p></div>
      <form class="panel form" method="post"><input type="hidden" name="action" value="details">
        <div class="row2"><label>Name<input name="name" required maxlength="100" autocomplete="name" value="${esc(d.name)}"></label>
        <label>Company<input name="company" required maxlength="120" autocomplete="organization" value="${esc(d.company)}"></label></div>
        <label><span>Phone ${opt}</span><input name="phone" maxlength="40" autocomplete="tel" value="${esc(d.phone)}"></label>
        <div><button class="btn">Save details</button></div></form></section>
      <section class="set-row"><div class="info"><h2>Sign-in email</h2><p>Where we send codes, receipts and password resets.</p></div>
      <div class="panel"><p style="margin:0 0 6px;font-weight:600">${esc(d.email)} <span class="state on" style="margin-left:8px;font-size:13px;padding:3px 10px">Verified</span></p><p class="muted" style="margin:0;font-size:15px">To change it, <a href="/contact.html">contact us</a>.</p></div></section>
      <section class="set-row"><div class="info"><h2>Password</h2><p>Use at least 10 characters, and don't reuse a password from another site.</p></div>
      <form class="panel form" method="post"><input type="hidden" name="action" value="password">
        <label>Current password<input name="current" type="password" required autocomplete="current-password"></label>
        <label>New password<input name="password" type="password" required minlength="10" autocomplete="new-password"></label>
        <div><button class="btn">Change password</button></div></form></section>`);
  }

  if (path === '/account') return dashboard(env, d, { q: url.searchParams });
  return redirect('/account');
}

function verifyPage(d, { err = '', ok = '', status = 200 } = {}) {
  return layout('Check your email', authPage('Check your email', `We've sent a 6-digit code to <b>${esc(d.email)}</b>. Enter it below to finish setting up your account.`,
`${box('err', err)}${box('ok', ok)}<div class="panel">
<form class="form" method="post" action="/account/verify">
  <label>Verification code<input class="codein" name="code" required inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" placeholder="000000" autofocus></label>
  <div><button class="btn" style="width:100%">Verify email</button></div>
</form>
<p class="muted" style="font-size:14px;margin:14px 0 0;text-align:center">The code works for ${CODE_MINUTES} minutes. Not there? Check your junk folder.</p>
<div class="verify-foot"><form method="post" action="/account/verify/resend"><button class="linkbtn">Send a new code</button></form><form method="post" action="/account/logout"><button class="linkbtn" style="color:var(--muted)">Sign out</button></form></div>
<details class="more"><summary>Wrong email address?</summary>
<form class="form" method="post" action="/account/verify/email"><label>Correct email<input name="email" type="email" required maxlength="200" autocomplete="email"></label><div><button class="btn ghost sm">Change and send code</button></div></form></details>
</div>`), { signedIn: true, status });
}

async function verifyRoutes(request, env, d, path, method, f) {
  const DB = env.DB;
  const canSend = async () => {
    const last = await DB.prepare('SELECT sent_at FROM dealer_verify WHERE dealer_id = ?').bind(d.id).first();
    if (last && last.sent_at > now() - 60) return 'Please wait a minute before asking for another code.';
    if (await tooMany(env, 'dealer_verify_send', String(d.id), 6, 3600)) return "You've asked for a lot of codes. Please try again in an hour, or <a href=\"/contact.html\">contact us</a>.";
    return '';
  };
  if (method === 'POST' && path === '/account/verify') {
    const code = f('code', 20).replace(/\D/g, '');
    const row = await DB.prepare('SELECT * FROM dealer_verify WHERE dealer_id = ?').bind(d.id).first();
    if (!row || row.expires_at < now() || row.attempts >= CODE_TRIES)
      return verifyPage(d, { err: 'That code has expired. Use <b>Send a new code</b> to get another one.', status: 400 });
    if (code.length !== 6 || !safeEqual(await codeHash(d.id, code), row.code_hash)) {
      await DB.prepare('UPDATE dealer_verify SET attempts = attempts + 1 WHERE dealer_id = ?').bind(d.id).run();
      const left = CODE_TRIES - row.attempts - 1;
      return verifyPage(d, { err: left > 0 ? `That code isn't right. You have ${left} ${left === 1 ? 'try' : 'tries'} left.` : 'That code isn\'t right, and it has now been used up. Use <b>Send a new code</b> to get another one.', status: 400 });
    }
    await DB.batch([DB.prepare('UPDATE dealers SET email_verified_at = ? WHERE id = ?').bind(now(), d.id), DB.prepare('DELETE FROM dealer_verify WHERE dealer_id = ?').bind(d.id)]);
    await logEvent(env, 'dealer_verified', { id: d.id, email: d.email });
    return redirect('/account?new=1');
  }
  if (method === 'POST' && path === '/account/verify/resend') {
    const wait = await canSend();
    if (wait) return verifyPage(d, { err: wait, status: 429 });
    const sent = await sendVerifyCode(env, d);
    return sent ? verifyPage(d, { ok: `We've sent a new code to ${esc(d.email)}.` })
      : verifyPage(d, { err: 'We couldn\'t send the email just now. Please try again in a few minutes, or <a href="/contact.html">contact us</a>.', status: 502 });
  }
  if (method === 'POST' && path === '/account/verify/email') {
    const email = f('email').toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return verifyPage(d, { err: "That email address doesn't look right.", status: 400 });
    if (email !== d.email) {
      if (await DB.prepare('SELECT id FROM dealers WHERE email = ? AND id != ?').bind(email, d.id).first())
        return verifyPage(d, { err: 'There\'s already an account with that email. <a href="/account/logout">Sign out</a> and sign in to it instead.', status: 400 });
      const wait = await canSend();
      if (wait) return verifyPage(d, { err: wait, status: 429 });
      await DB.prepare('UPDATE dealers SET email = ? WHERE id = ?').bind(email, d.id).run();
      await logEvent(env, 'dealer_email_changed_unverified', { id: d.id, from: d.email, to: email });
      d = { ...d, email };
      const sent = await sendVerifyCode(env, d);
      if (!sent) return verifyPage(d, { err: 'We couldn\'t send the email just now. Please try again in a few minutes.', status: 502 });
    }
    return verifyPage(d, { ok: `Email changed. We've sent a code to ${esc(d.email)}.` });
  }
  if (path === '/account/verify') return verifyPage(d);
  return redirect('/account/verify');
}

async function driversOn(env, mac) {
  if (!mac) return [];
  const rows = (await env.DB.prepare(`SELECT DISTINCT p.name FROM products p WHERE p.code IN (
      SELECT product_code FROM trials WHERE controller_mac = ?1 UNION SELECT product_code FROM licences WHERE controller_mac = ?1) ORDER BY p.name`).bind(mac).all()).results;
  return rows.map((r) => r.name);
}

async function dashboard(env, d, { err = '', v = {}, status = 200, q = new URLSearchParams() }) {
  const DB = env.DB;
  const t = now();
  const active = dealerActive(d, t);
  const projects = (await DB.prepare(`SELECT dp.*, c.project_name, c.controller_host, c.last_seen, c.mac FROM dealer_projects dp
    LEFT JOIN controllers c ON c.project_code = dp.project_code WHERE dp.dealer_id = ? AND dp.removed_at IS NULL ORDER BY dp.customer_name COLLATE NOCASE`).bind(d.id).all()).results;
  for (const p of projects) p.drivers = await driversOn(env, p.mac);
  const bought = (await DB.prepare(`SELECT l.licence_key, l.created_at, p.name AS pname, c.project_code FROM licences l JOIN products p ON p.code = l.product_code
    LEFT JOIN controllers c ON c.mac = l.controller_mac WHERE lower(l.customer_email) = ? AND l.status = 'active' ORDER BY l.id DESC LIMIT 200`).bind(d.email).all()).results;
  const subscribed = ['active', 'trialing', 'past_due'].includes(d.sub_status);

  const nProj = projects.length;
  let sub;
  if (subscribed || (active && d.sub_status !== 'none')) {
    const plan = d.plan === 'annual' ? 'annual' : 'monthly';
    const overdue = d.sub_status === 'past_due';
    sub = `<div class="panel summary">
      <div class="stat"><span class="k">Plan</span><span class="v">${plan === 'annual' ? 'Annual' : 'Monthly'}</span><span class="s">${gbp(planPrice(env, plan))} ${plan === 'annual' ? 'a year' : 'a month'}</span></div>
      <div class="stat"><span class="k">${overdue ? 'Payment' : d.cancel_at_period_end ? 'Ends' : 'Next payment'}</span><span class="v">${overdue ? 'Overdue' : ukDate(d.paid_through)}</span><span class="s">${overdue ? 'Update your card to keep adding projects' : d.cancel_at_period_end ? 'You can add projects until then' : 'Renews automatically'}</span></div>
      <div class="stat"><span class="k">Customer projects</span><span class="v">${nProj}</span><span class="s">Every driver licensed on each</span></div>
      <div class="go"><form method="post" action="/account/billing"><button class="btn ghost sm">Manage billing</button></form><p class="note">Change card, invoices or cancel</p></div></div>`;
  } else if (active) {
    sub = `<div class="panel summary" style="grid-template-columns:repeat(2,1fr)">
      <div class="stat"><span class="k">Dealer access</span><span class="v">Free until ${ukDate(d.comp_until)}</span><span class="s">Given by uk4drivers</span></div>
      <div class="stat" style="border-right:0"><span class="k">Customer projects</span><span class="v">${nProj}</span><span class="s">Every driver licensed on each</span></div></div>`;
  } else {
    const ended = coverUntil(d);
    const save = planPrice(env, 'monthly') * 12 - planPrice(env, 'annual');
    sub = `<div class="sec-head"><div><h2>${ended ? 'Subscribe again' : 'Choose a plan'}</h2><p>${ended ? `Your subscription ended on ${ukDate(ended)}. Projects you added stay licensed for drivers released before then. Subscribe again to add projects and get newer drivers.`
        : 'License every uk4drivers driver on all your customers\' projects. Cancel any time; projects you add stay licensed.'}</p></div></div>
      <div class="plans">${['monthly', 'annual'].map((plan) => `<div class="panel plan${plan === 'annual' ? ' best' : ''}"><h3>${plan === 'annual' ? 'Annual' : 'Monthly'}</h3>
        <p class="price">${gbp(planPrice(env, plan))} <span>${plan === 'annual' ? 'a year' : 'a month'}</span></p>
        ${plan === 'annual' && save > 0 ? `<p class="save">Save ${gbp(save)} a year compared with monthly</p>` : '<p>Pay as you go, cancel any time.</p>'}
        <form method="post" action="/account/subscribe"><input type="hidden" name="plan" value="${plan}"><button class="btn${plan === 'annual' ? '' : ' ghost'}">Subscribe ${plan === 'annual' ? 'yearly' : 'monthly'}</button></form></div>`).join('')}</div>`;
  }

  const notice = q.get('new') ? box('ok', 'Your email is verified and your account is ready. Choose a plan to start adding projects.')
    : q.get('welcome') ? box('ok', 'Thanks for subscribing. You can now add your customers\' projects.')
    : q.get('added') ? box('ok', `Project ${esc(q.get('added'))} added. Its drivers will be licensed within a few minutes, or straight away with <b>Check Licences Now</b> on the Licence Manager.`)
    : q.get('removed') ? box('ok', 'Project removed.') : q.get('saved') ? box('ok', 'Customer details saved.')
    : q.get('billing_error') ? box('err', 'Billing management isn\'t available right now. Please <a href="/contact.html">contact us</a> and we\'ll help.') : '';

  const addForm = active ? `<details class="addproj"${err || !nProj ? ' open' : ''}><summary>Add a project</summary><div class="panel"><form class="form" method="post" action="/account/projects">
        <p class="note">Install the free <a href="/downloads/uk4drivers_licence.c4z">Licence Manager</a> in the customer's project and copy its <b>Project Code</b> here. Every uk4drivers driver on that controller is licensed within a few minutes, or straight away with <b>Check Licences Now</b>.</p>
        <div class="row2"><label>Project code<input class="mono" name="project_code" required maxlength="12" placeholder="XXXX-XXXX" autocomplete="off" value="${esc(v.project_code)}"></label>
        <label>Customer name<input name="customer_name" required maxlength="120" value="${esc(v.customer_name)}"></label></div>
        <div class="row2"><label><span>Customer email ${opt}</span><input name="customer_email" type="email" maxlength="200" value="${esc(v.customer_email)}"></label>
        <label><span>Customer phone ${opt}</span><input name="customer_phone" maxlength="40" value="${esc(v.customer_phone)}"></label></div>
        <div class="row2"><label><span>Site address ${opt}</span><input name="site_address" maxlength="300" value="${esc(v.site_address)}"></label>
        <label><span>Notes ${opt}</span><input name="notes" maxlength="1000" value="${esc(v.notes)}"></label></div>
        <div><button class="btn">Add project</button></div></form></div></details>` : '';
  const table = nProj ? `<div class="tblwrap"><table class="tbl"><thead><tr><th>Customer</th><th>Project code</th><th>Controller</th><th>Drivers</th><th>Added</th><th><span class="hp">Open</span></th></tr></thead><tbody>
      ${projects.map((p) => `<tr><td><a class="name" href="/account/projects/${p.id}">${esc(p.customer_name || '(no name)')}</a>${p.site_address ? `<span class="sub">${esc(p.site_address)}</span>` : ''}</td>
        <td data-label="Project code"><span class="code">${esc(p.project_code)}</span></td>
        <td data-label="Controller">${p.last_seen ? `<span class="dot${t - p.last_seen > 3 * 86400 ? ' off' : ''}"></span>${esc(p.project_name || p.controller_host || 'Controller')}<span class="sub">Checked in ${ago(p.last_seen)}</span>` : '<span class="muted">Not seen yet</span>'}</td>
        <td data-label="Drivers">${p.drivers.length ? `<div class="chips">${p.drivers.map((x) => `<span>${esc(x)}</span>`).join('')}</div>` : '<span class="muted">None yet</span>'}</td>
        <td data-label="Added" class="muted" style="white-space:nowrap">${ukDate(p.added_at)}</td><td class="go"><a href="/account/projects/${p.id}">Edit</a></td></tr>`).join('')}</tbody></table></div>`
    : `<div class="panel empty"><h3>No projects yet</h3><p>${active ? 'Add a customer\'s project with the form above, using the Project Code from the free Licence Manager driver.' : 'Once you\'ve subscribed, add each customer\'s project here using the Project Code from the free Licence Manager driver.'}</p></div>`;

  return shell(d, 'dash', 'Your account', `${notice}
  <section class="acct-sec">${sub}</section>
  <section class="acct-sec" id="projects"><div class="sec-head"><div><h2>Customer projects</h2><p>${active ? 'Every uk4drivers driver on these controllers is licensed by your subscription.' : coverUntil(d) ? 'Projects stay licensed for drivers released while you were subscribed.' : 'Subscribe to add your customers\' projects here.'}</p></div></div>
    ${box('err', err)}${addForm}${table}</section>
  ${bought.length ? `<section class="acct-sec"><div class="sec-head"><div><h2>Licences you've bought</h2><p>Single-driver licences bought with ${esc(d.email)}.</p></div></div><div class="tblwrap"><table class="tbl"><thead><tr><th>Driver</th><th>Licence key</th><th>Project</th><th>Bought</th></tr></thead><tbody>
    ${bought.map((b) => `<tr><td>${esc(b.pname)}</td><td data-label="Licence key"><span class="code">${esc(b.licence_key)}</span></td><td data-label="Project">${b.project_code ? `<span class="code">${esc(b.project_code)}</span>` : '<span class="muted">Not activated</span>'}</td><td data-label="Bought" class="muted">${ukDate(b.created_at)}</td></tr>`).join('')}</tbody></table></div></section>` : ''}
  `, { status });
}

// ---------------------------------------------------------------------------
// Stripe subscription sync (webhook + return from Checkout)
// ---------------------------------------------------------------------------
export async function syncSubscription(env, subId, customerId) {
  await ensureDealerTables(env);
  const sub = await stripe(env, 'GET', `/subscriptions/${encodeURIComponent(subId)}`);
  let d = null;
  const metaId = Number(sub.metadata?.dealer_id);
  if (metaId) d = await env.DB.prepare('SELECT * FROM dealers WHERE id = ?').bind(metaId).first();
  const cust = typeof sub.customer === 'string' ? sub.customer : sub.customer?.id || customerId;
  if (!d && cust) d = await env.DB.prepare('SELECT * FROM dealers WHERE stripe_customer_id = ?').bind(cust).first();
  if (!d) { await logEvent(env, 'dealer_sub_unknown', { subId, cust }); return null; }

  const item = sub.items?.data?.[0];
  const periodEnd = Number(sub.current_period_end ?? item?.current_period_end ?? 0);
  const plan = item?.price?.recurring?.interval === 'year' ? 'annual' : 'monthly';
  let paid = d.paid_through || 0;
  if ((sub.status === 'active' || sub.status === 'trialing') && periodEnd) paid = Math.max(paid, periodEnd);
  if (sub.status === 'canceled' && sub.ended_at) paid = Math.min(paid, Number(sub.ended_at));
  const wasActive = dealerActive(d);
  await env.DB.prepare(`UPDATE dealers SET stripe_subscription_id = ?, stripe_customer_id = COALESCE(stripe_customer_id, ?), sub_status = ?, plan = ?,
      paid_through = ?, cancel_at_period_end = ? WHERE id = ?`)
    .bind(sub.id, cust || null, sub.status, plan, paid, sub.cancel_at_period_end || sub.cancel_at ? 1 : 0, d.id).run();
  await logEvent(env, 'dealer_sub', { dealer: d.id, status: sub.status, plan, paid_through: paid });
  const now_ = { ...d, paid_through: paid };
  if (!wasActive && dealerActive(now_) && env.CONTACT_TO) {
    await sendEmail(env, env.CONTACT_TO, `New dealer subscription: ${d.company || d.email}`,
      `<p><b>${esc(d.company || '')}</b> (${esc(d.name || '')}, ${esc(d.email)}) has subscribed (${plan}).</p>`).catch(() => {});
  }
  return sub.status;
}

// Webhook events for dealer subscriptions. Returns true if it handled the event.
export async function handleDealerEvent(env, event) {
  const o = event.data?.object || {};
  if (event.type.startsWith('checkout.session.') && o.mode === 'subscription') {
    if (o.subscription) await syncSubscription(env, typeof o.subscription === 'string' ? o.subscription : o.subscription.id, o.customer);
    return true;
  }
  if (event.type.startsWith('customer.subscription.')) { await syncSubscription(env, o.id, o.customer); return true; }
  if (event.type === 'invoice.paid' || event.type === 'invoice.payment_succeeded' || event.type === 'invoice.payment_failed') {
    const subId = o.subscription || o.parent?.subscription_details?.subscription;
    if (subId) await syncSubscription(env, typeof subId === 'string' ? subId : subId.id, o.customer);
    return true;
  }
  return false;
}

async function sendEmail(env, to, subject, body) {
  if (!env.RESEND_API_KEY || !env.EMAIL_FROM) return false;
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({ from: env.EMAIL_FROM, to: [to], reply_to: env.EMAIL_REPLY_TO || undefined, subject, html: body }),
  });
  if (!res.ok) throw new Error('Resend ' + res.status);
  return true;
}
