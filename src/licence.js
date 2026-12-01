// Licence check API used by the Control4 licensing driver (uk4drivers_licence.c4z)
import { dealerCover } from './dealer.js';
import { json, now, hmacHex, normaliseKey, normaliseMac, logEvent, newProjectCode, ensureControllersTable } from './lib.js';

const DAY = 86400;
const MAX_KEYS = 10;
const MAX_PRODUCTS = 20;
const clip = (s, n = 120) => (s == null ? null : String(s).slice(0, n));

// The string both sides sign / verify. The Lua driver builds exactly the same string.
export function signingString(mac, nonce, ts, products) {
  const parts = Object.keys(products).sort().map((c) => `${c}:${products[c].state}:${products[c].days_left}`);
  return `v1|${mac}|${nonce}|${ts}|${parts.join(';')}`;
}

export async function handleCheck(request, env) {
  let body;
  try { body = await request.json(); } catch { return json({ ok: false, error: 'bad_json' }, 400); }

  const mac = normaliseMac(body.mac);
  const nonce = String(body.nonce || '').replace(/[^A-Za-z0-9]/g, '').slice(0, 64);
  if (!mac) return json({ ok: false, error: 'bad_mac' }, 400);
  if (nonce.length < 8) return json({ ok: false, error: 'bad_nonce' }, 400);

  const host = clip(body.host);
  const project = clip(body.project);
  const version = clip(body.version, 20);
  const t = now();

  // The controller's project code (created the first time it checks in)
  await ensureControllersTable(env);
  let ctl = await env.DB.prepare('SELECT project_code FROM controllers WHERE mac = ?').bind(mac).first();
  if (!ctl) {
    for (let i = 0; i < 5 && !ctl; i++) {
      const code = newProjectCode();
      const r = await env.DB.prepare('INSERT OR IGNORE INTO controllers (mac, project_code, controller_host, project_name, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)')
        .bind(mac, code, host, project, t, t).run();
      if (r.meta?.changes) ctl = { project_code: code };
      else ctl = await env.DB.prepare('SELECT project_code FROM controllers WHERE mac = ?').bind(mac).first();
    }
  } else {
    await env.DB.prepare('UPDATE controllers SET last_seen = ?, controller_host = COALESCE(?, controller_host), project_name = COALESCE(?, project_name) WHERE mac = ?')
      .bind(t, host, project, mac).run();
  }

  const productRows = (await env.DB.prepare('SELECT code, trial_days, created_at FROM products').all()).results;
  const known = new Map(productRows.map((p) => [p.code, p]));

  // Licences bought with this controller's project code are already bound to it
  const boundCodes = (await env.DB.prepare("SELECT DISTINCT product_code FROM licences WHERE controller_mac = ?").bind(mac).all()).results;
  const wanted = new Set(boundCodes.map((r) => r.product_code).filter((c) => known.has(c)));
  const asked = new Set(
    (Array.isArray(body.products) ? body.products : []).slice(0, MAX_PRODUCTS)
      .map((c) => String(c).toLowerCase()).filter((c) => known.has(c)),
  );
  for (const c of asked) wanted.add(c);

  // 1. Process any keys the installer has entered (binds unused keys to this controller)
  const keyResults = {};
  const keys = (Array.isArray(body.keys) ? body.keys : []).slice(0, MAX_KEYS);
  for (const rawKey of keys) {
    const k = normaliseKey(rawKey);
    if (!rawKey || !String(rawKey).trim()) continue;
    if (!k) { keyResults[String(rawKey).slice(0, 40)] = { result: 'invalid' }; continue; }

    const lic = await env.DB.prepare('SELECT * FROM licences WHERE licence_key = ?').bind(k).first();
    if (!lic) { keyResults[k] = { result: 'invalid' }; continue; }
    wanted.add(lic.product_code);

    if (lic.status === 'revoked') { keyResults[k] = { result: 'revoked', product: lic.product_code }; continue; }
    if (lic.controller_mac && lic.controller_mac !== mac) {
      keyResults[k] = { result: 'in_use_elsewhere', product: lic.product_code };
      await logEvent(env, 'key_in_use_elsewhere', { key: k, bound: lic.controller_mac, tried: mac });
      continue;
    }
    if (!lic.controller_mac) {
      await env.DB.prepare(
        'UPDATE licences SET controller_mac = ?, controller_host = ?, project_name = ?, activated_at = ? WHERE id = ? AND controller_mac IS NULL',
      ).bind(mac, host, project, t, lic.id).run();
      await logEvent(env, 'activated', { key: k, mac, host, project });
    }
    keyResults[k] = { result: 'active_here', product: lic.product_code };
  }

  // 2. Work out the state of every product on this controller
  const products = {};
  const dealer = await dealerCover(env, mac, t);   // a dealer subscription covering this project
  for (const code of wanted) {
    if (dealer && dealer(known.get(code))) { products[code] = { state: 'licensed', days_left: 0 }; continue; }
    const active = await env.DB.prepare(
      "SELECT id, licence_key FROM licences WHERE controller_mac = ? AND product_code = ? AND status = 'active' LIMIT 1",
    ).bind(mac, code).first();

    if (active) {
      await env.DB.prepare('UPDATE licences SET last_seen_at = ?, controller_host = COALESCE(?, controller_host), project_name = COALESCE(?, project_name), driver_version = COALESCE(?, driver_version) WHERE id = ?')
        .bind(t, host, project, version, active.id).run();
      products[code] = { state: 'licensed', days_left: 0 };
      continue;
    }

    const revoked = await env.DB.prepare(
      "SELECT id FROM licences WHERE controller_mac = ? AND product_code = ? AND status = 'revoked' LIMIT 1",
    ).bind(mac, code).first();
    if (revoked) { products[code] = { state: 'revoked', days_left: 0 }; continue; }

    // Trial: start it the first time we see this product on this controller
    let trial = await env.DB.prepare('SELECT * FROM trials WHERE controller_mac = ? AND product_code = ?').bind(mac, code).first();
    if (!trial) {
      await env.DB.prepare(
        'INSERT OR IGNORE INTO trials (controller_mac, product_code, started_at, controller_host, project_name, last_seen_at) VALUES (?, ?, ?, ?, ?, ?)',
      ).bind(mac, code, t, host, project, t).run();
      trial = { started_at: t, extra_days: 0 };
      await logEvent(env, 'trial_started', { mac, product: code, host, project });
    } else {
      await env.DB.prepare('UPDATE trials SET last_seen_at = ?, controller_host = COALESCE(?, controller_host), project_name = COALESCE(?, project_name) WHERE controller_mac = ? AND product_code = ?')
        .bind(t, host, project, mac, code).run();
    }
    const ends = trial.started_at + (known.get(code).trial_days + (trial.extra_days || 0)) * DAY;
    const daysLeft = Math.max(0, Math.ceil((ends - t) / DAY));
    products[code] = daysLeft > 0 ? { state: 'trial', days_left: daysLeft } : { state: 'expired', days_left: 0 };
  }

  const sig = await hmacHex(env.LICENCE_SIGNING_SECRET, signingString(mac, nonce, t, products));
  return json({ ok: true, mac, nonce, ts: t, products, keys: keyResults, sig, project_code: ctl?.project_code || null });
}
