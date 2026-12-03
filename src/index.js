// uk4drivers – one Cloudflare Worker serving the shop website, licence API and admin portal
import { json } from './lib.js';
import { handleCheck } from './licence.js';
import { handleCheckout, handleWebhook, handleOrder, handleActivate } from './stripe.js';
import { handleAdmin } from './admin.js';
import { handleContact } from './contact.js';
import { handleAccount } from './dealer.js';

const SECURITY_HEADERS = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'x-frame-options': 'DENY',
};

function withHeaders(res) {
  const r = new Response(res.body, res);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) r.headers.set(k, v);
  return r;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const p = url.pathname;
    const m = request.method;

    try {
      // Redirect www / extra domains to the main site
      if (env.CANONICAL_HOST && url.hostname !== env.CANONICAL_HOST && !url.hostname.endsWith('.workers.dev')) {
        url.hostname = env.CANONICAL_HOST;
        return Response.redirect(url.toString(), 301);
      }

      if (p === '/api/v1/check' && m === 'POST') return await handleCheck(request, env);
      if (p === '/api/checkout' && m === 'POST') return await handleCheckout(request, env);
      if (p === '/api/stripe/webhook' && m === 'POST') return await handleWebhook(request, env);
      if (p === '/api/order' && m === 'GET') return await handleOrder(request, env);
      if (p === '/api/activate' && m === 'POST') return await handleActivate(request, env);
      if (p === '/api/contact' && m === 'POST') return await handleContact(request, env);
      if (p === '/api/health') return json({ ok: true });
      if (p.startsWith('/api/')) return json({ ok: false, error: 'not_found' }, 404);

      if (p === '/admin' || p.startsWith('/admin/')) return withHeaders(await handleAdmin(request, env));
      if (p === '/account' || p.startsWith('/account/')) return withHeaders(await handleAccount(request, env));

      // Driver auto-updates for the Licence Manager: never cached, so a new release is seen at once
      if (p.startsWith('/updates/')) {
        const r = withHeaders(await env.ASSETS.fetch(request));
        r.headers.set('cache-control', 'no-store');
        return r;
      }

      // Everything else: the static website in /public
      return withHeaders(await env.ASSETS.fetch(request));
    } catch (e) {
      console.error(e);
      return json({ ok: false, error: 'server_error' }, 500);
    }
  },
};
