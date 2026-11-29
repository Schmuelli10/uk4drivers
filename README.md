# uk4drivers

Shop website, licence server and admin portal for uk4drivers Control4 drivers, all in one Cloudflare Worker.

- `public/`: website pages
- `src/`: Worker (licence API, Stripe checkout and webhook, admin portal at /admin)
- `schema.sql`: D1 database tables
- `test/`: run `npm test` (Node 22+)

Secrets are set in Cloudflare, never committed.
