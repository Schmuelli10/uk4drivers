-- uk4drivers licence database (Cloudflare D1 / SQLite)

CREATE TABLE IF NOT EXISTS products (
  code        TEXT PRIMARY KEY,          -- e.g. 'hive', 'pyronix' (must match the driver's PRODUCT_CODE)
  name        TEXT NOT NULL,
  price_pence INTEGER NOT NULL,          -- 7900 = £79.00
  active      INTEGER NOT NULL DEFAULT 1,
  trial_days  INTEGER NOT NULL DEFAULT 14,
  created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS licences (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  licence_key       TEXT NOT NULL UNIQUE,     -- UK4-XXXXX-XXXXX-XXXXX-XXXXX
  product_code      TEXT NOT NULL REFERENCES products(code),
  status            TEXT NOT NULL DEFAULT 'active',   -- active | revoked
  customer_email    TEXT,
  customer_name     TEXT,
  source            TEXT NOT NULL DEFAULT 'stripe',   -- stripe | manual
  stripe_session_id TEXT,
  amount_pence      INTEGER NOT NULL DEFAULT 0,
  controller_mac    TEXT,                     -- bound controller (NULL = not yet activated)
  controller_host   TEXT,
  project_name      TEXT,
  driver_version    TEXT,
  activated_at      INTEGER,
  last_seen_at      INTEGER,
  notes             TEXT,
  created_at        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_licences_mac     ON licences(controller_mac);
CREATE INDEX IF NOT EXISTS idx_licences_session ON licences(stripe_session_id);
CREATE INDEX IF NOT EXISTS idx_licences_email   ON licences(customer_email);

-- One trial per controller per product. Kept server-side so reinstalling a driver doesn't reset it.
CREATE TABLE IF NOT EXISTS trials (
  controller_mac  TEXT NOT NULL,
  product_code    TEXT NOT NULL,
  started_at      INTEGER NOT NULL,
  extra_days      INTEGER NOT NULL DEFAULT 0,  -- admin can extend
  controller_host TEXT,
  project_name    TEXT,
  last_seen_at    INTEGER,
  PRIMARY KEY (controller_mac, product_code)
);

-- Stripe orders already processed (stops double-issuing keys)
CREATE TABLE IF NOT EXISTS orders (
  stripe_session_id TEXT PRIMARY KEY,
  product_code      TEXT NOT NULL,
  quantity          INTEGER NOT NULL,
  amount_pence      INTEGER NOT NULL,
  customer_email    TEXT,
  customer_name     TEXT,
  created_at        INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  at         INTEGER NOT NULL,
  kind       TEXT NOT NULL,
  detail     TEXT
);

INSERT OR IGNORE INTO products (code, name, price_pence, active, trial_days, created_at) VALUES
  ('hive',    'Hive Heating & Hot Water', 7900, 1, 14, strftime('%s','now')),
  ('pyronix', 'Pyronix Alarm',            7900, 1, 14, strftime('%s','now')),
  ('ajax_video', 'Ajax Camera & DoorBell', 7900, 1, 14, strftime('%s','now'));
