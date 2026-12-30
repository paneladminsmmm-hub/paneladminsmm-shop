require("dotenv").config();

const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { Pool } = require("pg");
const { OAuth2Client } = require("google-auth-library");
const crypto = require("crypto");
const path = require("path");

const app = express();
app.set("trust proxy", 1);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: true }));
app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  skip: req => req.path === "/health"
}));

/* DATABASE */

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL?.includes("localhost")
    ? false : { rejectUnauthorized: false },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

const db = (sql, values = []) => pool.query(sql, values);
pool.on("error", err => console.error("PostgreSQL:", err));

/* SETTINGS */

const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "";
const GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET || "";
const APP_URL = (process.env.APP_URL || "https://assuusmmpanel.in").replace(/\/$/, "");

const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || "admin";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";

const PROVIDER_URL = String(
  process.env.SOCIALADD_API_URL || "https://rainoshksmm.shop/api/v2"
).trim();

const PROVIDER_KEY = String(process.env.SOCIALADD_API_KEY || "").trim();
const UPI_ID = process.env.UPI_ID || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";

const WHATSAPP_NUMBER = "918140989426";
const WHATSAPP_LINK =
  `https://wa.me/${WHATSAPP_NUMBER}?text=Hello%20Digital%20Marketing%20Agency%20India%20Support`;
const TELEGRAM_USERNAME = "Digital_marketing_aagency_India";
const TELEGRAM_LINK = `https://t.me/${TELEGRAM_USERNAME}`;

const INSTAGRAM_GROUPS = [
  "Followers", "Likes", "Reel Views", "Story Views",
  "Comments", "Saves", "Shares"
];

if (process.env.NODE_ENV === "production" && !SESSION_SECRET) {
  throw new Error("SESSION_SECRET is required");
}

const googleClient = new OAuth2Client(
  GOOGLE_CLIENT_ID,
  GOOGLE_CLIENT_SECRET,
  APP_URL ? APP_URL + "/auth/google/callback" : undefined
);

/* HELPERS */

function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;",
    '"': "&quot;", "'": "&#39;"
  })[c]);
}

function money(v) {
  return Number(v || 0).toFixed(2);
}

function message(v) {
  return `<div class="notice">${esc(v)}</div>`;
}

function isInstagramService(name, category) {
  return /\binstagram\b|\binsta\b/i.test(`${name || ""} ${category || ""}`);
}

function getInstagramGroup(name, category) {
  const s = `${name || ""} ${category || ""}`.toLowerCase();

  if (/follower|subscriber/.test(s)) return "Followers";
  if (/like|favorite/.test(s)) return "Likes";
  if (/story/.test(s) && /view|watch|impression/.test(s)) return "Story Views";
  if (/reel/.test(s) && /view|watch|impression/.test(s)) return "Reel Views";
  if (/comment|reply/.test(s)) return "Comments";
  if (/share/.test(s)) return "Shares";
  if (/save|bookmark/.test(s)) return "Saves";

  return null;
}

function captchaQuestion(req) {
  const a = crypto.randomInt(2, 10);
  const b = crypto.randomInt(1, 9);
  req.session.captchaAnswer = String(a + b);
  return `${a} + ${b} = ?`;
}

function socialSupportLinks() {
  return `
    <div class="social-float">
      <a class="social-float-btn wa" href="${esc(WHATSAPP_LINK)}"
      target="_blank" rel="noopener">WA</a>
      <a class="social-float-btn tg" href="${esc(TELEGRAM_LINK)}"
      target="_blank" rel="noopener">TG</a>
    </div>`;
}

function referralCode() {
  return "ROYAL" + crypto.randomBytes(4).toString("hex").toUpperCase();
}

function validAmount(value, min = 1, max = 100000) {
  const n = Number(value);
  return Number.isFinite(n) && n >= min && n <= max;
}

/* POSTGRES SESSION */

class PostgresSessionStore extends session.Store {
  get(sid, cb) {
    db("SELECT sess FROM user_sessions WHERE sid=$1 AND expire>NOW()", [sid])
      .then(r => cb(null, r.rows[0]?.sess || null))
      .catch(cb);
  }

  set(sid, sess, cb = () => {}) {
    const exp = sess.cookie?.expires
      ? new Date(sess.cookie.expires)
      : new Date(Date.now() + 7 * 86400000);

    db(`INSERT INTO user_sessions(sid,sess,expire)
        VALUES($1,$2,$3)
        ON CONFLICT(sid) DO UPDATE
        SET sess=EXCLUDED.sess,expire=EXCLUDED.expire`,
      [sid, JSON.stringify(sess), exp])
      .then(() => cb(null)).catch(cb);
  }

  destroy(sid, cb = () => {}) {
    db("DELETE FROM user_sessions WHERE sid=$1", [sid])
      .then(() => cb(null)).catch(cb);
  }

  touch(sid, sess, cb = () => {}) {
    const exp = sess.cookie?.expires
      ? new Date(sess.cookie.expires)
      : new Date(Date.now() + 7 * 86400000);

    db("UPDATE user_sessions SET expire=$1 WHERE sid=$2", [exp, sid])
      .then(() => cb(null)).catch(cb);
  }
}

app.use(session({
  name: "royal.sid",
  store: new PostgresSessionStore(),
  secret: SESSION_SECRET || crypto.randomBytes(48).toString("hex"),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 7 * 86400000
  }
}));

/* DATABASE SETUP */

async function setupDatabase() {
  await db(`
    CREATE TABLE IF NOT EXISTS users(
      id SERIAL PRIMARY KEY,
      username VARCHAR(100) UNIQUE NOT NULL,
      email VARCHAR(200) UNIQUE,
      password_hash TEXT,
      password TEXT,
      google_id TEXT,
      balance NUMERIC(14,2) DEFAULT 0,
      is_admin BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await db(`
    ALTER TABLE users ADD COLUMN IF NOT EXISTS email VARCHAR(200);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS google_id TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS is_admin BOOLEAN DEFAULT FALSE;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS balance NUMERIC(14,2) DEFAULT 0;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS referral_code TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS referred_by INTEGER;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS api_key TEXT
  `);

  await db(`
    CREATE TABLE IF NOT EXISTS services(
      id SERIAL PRIMARY KEY,
      provider_id TEXT,
      provider_source TEXT DEFAULT 'socialadd',
      provider_type TEXT DEFAULT 'Default',
      name TEXT NOT NULL,
      category TEXT DEFAULT 'Other',
      service_group TEXT DEFAULT 'Other',
      description TEXT DEFAULT '',
      average_time TEXT DEFAULT '',
      rate NUMERIC(14,4) DEFAULT 0,
      provider_rate NUMERIC(14,6) DEFAULT 0,
      min INTEGER DEFAULT 100,
      max INTEGER DEFAULT 1000000,
      active BOOLEAN DEFAULT TRUE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);


  
await db(`
    ALTER TABLE services ADD COLUMN IF NOT EXISTS provider_source TEXT DEFAULT 'socialadd';
    ALTER TABLE services ADD COLUMN IF NOT EXISTS provider_type TEXT DEFAULT 'Default';
    ALTER TABLE services ADD COLUMN IF NOT EXISTS provider_rate NUMERIC(14,6) DEFAULT 0;
    ALTER TABLE services ADD COLUMN IF NOT EXISTS description TEXT DEFAULT '';
    ALTER TABLE services ADD COLUMN IF NOT EXISTS active BOOLEAN DEFAULT TRUE;
    ALTER TABLE services ADD COLUMN IF NOT EXISTS service_group TEXT DEFAULT 'Other';
    ALTER TABLE services ADD COLUMN IF NOT EXISTS average_time TEXT DEFAULT '';
    ALTER TABLE services ADD COLUMN IF NOT EXISTS admin_disabled BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE services ADD COLUMN IF NOT EXISTS admin_price_locked BOOLEAN NOT NULL DEFAULT FALSE;
`);


  await db(`
  CREATE TABLE IF NOT EXISTS deleted_provider_services (
    provider_source TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    deleted_at TIMESTAMPTZ DEFAULT NOW(),
    PRIMARY KEY (provider_source, provider_id)
  )
`);

  // Preserve existing manually customized selling prices.
  
  await db(`
    UPDATE services
    SET admin_price_locked=TRUE
    WHERE provider_source='socialadd'
      AND provider_rate > 0
      AND rate IS DISTINCT FROM ROUND(provider_rate * 1.70, 4)
      AND admin_price_locked=FALSE
  `);


  await db(`
    CREATE TABLE IF NOT EXISTS orders(
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      service_id INTEGER,
      service_name TEXT,
      provider_order_id TEXT,
      link TEXT,
      quantity INTEGER,
      charge NUMERIC(14,2),
      status TEXT DEFAULT 'Pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

    await db(`
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS service_name TEXT;
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS provider_order_id TEXT;
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS start_count TEXT;
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS remains TEXT
  `);
  

  await db(`
    CREATE TABLE IF NOT EXISTS payments(
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      amount NUMERIC(14,2),
      utr TEXT,
      status TEXT DEFAULT 'Pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await db(`
    CREATE TABLE IF NOT EXISTS tickets(
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      message TEXT,
      status TEXT DEFAULT 'Open',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await db(`
    CREATE TABLE IF NOT EXISTS refunds(
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      amount NUMERIC(14,2),
      reason TEXT,
      status TEXT DEFAULT 'Pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await db(`
    ALTER TABLE refunds ADD COLUMN IF NOT EXISTS funds_reserved BOOLEAN DEFAULT FALSE
  `);

  await db(`
    CREATE TABLE IF NOT EXISTS panel_settings(
      setting_key TEXT PRIMARY KEY,
      setting_value TEXT NOT NULL
    )
  `);

  await db(`
    CREATE TABLE IF NOT EXISTS user_sessions(
      sid VARCHAR(255) PRIMARY KEY,
      sess JSON NOT NULL,
      expire TIMESTAMPTZ NOT NULL
    )
  `);

  await db(`
    CREATE TABLE IF NOT EXISTS transfers(
      id SERIAL PRIMARY KEY,
      sender_id INTEGER REFERENCES users(id),
      receiver_id INTEGER REFERENCES users(id),
      amount NUMERIC(14,2) NOT NULL,
      status TEXT DEFAULT 'Completed',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await db(`
    CREATE TABLE IF NOT EXISTS referrals(
      id SERIAL PRIMARY KEY,
      referrer_id INTEGER REFERENCES users(id),
      referred_user_id INTEGER REFERENCES users(id),
      bonus NUMERIC(14,2) DEFAULT 0,
      status TEXT DEFAULT 'Pending',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(referred_user_id)
    )
  `);

  await db(`
    CREATE TABLE IF NOT EXISTS user_api_logs(
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      action TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await db(`
    CREATE INDEX IF NOT EXISTS user_sessions_expire_idx
    ON user_sessions(expire)
  `);

  await db(`
    INSERT INTO panel_settings(setting_key,setting_value)
    VALUES
      ('provider_enabled','true'),
      ('services_enabled','true'),
      ('referral_enabled','true'),
      ('referral_bonus','5'),
      ('terms_text','Please use our services responsibly.'),
      ('rules_text','Do not use our services for illegal activities.')
    ON CONFLICT(setting_key) DO NOTHING
  `);

  await db(`
    UPDATE users SET referral_code='ROYAL'||UPPER(SUBSTRING(MD5(RANDOM()::TEXT),1,8))
    WHERE referral_code IS NULL
  `);

  await db(`
    CREATE UNIQUE INDEX IF NOT EXISTS users_referral_code_unique
    ON users(referral_code) WHERE referral_code IS NOT NULL
  `);

  await db(`
    CREATE UNIQUE INDEX IF NOT EXISTS users_api_key_unique
    ON users(api_key) WHERE api_key IS NOT NULL
  `);

  await db(`
    DELETE FROM services a USING services b
    WHERE a.id>b.id AND a.provider_id IS NOT NULL
    AND a.provider_source=b.provider_source
    AND a.provider_id=b.provider_id
  `);

  await db(`
    CREATE UNIQUE INDEX IF NOT EXISTS services_provider_unique
    ON services(provider_source,provider_id)
    WHERE provider_id IS NOT NULL
  `);

  const existing = await db(
    "SELECT id,name,category,provider_source FROM services"
  );

  for (const s of existing.rows) {
    // Keep manually added services unchanged during every server restart.
    if (s.provider_source !== "socialadd") continue;

    const group = isInstagramService(s.name, s.category)
      ? getInstagramGroup(s.name, s.category) : null;

    if (group && INSTAGRAM_GROUPS.includes(group)) {
      await db(
        "UPDATE services SET category='Instagram',service_group=$1 WHERE id=$2",
        [group, s.id]
      );
    } else {
      await db("UPDATE services SET active=FALSE WHERE id=$1", [s.id]);
    }
  }

  if (ADMIN_EMAIL) {
    await db("UPDATE users SET is_admin=TRUE WHERE LOWER(email)=LOWER($1)", [ADMIN_EMAIL]);
  }

  if (ADMIN_USERNAME && ADMIN_PASSWORD) {
    const old = await db("SELECT id FROM users WHERE username=$1", [ADMIN_USERNAME]);

    if (!old.rows.length) {
      const hash = await bcrypt.hash(ADMIN_PASSWORD, 12);
      await db(
        `INSERT INTO users(username,email,password_hash,password,is_admin,referral_code)
         VALUES($1,$2,$3,$3,TRUE,$4) ON CONFLICT(username) DO NOTHING`,
        [ADMIN_USERNAME, ADMIN_EMAIL || null, hash, referralCode()]
      );
    }
  }

  console.log("Database ready");
}

/* SETTINGS */

async function setting(k) {
  const r = await db(
    "SELECT setting_value FROM panel_settings WHERE setting_key=$1", [k]
  );
  return r.rows[0]?.setting_value || "false";
}

async function setSetting(k, v) {
  await db(
    `INSERT INTO panel_settings(setting_key,setting_value)
     VALUES($1,$2) ON CONFLICT(setting_key)
     DO UPDATE SET setting_value=EXCLUDED.setting_value`,
    [k, String(v)]
  );
}

/* AUTH */

function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect("/login");
  next();
}

async function requireAdmin(req, res, next) {
  try {
    if (!req.session.user?.id) {
      return res.status(403).send("Admin access required");
    }

    const r = await db("SELECT is_admin FROM users WHERE id=$1", [req.session.user.id]);

    if (!r.rows[0]?.is_admin) {
      req.session.user.is_admin = false;
      return res.status(403).send("Admin access required");
    }

    req.session.user.is_admin = true;
    next();
  } catch (e) {
    next(e);
  }
}

function createUserSession(req, user, res, remember = true) {
  req.session.regenerate(err => {
    if (err) return res.status(500).send("Session error");

    req.session.user = {
      id: user.id,
      username: user.username,
      email: user.email,
      is_admin: Boolean(user.is_admin)
    };

    req.session.cookie.maxAge = remember ? 7 * 86400000 : null;

    req.session.save(err => {
      if (err) return res.status(500).send("Session save error");
      res.redirect(user.is_admin ? "/admin" : "/services");
    });
  });
}

/* PAGE TEMPLATE */

function page(title, body, user = null) {
  const isAdmin = Boolean(user?.is_admin);

  const adminMenu = isAdmin ? `
    <div class="menu-title">ADMIN PANEL</div>
    <a class="menu-link" href="/admin">▦ Dashboard</a>
    <a class="menu-link" href="/admin/users">♟ Users Management</a>
    <a class="menu-link" href="/admin/services">▦ Services Management</a>
    <a class="menu-link" href="/admin/orders">🛒 Orders Management</a>
    <a class="menu-link" href="/admin/payments">▣ Add Funds / Payments</a>
    <a class="menu-link" href="/admin/refunds">↩ Refund Management</a>
    <a class="menu-link" href="/admin/transactions">⇄ Transactions History</a>
    <a class="menu-link" href="/admin/transfers">💸 Transfer History</a>
    <a class="menu-link" href="/admin/referrals">🎁 Referral Management</a>
    <a class="menu-link" href="/admin/provider">☁ API Provider</a>
    <a class="menu-link" href="/admin/reports">▥ Reports & Analytics</a>
    <a class="menu-link" href="/admin/settings">⚙ Website Settings</a>
    <a class="menu-link" href="/admin/support">☏ Support Messages</a>
    <a class="menu-link" href="/services">↗ Customer Panel</a>
    <a class="menu-link" href="/logout">⇥ Logout</a>
  ` : "";

  const customerNav = user ? `
    <div class="customer-drawer" id="customerDrawer">
      <div class="drawer-head">
        <div class="drawer-logo">
  <span class="assuu-brand">assuusmmpanel.in</span>
</div>
        <div class="drawer-user">${esc(user.username)}</div>
      </div>
      <a href="/services">🏠 New Order</a>
      <a href="/orders">📦 My Orders</a>
      <a href="/service-list">🛠 Services</a>
      <a href="/funds">💳 Add Funds</a>
      <a href="/api">🔑 API / API Key</a>
      <a href="/refer">🎁 Refer & Earn</a>
      <a href="/transfer">💸 Transfer Funds</a>
      <a href="/account">👤 Account</a>
      <a href="/terms">📄 Terms & Conditions</a>
      <a href="/rules">📋 Rules</a>
      <a href="/refund">↩ Refund Request</a>
      <a href="/support">🎧 Support</a>
      ${user.is_admin ? '<a href="/admin">⚙ Admin Panel</a>' : ""}
      <a href="/logout">↪ Logout</a>
    </div>
    <div class="drawer-overlay" id="drawerOverlay" onclick="closeCustomerMenu()"></div>
  ` : "";
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="google-site-verification" content="6gIhYNuSl7qWj9i0Q03Ok4qw4OUPOb3hjLMJkFVRCD0" />
<meta name="theme-color" content="${user && !isAdmin ? "#159b55" : "#101b38"}">
<title>${esc(title)} | Digital Marketing Agency India</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#f2f4ff;color:#101b38;font-family:Arial,sans-serif}
a{text-decoration:none;color:#155eef}
button{cursor:pointer;border:0;border-radius:8px;padding:11px 16px;background:#155eef;color:white;font-weight:bold}
button:hover{opacity:.88}
input,select,textarea{width:100%;padding:12px;border:1px solid #d5dced;border-radius:8px;margin:5px 0 12px;font-size:14px;background:#fff;color:#17213c}
label{font-weight:bold;font-size:13px;display:block;margin-top:8px}
.topbar{height:70px;background:#fff;border-bottom:1px solid #e6e9f3;display:flex;align-items:center;justify-content:space-between;padding:0 20px;position:sticky;top:0;z-index:20}
.brand{font-size:22px;font-weight:900;color:#fff;line-height:1.15}
.brand span{color:#ff3737}
.admin-shell{display:flex;min-height:calc(100vh - 70px)}
.sidebar{width:258px;background:#101b38;color:white;padding:18px 13px;flex-shrink:0}
.sidebar-logo{padding:10px 10px 25px;border-bottom:1px solid #ffffff20;margin-bottom:12px}
.menu-title{font-size:10px;letter-spacing:1.5px;color:#a7b4d1;font-weight:bold;padding:16px 10px 7px}
.menu-link{display:block;padding:12px 11px;border-radius:9px;color:#e7edff;margin:3px 0;font-size:13px;font-weight:600}
.menu-link:hover,.menu-link.active{background:#155eef;color:white}
.admin-content{flex:1;min-width:0;padding:25px}
.admin-heading{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:22px}
.admin-heading h1{margin:0;font-size:27px}
.admin-heading p{margin:7px 0;color:#66738f;font-size:13px}
.card{background:white;border:1px solid #e5e9f4;border-radius:13px;padding:18px;margin:12px 0;box-shadow:0 3px 12px #17213c0a}
.stat-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:15px}
.stat-card{color:white;border-radius:13px;padding:20px;min-height:120px}
.stat-card .number{font-size:27px;font-weight:900;margin:12px 0 4px}
.blue{background:linear-gradient(135deg,#2386ff,#0649ed)}
.purple{background:linear-gradient(135deg,#ca36f5,#8211df)}
.green{background:linear-gradient(135deg,#09c87b,#008b5a)}
.orange{background:linear-gradient(135deg,#ff9b08,#f34d0b)}
.content-grid{display:grid;grid-template-columns:1fr 1.6fr;gap:14px}
.bottom-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}
.panel-title{font-size:17px;font-weight:800;margin:0 0 16px}
.table-wrap{width:100%;overflow-x:auto}
table{border-collapse:collapse;width:100%;min-width:560px;font-size:13px}
th,td{text-align:left;padding:12px 10px;border-bottom:1px solid #edf0f6}
th{color:#62708d;background:#f8f9fd;white-space:nowrap}
.badge{display:inline-block;padding:5px 9px;border-radius:20px;background:#e9f9f0;color:#07975b;font-size:11px;font-weight:bold}
.badge.pending{background:#fff3d9;color:#d17a00}
.badge.failed{background:#ffebeb;color:#d43d3d}
.notice{padding:14px;background:#edf8ff;color:#155eef;border-radius:9px;margin:12px 0}
.muted{color:#74809b;font-size:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.form-card{max-width:650px;margin:20px auto}
.customer-main{max-width:900px;margin:22px auto;padding:0 12px 100px}
.social-float{position:fixed;right:14px;bottom:14px;display:flex;gap:9px;z-index:30}
.social-float-btn{width:45px;height:45px;border-radius:50%;display:flex;align-items:center;justify-content:center;color:white;font-weight:bold}
.wa{background:#25d366}.tg{background:#229ed9}
.chart-box{height:190px;position:relative;padding:10px}
.chart-box svg{width:100%;height:100%}
.progress{height:9px;border-radius:20px;background:#e8edf5;overflow:hidden;margin:10px 0}
.progress span{display:block;height:100%;background:#0ab879}
.mobile-menu{display:none}
.customer-topbar{height:66px;background:#fff;display:flex;align-items:center;justify-content:space-between;padding:0 17px;border-bottom:1px solid #e8eee9;position:sticky;top:0;z-index:50}
.customer-brand{font-weight:900;color:#159b55;font-size:19px;letter-spacing:.3px}
.dma-logo {
  width: 175px;
  height: 55px;
  object-fit: contain;
  display: block;
}

.auth-logo img {
  width: 220px;
  max-width: 100%;
  height: 120px;
  object-fit: contain;
}

.drawer-logo img {
  width: 190px;
  max-width: 100%;
  height: 100px;
  object-fit: contain;
}

.hamburger{width:43px;height:43px;border-radius:12px;background:#eaf8ef;color:#159b55;font-size:24px;display:flex;align-items:center;justify-content:center;padding:0}
.customer-user{font-size:12px;color:#53645a;font-weight:bold}
.customer-drawer{position:fixed;top:0;left:-290px;width:280px;height:100vh;background:#fff;z-index:100;padding:0 15px 25px;box-shadow:8px 0 30px #0002;transition:left .25s;overflow:auto}
.customer-drawer.open{left:0}
.drawer-head{background:#159b55;color:#fff;padding:25px 16px;margin:0 -15px 12px;border-radius:0 0 18px 18px}
.drawer-logo{font-weight:900;font-size:20px}
.drawer-user{font-size:13px;margin-top:8px;opacity:.9}
.customer-drawer>a{display:block;padding:13px 12px;color:#273b2e;border-radius:10px;font-size:14px;font-weight:700;margin:4px 0}
.customer-drawer>a:hover{background:#eaf8ef;color:#159b55}
.drawer-overlay{display:none;position:fixed;inset:0;background:#0007;z-index:90}
.drawer-overlay.show{display:block}
.customer-main .card{border:1px solid #e5eee7;border-radius:16px;box-shadow:0 5px 22px #163c2110}
.customer-main h2{color:#1b3826}
.customer-main button{background:#159b55;border-radius:10px}
.customer-main input:focus,.customer-main select:focus,.customer-main textarea:focus{outline:2px solid #b9e9ca;border-color:#159b55}
.customer-main .notice{background:#effaf2;color:#167a40}
.auth-page{min-height:calc(100vh - 66px);display:flex;align-items:center;justify-content:center;padding:22px 12px;background:linear-gradient(180deg,#f3fff6,#f7faf7)}
.auth-card{width:100%;max-width:440px;background:#fff;border:1px solid #e4eee6;border-radius:22px;padding:27px 23px;box-shadow:0 12px 40px #164d2810}
.auth-logo{text-align:center;font-size:27px;font-weight:900;color:#159b55;margin:4px 0 18px}
.auth-title{text-align:center;font-size:25px;font-weight:900;color:#1c3425;margin:0 0 7px}
.auth-subtitle{text-align:center;color:#819087;font-size:13px;margin:0 0 23px}
.auth-card label{color:#344c3b;font-size:13px}
.auth-card input{border-radius:11px;padding:14px;border-color:#dce9df;margin:7px 0 13px}
.auth-submit{width:100%;background:#159b55!important;padding:14px!important;border-radius:11px!important;font-size:15px}
.auth-google{display:flex;align-items:center;justify-content:center;gap:10px;border:1px solid #dce8df;border-radius:11px;padding:13px;color:#304638;font-weight:700;margin-top:14px}
.auth-bottom{text-align:center;font-size:13px;color:#66766b;margin:19px 0 0}
.auth-bottom a,.forgot-link{color:#159b55;font-weight:800}
.auth-options{display:flex;justify-content:space-between;align-items:center;gap:10px;margin:0 0 16px;font-size:12px}
.remember{display:flex;align-items:center;gap:7px;color:#617167;font-weight:500}
.remember input{width:auto;margin:0}
.captcha-box{padding:12px;background:#effaf2;border-radius:10px;margin:5px 0 12px;color:#277442;font-weight:bold}
.terms-line{display:flex;align-items:flex-start;gap:8px;font-size:12px;color:#66766b;margin:8px 0 15px}
.terms-line input{width:auto;margin:2px 0 0}
.auth-divider{display:flex;align-items:center;gap:12px;color:#9aa69d;font-size:12px;margin:17px 0}
.auth-divider:before,.auth-divider:after{content:"";height:1px;background:#e6eee8;flex:1}
.auth-footer{text-align:center;font-size:11px;color:#9aa69d;margin-top:22px}
body:has(.dashboard-wrap){background:#20b3c7}
.customer-main:has(.dashboard-wrap){max-width:none;width:100%;margin:0 auto;padding:16px 18px 100px}
.dashboard-wrap{max-width:960px;margin:0 auto}
.customer-welcome{background:#fff;color:#111;border-radius:35px;padding:45px 20px;margin-bottom:55px;text-align:center}
.customer-welcome h2{display:none}
.bonus-line{font-size:clamp(22px,4vw,34px);font-weight:900;line-height:1.4;color:#080808;margin:0 0 28px}
.bonus-line strong{color:#32b879}
.bonus-line span{display:block;color:#c94d43}
.dashboard-buttons{display:flex;justify-content:center;gap:18px;flex-wrap:wrap}
.dashboard-buttons a{background:linear-gradient(120deg,#55b7e8,#409ed0);color:white;padding:18px 35px;border-radius:50px;font-size:22px;font-family:cursive;box-shadow:0 10px 20px #55c98a55}
.dashboard-stats{display:grid;gap:40px}
.dashboard-stat{background:#fff;border-radius:35px;min-height:250px;padding:35px 12%;display:flex;align-items:center;gap:10%;box-shadow:0 8px 22px #087b8c20}
.dashboard-icon{font-size:76px;min-width:100px;text-align:center;color:#123c43}
.customer-main .dashboard-stat-info h2{font-size:42px;color:#073b43!important;margin:0 0 35px}
.dashboard-stat-info p{font-size:28px;color:#52616d;margin:0}
@media(max-width:600px){
.customer-welcome{padding:38px 15px}
.dashboard-buttons{gap:12px}
.dashboard-buttons a{padding:15px 23px;font-size:19px}
.dashboard-stat{min-height:190px;padding:25px 7%;gap:5%}
.dashboard-icon{font-size:55px;min-width:65px}
.customer-main .dashboard-stat-info h2{font-size:29px;margin-bottom:25px}
.dashboard-stat-info p{font-size:21px}
}
@media(max-width:700px){
.admin-shell{display:block}.sidebar{width:100%;display:none}.sidebar.show{display:block}
.admin-content{padding:14px}.admin-heading h1{font-size:22px}
.stat-grid{gap:8px}.stat-card{padding:13px;min-height:110px}
.stat-card .number{font-size:23px}.content-grid,.bottom-grid{grid-template-columns:1fr}
.mobile-menu{display:inline-block}.topbar{height:60px;padding:0 12px}
.customer-main{margin:14px auto;padding:0 10px 100px}.auth-card{padding:24px 19px}
}
</style>
</head>
<body>
${user && !isAdmin ? `
<header class="customer-topbar">
  <button class="hamburger" onclick="openCustomerMenu()">☰</button>
  <a class="assuu-brand" href="/services">
  assuusmmpanel.in
</a>
  <span class="customer-user">${esc(user.username)}</span>
</header>
${customerNav}
<main class="customer-main">${body}</main>
` : isAdmin ? `
<header class="topbar">
  <a href="/admin" class="assuu-brand">
  assuusmmpanel.in
</a>
  <span>${esc(user.username)} · Admin</span>
  <button class="mobile-menu" onclick="document.getElementById('sidebar').classList.toggle('show')">☰</button>
</header>
<div class="admin-shell">
<aside class="sidebar" id="sidebar">
<div class="sidebar-logo" style="text-align:center;">
  <span class="assuu-brand">assuusmmpanel.in</span>
</div>
  ${adminMenu}
  <div class="card" style="background:#172d61;color:white">
    <b>Need Help?</b>
    <a href="${esc(WHATSAPP_LINK)}" target="_blank" style="display:block;background:#155eef;color:white;padding:10px;border-radius:8px;text-align:center">WhatsApp Support</a>
  </div>
</aside>
<section class="admin-content">${body}</section>
</div>
` : `
<header class="customer-topbar">
  <a class="assuu-brand" href="/login">
    assuusmmpanel.in
  </a>
</header>${body}
`}
${user ? socialSupportLinks() : ""}
<script>
function openCustomerMenu(){
 document.getElementById('customerDrawer')?.classList.add('open');
 document.getElementById('drawerOverlay')?.classList.add('show');
}
function closeCustomerMenu(){
 document.getElementById('customerDrawer')?.classList.remove('open');
 document.getElementById('drawerOverlay')?.classList.remove('show');
}
</script>
</body>
</html>`;
}

/* API PROVIDER */

async function providerRequest(params) {
  if (!PROVIDER_KEY) throw new Error("SocialAdd API key missing");

  const body = new URLSearchParams({ key: PROVIDER_KEY, ...params });

  const response = await fetch(PROVIDER_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
    signal: AbortSignal.timeout(30000)
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok || data.error) {
    throw new Error(data.error || `Provider HTTP ${response.status}`);
  }

  return data;
}

async function syncProviderOrder(order) {
  if (!order.provider_order_id) return;

  const data = await providerRequest({
    action: "status",
    order: String(order.provider_order_id)
  });

  if (!data.status) {
    throw new Error("Provider status missing");
  }

  await db(
    `UPDATE orders
     SET status=$1,
         start_count=$2,
         remains=$3
     WHERE id=$4`,
    [
      String(data.status),
      data.start_count ?? null,
      data.remains ?? null,
      order.id
    ]
  );
}



/* GOOGLE SEO - SITEMAP AND ROBOTS */

const PUBLIC_SITE_URL = "https://assuusmmpanel.in";

app.get("/robots.txt", (req, res) => {
  res.status(200).type("text/plain").send(
    "User-agent: *\n" +
    "Allow: /\n" +
    "Disallow: /admin\n" +
    "Disallow: /services\n" +
    "Disallow: /funds\n" +
    "Disallow: /api\n" +
    "Disallow: /account\n" +
    "Disallow: /support\n" +
    "Disallow: /refund\n" +
    "Disallow: /transfer\n" +
    "Sitemap: " + PUBLIC_SITE_URL + "/sitemap.xml\n"
  );
});

app.get("/sitemap.xml", (req, res) => {
  const today = new Date().toISOString().slice(0, 10);

  const pages = [
    "/",
    "/login",
    "/register"
  ];

  const urls = pages.map(path =>
    `<url>
      <loc>${PUBLIC_SITE_URL}${path}</loc>
      <lastmod>${today}</lastmod>
    </url>`
  ).join("");

  res.status(200).type("application/xml").send(
    `<?xml version="1.0" encoding="UTF-8"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      ${urls}
    </urlset>`
  );
});


/* ASSU PREMIUM HOME PAGE */

app.get("/", (req, res) => {

  if (req.session.user) {
    return res.redirect(
      req.session.user.is_admin ? "/admin" : "/services"
    );
  }

  res.send(page("ASSU SMM PANEL", `

    <style>
      .customer-topbar {
        display: none !important;
      }

      .assu-home {
        background: #06152b;
        color: white;
        min-height: 100vh;
        font-family: Arial, sans-serif;
      }

      .assu-nav {
        min-height: 75px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 12px 5%;
        border-bottom: 1px solid #ffffff18;
        gap: 15px;
      }

      .assu-logo {
        display: flex;
        align-items: center;
        gap: 10px;
        font-size: 23px;
        font-weight: 900;
      }

      .assu-logo-icon {
        background: #08c9ec;
        color: #06152b;
        width: 43px;
        height: 43px;
        display: grid;
        place-items: center;
        border-radius: 13px;
        font-size: 25px;
      }

      .assu-logo small {
        display: block;
        font-size: 10px;
        letter-spacing: 2px;
        color: #16d9f5;
      }

      .assu-links {
        display: flex;
        align-items: center;
        gap: 25px;
      }

      .assu-links a {
        color: white;
        font-size: 14px;
        font-weight: 700;
      }

      .assu-auth {
        display: flex;
        gap: 10px;
      }

      .assu-auth a,
      .assu-hero-btn {
        padding: 13px 22px;
        border-radius: 13px;
        font-weight: 800;
      }

      .assu-login {
        border: 1px solid #16c9ed;
        color: white !important;
      }

      .assu-signup,
      .assu-hero-btn.primary {
        background: linear-gradient(120deg,#04d9f5,#0786ff);
        color: #06152b !important;
      }

      .assu-hero {
        display: grid;
        grid-template-columns: 1.1fr .9fr;
        align-items: center;
        min-height: 460px;
        padding: 55px 5%;
        gap: 25px;
      }

      .assu-hero h1 {
        font-size: clamp(35px,5vw,58px);
        line-height: 1.12;
        margin: 15px 0;
        font-weight: 900;
      }

      .assu-hero h1 span {
        color: #08d7f4;
      }

      .assu-tag {
        color: #18d9f4;
        font-size: 21px;
        font-weight: 900;
      }

      .assu-hero p {
        color: #d1e0f5;
        font-size: 17px;
        line-height: 1.8;
        max-width: 530px;
      }

      .assu-hero-actions {
        display: flex;
        gap: 13px;
        flex-wrap: wrap;
        margin-top: 27px;
      }

      .assu-hero-btn.secondary {
        border: 1px solid #168ab9;
        color: white !important;
      }

      .assu-art {
        min-height: 300px;
        display: flex;
        align-items: center;
        justify-content: center;
        flex-wrap: wrap;
        gap: 20px;
        background:
          radial-gradient(circle,#075a9b55,transparent 70%);
      }

      .assu-social-icon {
        width: 90px;
        height: 90px;
        display: grid;
        place-items: center;
        font-size: 48px;
        border-radius: 25px;
        background: #102b4c;
        border: 1px solid #0bd8f4;
        box-shadow: 0 0 25px #00c8ff55;
      }

      .assu-benefits {
        display: grid;
        grid-template-columns: repeat(4,1fr);
        gap: 15px;
        padding: 22px 5%;
        border-top: 1px solid #ffffff18;
      }

      .assu-benefit {
        text-align: center;
        padding: 17px 8px;
        color: white;
        font-weight: 700;
        background: #102441;
        border-radius: 13px;
      }

      .assu-benefit span {
        color: #16d9f5;
        font-size: 23px;
        margin-right: 7px;
      }

      .assu-home-footer {
        text-align: center;
        color: #8ca8c5;
        padding: 25px 10px;
        font-size: 12px;
      }

      @media(max-width:750px) {
        .assu-nav {
          flex-wrap: wrap;
        }

        .assu-links {
          order: 3;
          width: 100%;
          justify-content: center;
          gap: 16px;
          flex-wrap: wrap;
        }

        .assu-links a {
          font-size: 12px;
        }

        .assu-hero {
          grid-template-columns: 1fr;
          padding: 40px 20px;
          text-align: center;
        }

        .assu-hero p {
          margin-left: auto;
          margin-right: auto;
        }

        .assu-hero-actions {
          justify-content: center;
        }

        .assu-art {
          min-height: 210px;
        }

        .assu-social-icon {
          width: 65px;
          height: 65px;
          font-size: 34px;
        }

        .assu-benefits {
          grid-template-columns: repeat(2,1fr);
          padding: 15px;
        }
      }

      @media(max-width:400px) {
        .assu-auth a {
          padding: 10px;
          font-size: 12px;
        }

        .assu-hero h1 {
          font-size: 35px;
        }
      }
    </style>

    <div class="assu-home">

      <header class="assu-nav">

        <div class="assu-logo">
          <div class="assu-logo-icon">A</div>
          <div>
            ASSU
            <small>SMM PANEL</small>
          </div>
        </div>

        <nav class="assu-links">
          <a href="/">Home</a>
          <a href="/service-list">Services</a>
          <a href="/api">API</a>
          <a href="/terms">F.A.Q</a>
          <a href="/support">Contact</a>
        </nav>

        <div class="assu-auth">
          <a class="assu-login" href="/login">Login</a>
          <a class="assu-signup" href="/register">Sign Up</a>
        </div>

      </header>

      <section class="assu-hero">

        <div>

          <div class="assu-tag">ASSU SMM PANEL</div>

          <h1>
            Grow Your Social Media
            <span>Faster & Easier</span>
          </h1>

          <p>
            Buy Instagram Followers, YouTube Views,
            TikTok Likes and More — at the Best Prices!
          </p>

          <div class="assu-hero-actions">
            <a class="assu-hero-btn primary" href="/register">
              Get Started →
            </a>

            <a class="assu-hero-btn secondary" href="/login">
              Learn More
            </a>
          </div>

        </div>

        <div class="assu-art">
          <div class="assu-social-icon">📸</div>
          <div class="assu-social-icon">▶️</div>
          <div class="assu-social-icon">🎵</div>
          <div class="assu-social-icon">✈️</div>
        </div>

      </section>

      <section class="assu-benefits">

        <div class="assu-benefit">
          <span>⚡</span> Instant Delivery
        </div>

        <div class="assu-benefit">
          <span>🛡️</span> 100% Safe
        </div>

        <div class="assu-benefit">
          <span>🎧</span> 24/7 Support
        </div>

        <div class="assu-benefit">
          <span>⭐</span> Best Prices
        </div>

      </section>

      <footer class="assu-home-footer">
        © ${new Date().getFullYear()} ASSU SMM PANEL.
        All Rights Reserved.
      </footer>

    </div>

  `));
});


/* LOGIN */

app.get("/login", (req, res) => {
  if (req.session.user) {
    return res.redirect(req.session.user.is_admin ? "/admin" : "/services");
  }

  res.send(page("Login", `
    <div class="auth-page"><div class="auth-card">
      <div class="auth-logo">
  <span class="assuu-brand">assuusmmpanel.in</span>
</div>
      <h1 class="auth-title">Welcome Back!</h1>
      <p class="auth-subtitle">Sign in to continue to your account</p>
      <form method="POST" action="/login">
        <label>Username or Email</label>
        <input name="email" placeholder="Enter username or email" required>
        <label>Password</label>
        <input name="password" type="password" placeholder="Enter your password" required>
        <div class="auth-options">
          <label class="remember"><input type="checkbox" name="remember" checked> Remember me</label>
          <a class="forgot-link" href="/forgot-password">Forgot Password?</a>
        </div>
        <button class="auth-submit">Sign In</button>
      </form>
      <div class="auth-divider">OR</div>
      <a class="auth-google" href="/auth/google">G &nbsp; Continue with Google</a>
      <p class="auth-bottom">Don't have an account? <a href="/register">Get Started!</a></p>
      <div class="auth-footer">Secure Login · Digital Marketing Agency India</div>
    </div></div>
  `));
});

app.post("/login", async (req, res, next) => {
  try {
    const identity = String(req.body.email || "").trim();

    const r = await db(
      `SELECT * FROM users
       WHERE LOWER(email)=LOWER($1) OR LOWER(username)=LOWER($1) LIMIT 1`,
      [identity]
    );

    const u = r.rows[0];
    const hash = u?.password_hash || u?.password;

    if (!u || !hash ||
        !await bcrypt.compare(String(req.body.password || ""), hash)) {
      return res.status(401).send(page("Login", `
        <div class="auth-page"><div class="auth-card">
          ${message("Invalid username/email or password.")}
          <a href="/login">Back to Login</a>
        </div></div>
      `));
    }

    createUserSession(req, u, res, req.body.remember === "on");
  } catch (e) { next(e); }
});

/* FORGOT PASSWORD */

app.get("/forgot-password", (req, res) => {
  res.send(page("Forgot Password", `
    <div class="auth-page"><div class="auth-card">
      <div class="auth-logo">
  <span class="assuu-brand">assuusmmpanel.in</span>
</div>
      <h2 class="auth-title">Forgot Password?</h2>
      <p class="auth-subtitle">Contact our support team to recover your account.</p>
      <a class="auth-submit" style="display:block;text-align:center;color:white;padding:14px" href="${esc(WHATSAPP_LINK)}">Contact WhatsApp Support</a>
      <p class="auth-bottom"><a href="/login">Back to Sign In</a></p>
    </div></div>
  `));
});

/* REGISTER */

app.get("/register", (req, res) => {
  if (req.session.user) return res.redirect("/services");
  const question = captchaQuestion(req);

  res.send(page("Register", `
    <div class="auth-page"><div class="auth-card">
      <div class="auth-logo">
  <span class="assuu-brand">assuusmmpanel.in</span>
</div>

      <h1 class="auth-title">Get Started!</h1>
      <p class="auth-subtitle">Create your account and start using our services</p>
      <form method="POST" action="/register">
        <label>Username</label>
        <input name="username" required maxlength="100">
        <label>Email Address</label>
        <input name="email" type="email" required maxlength="200">
        <label>Password</label>
        <input name="password" type="password" minlength="6" required>
        <label>Confirm Password</label>
        <input name="confirmPassword" type="password" minlength="6" required>
        <label>Referral Code (Optional)</label>
        <input name="referral_code" placeholder="Enter referral code">
        <label>Security Check</label>
        <div class="captcha-box">Solve this: ${esc(question)}</div>
        <input name="captcha" type="number" required placeholder="Enter answer">
        <label class="terms-line">
          <input type="checkbox" name="terms" required>
          <span>I agree to the Terms and Conditions.</span>
        </label>
        <button class="auth-submit">Create Account</button>
      </form>
      <div class="auth-divider">OR</div>
      <a class="auth-google" href="/auth/google">G &nbsp; Continue with Google</a>
      <p class="auth-bottom">Already have an account? <a href="/login">Sign In</a></p>
    </div></div>
  `));
});

app.post("/register", async (req, res, next) => {
  try {
    const username = String(req.body.username || "").trim();
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    const confirmPassword = String(req.body.confirmPassword || "");
    const captcha = String(req.body.captcha || "");
    const expectedCaptcha = String(req.session.captchaAnswer || "");
    const refCode = String(req.body.referral_code || "").trim().toUpperCase();

    delete req.session.captchaAnswer;

    if (!expectedCaptcha || captcha !== expectedCaptcha) {
      return res.status(400).send(page("Register", message("Incorrect security answer. Please try again.")));
    }

    if (!username || !email || password.length < 6 ||
        username.length > 100 || email.length > 200) {
      return res.status(400).send("Invalid registration details");
    }

    if (password !== confirmPassword) {
      return res.status(400).send("Passwords do not match");
    }

    if (req.body.terms !== "on") {
      return res.status(400).send("Please accept Terms and Conditions.");
    }

    let referrer = null;

    if (refCode) {
      const rr = await db(
        "SELECT id FROM users WHERE UPPER(referral_code)=UPPER($1)",
        [refCode]
      );
      if (!rr.rows.length) {
        return res.status(400).send("Invalid referral code");
      }
      referrer = rr.rows[0].id;
    }

    const hash = await bcrypt.hash(password, 12);
    const code = referralCode();

    const r = await db(
      `INSERT INTO users(username,email,password_hash,password,referral_code,referred_by)
       VALUES($1,$2,$3,$3,$4,$5) RETURNING *`,
      [username, email, hash, code, referrer]
    );

    if (referrer) {
      await db(
        `INSERT INTO referrals(referrer_id,referred_user_id,bonus,status)
         VALUES($1,$2,0,'Pending') ON CONFLICT(referred_user_id) DO NOTHING`,
        [referrer, r.rows[0].id]
      );
    }

    createUserSession(req, r.rows[0], res, true);
  } catch (e) {
    if (e.code === "23505") {
      return res.status(400).send(page("Register", message("Username or email already exists.")));
    }
    next(e);
  }
});
/* GOOGLE LOGIN */

app.get("/auth/google", (req, res) => {
  if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET || !APP_URL) {
    return res.status(503).send("Google Login environment settings are missing");
  }

  const state = crypto.randomBytes(24).toString("hex");
  req.session.googleState = state;

  req.session.save(err => {
    if (err) return res.status(500).send("Could not start Google Login");

    res.redirect(googleClient.generateAuthUrl({
      access_type: "online",
      scope: ["openid", "email", "profile"],
      state
    }));
  });
});

app.get("/auth/google/callback", async (req, res, next) => {
  try {
    if (!req.query.code || req.query.state !== req.session.googleState) {
      return res.status(400).send("Google login state error");
    }

    delete req.session.googleState;

    const { tokens } = await googleClient.getToken(req.query.code);
    if (!tokens.id_token) return res.status(400).send("Google ID token missing");

    const ticket = await googleClient.verifyIdToken({
      idToken: tokens.id_token,
      audience: GOOGLE_CLIENT_ID
    });

    const profile = ticket.getPayload();

    if (!profile?.email || !profile.email_verified) {
      return res.status(400).send("Google email not verified");
    }

    const email = profile.email.toLowerCase();
    let r = await db("SELECT * FROM users WHERE LOWER(email)=LOWER($1) LIMIT 1", [email]);
    let user = r.rows[0];

    if (!user) {
      const base = (profile.name || email.split("@")[0])
        .replace(/[^a-zA-Z0-9_]/g, "").slice(0, 20) || "customer";

      const username = base + "_" + crypto.randomBytes(3).toString("hex");

      r = await db(
        `INSERT INTO users(username,email,google_id,referral_code)
         VALUES($1,$2,$3,$4) RETURNING *`,
        [username, email, profile.sub, referralCode()]
      );
      user = r.rows[0];
    } else if (!user.google_id) {
      await db("UPDATE users SET google_id=$1 WHERE id=$2", [profile.sub, user.id]);
      user.google_id = profile.sub;
    }

    if (ADMIN_EMAIL && email === ADMIN_EMAIL) {
      await db("UPDATE users SET is_admin=TRUE WHERE id=$1", [user.id]);
      user.is_admin = true;
    }

    createUserSession(req, user, res, true);
  } catch (e) { next(e); }
});

app.get("/dashboard", requireLogin, (req, res) => {
  res.redirect(req.session.user.is_admin ? "/admin" : "/services");
});



/* CUSTOMER SERVICES / NEW ORDER */

app.get("/services", requireLogin, async (req, res, next) => {
  try {
    const enabled = await setting("services_enabled");

    const wallet = await db(`
      SELECT
        balance,
        COALESCE((
          SELECT SUM(charge)
          FROM orders
          WHERE user_id = users.id
        ), 0) AS total_spent,
        (
          SELECT COUNT(*)
          FROM orders
          WHERE user_id = users.id
        ) AS panel_orders
      FROM users
      WHERE id=$1
    `, [req.session.user.id]);

    const stats = wallet.rows[0] || {
      balance: 0,
      total_spent: 0,
      panel_orders: 0
    };

    const result = await db(`
      SELECT * FROM services
      WHERE active=TRUE
      ORDER BY category, service_group, id
    `);

    const services = result.rows;

    const categories = [
      ...new Set(services.map(s => s.service_group || s.category))
    ].filter(Boolean);

    const payload = services.map(s => ({
      id: s.id,
      providerId: String(s.provider_id || ""),
      name: s.name,
      group: s.service_group || s.category,
      category: s.category || "",
      description: s.description || "",
      averageTime: s.average_time || "",
      rate: Number(s.rate),
      min: Number(s.min),
      max: Number(s.max)
    }));

    const safePayload = JSON.stringify(payload).replace(/</g, "\\u003c");

    res.send(page("New Order", `
            <style>
        .new-order-card {
          max-width:700px;
          margin:22px auto;
          padding:24px;
          background:#101c35;
          color:#f4f8ff;
          border:1px solid #263b5e;
          border-radius:20px;
          box-shadow:0 12px 35px #00000030;
        }

        .new-order-card h2 {
          color:#ffffff;
          font-size:23px;
          font-weight:800;
          margin:0 0 22px;
        }

        .new-order-card label {
          display:block;
          color:#c7d6ed;
          font-size:13px;
          font-weight:700;
          margin:17px 0 8px;
        }

        .new-order-card input {
          width:100%;
          box-sizing:border-box;
          background:#0b152a;
          color:#ffffff;
          border:1px solid #30496d;
          border-radius:11px;
          padding:13px 14px;
          outline:none;
        }

        .new-order-card input:focus {
          border-color:#20c7df;
          box-shadow:0 0 0 3px #20c7df20;
        }

        .new-order-card input::placeholder {
          color:#8192ad;
        }

        .new-order-card .notice,
        .new-order-card .muted {
          background:#0b152a;
          color:#b9c9e2;
          border:1px solid #263b5e;
          border-radius:10px;
          padding:12px;
          font-size:13px;
        }

        .new-order-card #charge {
          color:#25d5e8;
          font-size:25px;
          margin:12px 0 20px;
        }

        .platform-picker {
          position:relative;
          margin:7px 0 15px;
        }

        .platform-trigger {
          width:100%;
          display:flex;
          align-items:center;
          gap:12px;
          background:#0b152a!important;
          color:#ffffff!important;
          border:1px solid #30496d;
          padding:13px;
          text-align:left;
          border-radius:11px;
        }

        .platform-trigger:disabled {
          opacity:.6;
        }

        .platform-trigger img,
        .platform-option img,
        .service-option img {
          width:30px;
          height:30px;
          object-fit:contain;
          flex-shrink:0;
        }

        .platform-menu,
        .service-menu {
          display:none;
          position:relative;
          width:100%;
          max-height:260px;
          overflow-y:auto;
          background:#101c35;
          border:1px solid #30496d;
          border-radius:11px;
          margin-top:6px;
          padding:5px;
          box-shadow:0 8px 24px #00000040;
        }

        .platform-menu.open,
        .service-menu.open {
          display:block;
        }

        .platform-option,
        .service-option {
          width:100%;
          display:flex;
          align-items:center;
          gap:12px;
          padding:12px;
          background:#101c35!important;
          color:#ffffff!important;
          border-radius:9px;
          text-align:left;
          border-bottom:1px solid #263b5e;
          font-size:13px;
        }

        .platform-option:hover,
        .service-option:hover {
          background:#1b3152!important;
        }

        .service-option-info {
          flex:1;
          min-width:0;
        }

        .service-option-info strong {
          display:block;
          overflow-wrap:anywhere;
          color:#ffffff;
        }

        .service-option-info small {
          display:block;
          color:#9eb2d0;
          margin-top:4px;
        }

        .platform-arrow {
          margin-left:auto;
          font-size:18px;
          color:#25d5e8;
        }

        .platform-logo-fallback {
          width:30px;
          height:30px;
          display:flex;
          align-items:center;
          justify-content:center;
          background:#173453;
          border:1px solid #245778;
          border-radius:8px;
          font-weight:bold;
          color:#25d5e8;
          flex-shrink:0;
        }

        #orderForm button[type="submit"] {
          background:linear-gradient(135deg,#13b8d0,#167de0)!important;
          color:#ffffff!important;
          border:0;
          border-radius:11px;
          padding:14px;
          font-weight:800;
          font-size:15px;
          cursor:pointer;
          box-shadow:0 7px 20px #087da944;
        }

        #orderForm button[type="submit"]:hover {
          filter:brightness(1.1);
        }

        @media(max-width:600px) {
          .new-order-card {
            padding:16px;
            margin:12px auto;
            border-radius:15px;
          }

          .new-order-card h2 {
            font-size:21px;
          }
        }
      </style>
      
<style>
  .assu-dashboard {
    max-width: 1100px;
    margin: 15px auto;
    color: #111827;
  }

  .assu-welcome {
    margin-bottom: 18px;
  }

  .assu-welcome h2 {
    margin: 0 0 6px;
    color: #101b38;
    font-size: 25px;
  }

  .assu-welcome p {
    color: #74809b;
    font-size: 13px;
  }

  .assu-stats {
    display: grid;
    grid-template-columns: repeat(3,minmax(0,1fr));
    gap: 13px;
  }

  .assu-stat {
    background: white;
    border: 1px solid #e7ebf3;
    border-radius: 15px;
    padding: 18px;
    box-shadow: 0 4px 15px #101b380b;
  }

  .assu-stat-icon {
    width: 42px;
    height: 42px;
    display: grid;
    place-items: center;
    background: #e7f5ff;
    border-radius: 12px;
    font-size: 23px;
  }

  .assu-stat h3 {
    font-size: 25px;
    margin: 13px 0 5px;
    color: #101b38;
  }

  .assu-stat p {
    color: #74809b;
    font-size: 13px;
    margin: 0;
  }

  .assu-quick {
    background: white;
    border: 1px solid #e7ebf3;
    border-radius: 15px;
    padding: 18px;
    margin-top: 17px;
  }

  .assu-quick h3 {
    margin: 0 0 15px;
  }

  .assu-actions {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
  }

  .assu-actions a {
    flex: 1;
    min-width: 120px;
    text-align: center;
    padding: 13px;
    border-radius: 10px;
    background: #087cf0;
    color: white;
    font-weight: bold;
  }

  .assu-actions a.funds {
    background: #079b61;
  }

  .assu-bonus {
    margin-top: 17px;
    padding: 20px;
    border-radius: 14px;
    background: linear-gradient(110deg,#087cf0,#20b3c7);
    color: white;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
  }

  .assu-bonus h3 {
    margin: 0 0 5px;
  }

  .assu-bonus p {
    margin: 0;
    font-size: 13px;
  }

  .assu-bonus a {
    background: white;
    color: #0756bd;
    padding: 11px 16px;
    border-radius: 9px;
    font-weight: bold;
    white-space: nowrap;
  }

  @media(max-width:600px) {
    .assu-stats {
      grid-template-columns: repeat(2,minmax(0,1fr));
    }

    .assu-stat {
      padding: 13px;
    }

    .assu-stat h3 {
      font-size: 21px;
    }

    .assu-bonus {
      align-items: flex-start;
      flex-direction: column;
    }
  }
</style>

<div class="assu-dashboard">

  <div class="assu-welcome">
    <h2>Welcome Back, ${esc(req.session.user.username)} 👋</h2>
    <p>Here's your account overview</p>
  </div>

  <div class="assu-stats">

    <div class="assu-stat">
      <div class="assu-stat-icon">💳</div>
      <h3>₹${money(stats.balance)}</h3>
      <p>Wallet Balance</p>
    </div>

    <div class="assu-stat">
      <div class="assu-stat-icon">🛒</div>
      <h3>${Number(stats.panel_orders)}</h3>
      <p>Total Orders</p>
    </div>

    <div class="assu-stat">
      <div class="assu-stat-icon">💰</div>
      <h3>₹${money(stats.total_spent)}</h3>
      <p>Total Spent</p>
    </div>

  </div>

  <div class="assu-quick">
    <h3>Quick Actions</h3>

    <div class="assu-actions">
      <a href="/services">✈ New Order</a>
      <a href="/funds" class="funds">💳 Add Funds</a>
      <a href="/support">🎧 Support</a>
    </div>
  </div>

  <div class="assu-bonus">
    <div>
      <h3>🎁 2% Bonus On Payments</h3>
      <p>Add funds and get extra bonus!</p>
    </div>

    <a href="/funds">Add Funds →</a>
  </div>

</div>


      <div class="new-order-card">
        <h2>New Order</h2>

        ${enabled === "true" ? `
        <form method="POST" action="/order" id="orderForm">

          <label>Search Services</label>
          <input type="search" id="serviceSearch"
            placeholder="Search service...">

          <label>Select Category</label>

          <div class="platform-picker">
            <button type="button" class="platform-trigger"
              id="categoryTrigger">
              <span class="platform-logo-fallback">?</span>
              <span id="categoryLabel">Select Category</span>
              <span class="platform-arrow">⌄</span>
            </button>

            <div class="platform-menu" id="categoryMenu">
              ${categories.map(c => `
                <button type="button" class="platform-option"
                  data-category="${esc(c)}">
                  <span class="platform-logo-fallback">
                    ${esc(String(c).charAt(0).toUpperCase())}
                  </span>
                  <span>${esc(c)}</span>
                </button>
              `).join("")}
            </div>
          </div>

          <input type="hidden" id="categorySelect">

          <label>Select Service</label>

          <div class="platform-picker">
            <button type="button" class="platform-trigger"
              id="serviceTrigger" disabled>
              <span class="platform-logo-fallback">S</span>
              <span id="serviceLabel">Select Category First</span>
              <span class="platform-arrow">⌄</span>
            </button>

            <div class="service-menu" id="serviceMenu"></div>
          </div>

          <input type="hidden" name="service_id"
            id="serviceSelect" required>

          <label>Description</label>
          <div class="notice" id="serviceDescription">
            Select a service.
          </div>

          <label>Average Time</label>
          <div class="notice" id="averageTime">—</div>

          <label>Instagram / Social Media Link</label>
          <input name="link" required maxlength="2000"
            placeholder="Paste your link">

          <label>Quantity</label>
          <input name="quantity" id="quantity"
            type="number" min="1" required>

          <div class="muted" id="quantityLimit"></div>

          <label>Charge</label>
          <h2 id="charge">₹0.00</h2>

          <button type="submit" style="width:100%">
            Submit Order
          </button>

        </form>

        <script>
          const SERVICES=${safePayload};

          const cat=document.getElementById('categorySelect');
          const sel=document.getElementById('serviceSelect');
          const search=document.getElementById('serviceSearch');
          const qty=document.getElementById('quantity');

          const desc=document.getElementById('serviceDescription');
          const avg=document.getElementById('averageTime');
          const lim=document.getElementById('quantityLimit');
          const charge=document.getElementById('charge');

          const categoryMenu=document.getElementById('categoryMenu');
          const serviceMenu=document.getElementById('serviceMenu');

          const categoryTrigger=document.getElementById('categoryTrigger');
          const serviceTrigger=document.getElementById('serviceTrigger');

          const categoryLabel=document.getElementById('categoryLabel');
          const serviceLabel=document.getElementById('serviceLabel');

          let current=null;

          function platformLogo(value) {
            const s=String(value || '').toLowerCase();

            if(s.includes('instagram') || s.includes('insta')) {
              return 'https://cdn.simpleicons.org/instagram/E4405F';
            }
            if(s.includes('youtube')) {
              return 'https://cdn.simpleicons.org/youtube/FF0000';
            }
            if(s.includes('facebook')) {
              return 'https://cdn.simpleicons.org/facebook/1877F2';
            }
            if(s.includes('telegram')) {
              return 'https://cdn.simpleicons.org/telegram/26A5E4';
            }
            if(s.includes('twitter') || s.includes('x ')) {
              return 'https://cdn.simpleicons.org/x/000000';
            }
            if(s.includes('tiktok')) {
              return 'https://cdn.simpleicons.org/tiktok/000000';
            }
            if(s.includes('spotify')) {
              return 'https://cdn.simpleicons.org/spotify/1DB954';
            }
            if(s.includes('linkedin')) {
              return 'https://cdn.simpleicons.org/linkedin/0A66C2';
            }
            return '';
          }

function logoHTML(value) {
  const s = String(value || '').toLowerCase();

  let url = '';

  if (s.includes('instagram') || s.includes('insta')) {
    url = 'https://cdn.simpleicons.org/instagram/E4405F';
  } else if (s.includes('youtube')) {
    url = 'https://cdn.simpleicons.org/youtube/FF0000';
  } else if (s.includes('facebook')) {
    url = 'https://cdn.simpleicons.org/facebook/1877F2';
  } else if (s.includes('telegram')) {
    url = 'https://cdn.simpleicons.org/telegram/26A5E4';
  } else if (s.includes('tiktok')) {
    url = 'https://cdn.simpleicons.org/tiktok/000000';
  } else if (s.includes('spotify')) {
    url = 'https://cdn.simpleicons.org/spotify/1DB954';
  } else if (s.includes('linkedin')) {
    url = 'https://cdn.simpleicons.org/linkedin/0A66C2';
  } else if (s.includes('twitter') || s.includes(' x ')) {
    url = 'https://cdn.simpleicons.org/x/000000';
  }

  if (!url) return '';

  return '<img class="platform-real-logo" src="' + url +
    '" alt="Platform logo">';
}



          function fill() {
            const list=SERVICES.filter(s =>
              (!cat.value || s.group===cat.value) &&
              (!search.value ||
                (s.name+' '+s.providerId+' '+s.group)
                .toLowerCase().includes(search.value.toLowerCase()))
            );

                        serviceMenu.innerHTML=list.map(s =>
              '<button type="button" class="service-option" data-id="'+s.id+'">'+
                logoHTML(s.category+' '+s.name)+
                '<span class="service-option-info">'+
                  '<strong>'+escapeText(s.name)+'</strong>'+
                  '<small>ID: '+escapeText(s.providerId)+' · ₹'+
                    Number(s.rate).toFixed(2)+'/1K</small>'+
                '</span>'+
              '</button>'
            ).join('');

            serviceTrigger.disabled=!list.length;
            serviceLabel.textContent=list.length
              ? 'Select Service ('+list.length+')'
              : 'No Services Available';

            sel.value='';
            current=null;
            info();
          }

          function escapeText(value) {
            return String(value || '').replace(/[&<>"']/g, c => ({
              '&':'&amp;',
              '<':'&lt;',
              '>':'&gt;',
              '"':'&quot;',
              "'":'&#39;'
            })[c]);
          }

          function info() {
            current=SERVICES.find(s =>
              String(s.id)===String(sel.value)
            ) || null;

            if(!current) {
              desc.textContent='Select a service.';
              avg.textContent='—';
              lim.textContent='';
              qty.removeAttribute('min');
              qty.removeAttribute('max');
              charge.textContent='₹0.00';
              return;
            }

            desc.textContent=current.description || 'No description';
            avg.textContent=current.averageTime || 'Not provided';

            qty.min=current.min;
            qty.max=current.max;

            lim.textContent='Minimum: '+current.min+
              ' | Maximum: '+current.max;

            calc();
          }

          function calc() {
            const n=Number(qty.value || 0);

            charge.textContent='₹'+(
              current && n>0
                ? current.rate*n/1000
                : 0
            ).toFixed(2);
          }

          categoryTrigger.addEventListener('click',()=>{
            categoryMenu.classList.toggle('open');
            serviceMenu.classList.remove('open');
          });

          serviceTrigger.addEventListener('click',()=>{
            if(!serviceTrigger.disabled) {
              serviceMenu.classList.toggle('open');
              categoryMenu.classList.remove('open');
            }
          });

          categoryMenu.addEventListener('click',e=>{
            const button=e.target.closest('[data-category]');
            if(!button) return;

            cat.value=button.dataset.category;
            categoryLabel.innerHTML=
              logoHTML(cat.value)+' '+escapeText(cat.value);

            categoryMenu.classList.remove('open');
            fill();
          });

          serviceMenu.addEventListener('click',e=>{
            const button=e.target.closest('[data-id]');
            if(!button) return;

            const selected=SERVICES.find(s =>
              String(s.id)===button.dataset.id
            );

            if(!selected) return;

            sel.value=selected.id;
            serviceLabel.innerHTML=
              logoHTML(selected.category+' '+selected.name)+' '+
              escapeText(selected.name);

            serviceMenu.classList.remove('open');
            info();
          });

          search.addEventListener('input',fill);
          qty.addEventListener('input',calc);

          document.addEventListener('click',e=>{
            if(!e.target.closest('.platform-picker')) {
              categoryMenu.classList.remove('open');
              serviceMenu.classList.remove('open');
            }
          });

          document.getElementById('orderForm').addEventListener(
            'submit',e=>{
              if(!sel.value) {
                e.preventDefault();
                alert('Please select a service first.');
              }
            }
          );

        </script>
        ` : "<p>Services are temporarily disabled.</p>"}
      </div>
    `, req.session.user));

  } catch (e) {
    next(e);
  }
});


/* SERVICES LIST */

app.get("/service-list", requireLogin, async (req, res, next) => {
  try {
    const r = await db(
      `SELECT id,name,service_group,description,average_time,rate,min,max
       FROM services WHERE active=TRUE
       ORDER BY service_group,id`
    );

    const rows = r.rows.map(s => `
      <tr><td>${esc(s.id)}</td><td>${esc(s.service_group)}</td>
      <td>${esc(s.name)}</td><td>₹${money(s.rate)}/1K</td>
      <td>${esc(s.min)}–${esc(s.max)}</td>
      <td>${esc(s.average_time || "—")}</td></tr>
    `).join("");

    res.send(page("Services", `
      <div class="card"><h2>Instagram Services</h2>
      <input id="search" placeholder="Search services">
      <div class="table-wrap"><table><thead><tr>
      <th>ID</th><th>Category</th><th>Service</th><th>Rate / 1K</th><th>Limits</th><th>Average Time</th>
      </tr></thead><tbody id="serviceRows">${rows}</tbody></table></div>
      <a href="/services"><button>New Order</button></a></div>
      <script>
      document.getElementById('search').addEventListener('input',e=>{
        document.querySelectorAll('#serviceRows tr').forEach(r=>{
          r.style.display=r.textContent.toLowerCase().includes(e.target.value.toLowerCase())?'':'none';
        });
      });
      </script>
    `, req.session.user));
  } catch(e) { next(e); }
});

/* PLACE ORDER */

app.post("/order", requireLogin, async (req, res, next) => {
  const client = await pool.connect();
  let orderId;

  try {
    await client.query("BEGIN");

    if (await setting("services_enabled") !== "true") {
      throw new Error("Services are disabled");
    }

    const sr = await client.query(
  `SELECT * FROM services
   WHERE id=$1 AND active=TRUE
   FOR UPDATE`,
  [req.body.service_id]
);

const service = sr.rows[0];

if (!service) {
  throw new Error("Service not found");
}

if (
  service.provider_source === "jaimil" &&
  (
    await setting("provider_enabled") !== "true" ||
    !PROVIDER_KEY ||
    !service.provider_id
  )
) {
  throw new Error("JAIMIL provider is disabled or service configuration missing");
}
    const quantity = Number(req.body.quantity);
    const link = String(req.body.link || "").trim();

    if (!Number.isInteger(quantity) || quantity < Number(service.min) ||
        quantity > Number(service.max) || !link || link.length > 2000) {
      throw new Error(`Quantity must be ${service.min} to ${service.max}`);
    }

    const charge = Math.round(Number(service.rate) * quantity / 1000 * 100) / 100;
    if (!Number.isFinite(charge) || charge <= 0) throw new Error("Invalid price");

    const ur = await client.query(
      "SELECT balance FROM users WHERE id=$1 FOR UPDATE", [req.session.user.id]
    );

    if (!ur.rows[0] || Number(ur.rows[0].balance) < charge) {
      throw new Error("Insufficient wallet balance");
    }

    await client.query("UPDATE users SET balance=balance-$1 WHERE id=$2",
      [charge, req.session.user.id]);

    const or = await client.query(
      `INSERT INTO orders(user_id,service_id,service_name,link,quantity,charge,status)
       VALUES($1,$2,$3,$4,$5,$6,'Pending') RETURNING id`,
      [req.session.user.id, service.id, service.name, link, quantity, charge]
    );

    orderId = or.rows[0].id;
    await client.query("COMMIT");


 if (service.provider_source === "jaimil") {
    try {
        const data = await providerRequest({
          action: "add", service: String(service.provider_id),
          link, quantity: String(quantity)
        });

        if (!data.order) throw new Error(data.error || "Provider order ID missing");

        await db(
          "UPDATE orders SET provider_order_id=$1,status='Processing' WHERE id=$2",
          [String(data.order), orderId]
        );
      } catch (pe) {
        const rc = await pool.connect();
        try {
          await rc.query("BEGIN");
          const lock = await rc.query("SELECT * FROM orders WHERE id=$1 FOR UPDATE", [orderId]);

          if (lock.rows[0]?.status === "Pending") {
            await rc.query("UPDATE users SET balance=balance+$1 WHERE id=$2",
              [lock.rows[0].charge, lock.rows[0].user_id]);
            await rc.query(
              "UPDATE orders SET status='Provider Error - Refunded' WHERE id=$1",
              [orderId]
            );
          }

          await rc.query("COMMIT");
        } catch (e) {
          await rc.query("ROLLBACK").catch(() => {});
          console.error("Automatic refund error:", e);
        } finally { rc.release(); }

        console.error("Provider order failed:", pe.message);
      }
    }

    res.redirect("/orders");
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    res.status(400).send(page("Order", message(e.message), req.session.user));
  } finally { client.release(); }
});


/* CUSTOMER ORDERS */

app.get("/orders", requireLogin, async (req, res, next) => {
  try {
    const activeOrders = await db(
      `SELECT * FROM orders
       WHERE user_id=$1
       AND provider_order_id IS NOT NULL
       AND LOWER(status) IN ('pending','processing','in progress')`,
      [req.session.user.id]
    );

    for (const order of activeOrders.rows) {
      try {
        await syncProviderOrder(order);
      } catch (e) {
        console.error("Customer order sync error:", order.id, e.message);
      }
    }

    const r = await db(
      "SELECT * FROM orders WHERE user_id=$1 ORDER BY id DESC LIMIT 100",
      [req.session.user.id]
    );

    const rows = r.rows.map(o => {
      let safeLink = "";
      try {
        const parsed = new URL(String(o.link || ""));
        if (["http:", "https:"].includes(parsed.protocol)) {
          safeLink = parsed.href;
        }
      } catch {}

      const date = o.created_at
        ? new Date(o.created_at).toLocaleString("en-IN", {
            day: "2-digit",
            month: "2-digit",
            year: "numeric",
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit"
          })
        : "—";

      return `
        <tr class="order-row" data-status="${esc(String(o.status || "").toLowerCase())}">
          <td>${esc(o.id)}</td>
          <td>${date}</td>
          <td>
            ${safeLink
              ? `<a href="${esc(safeLink)}" target="_blank" rel="noopener noreferrer">${esc(o.link)}</a>`
              : "—"}
          </td>
          <td>₹${money(o.charge)}</td>
          <td>${esc(o.start_count ?? "—")}</td>
          <td>${esc(o.quantity)}</td>
          <td>${esc(o.status)}</td>
        </tr>
      `;
    }).join("");

    res.send(page("My Orders", `
      <style>
        .order-tabs {
          display:flex;
          gap:7px;
          overflow-x:auto;
          padding:8px 0 14px;
        }
        .order-tabs button {
          white-space:nowrap;
          padding:9px 13px;
          font-size:12px;
          background:#dceff1;
          color:#31515b;
        }
        .order-tabs button.active {
          background:#16b5d0;
          color:white;
        }
        .order-search {
          display:flex;
          gap:8px;
          align-items:center;
        }
        .order-table {
          min-width:850px;
          font-size:12px;
        }
        .order-table th {
          background:#e8f5f3;
        }
        .order-table td {
          background:#f5fcfa;
          vertical-align:middle;
          overflow-wrap:anywhere;
        }
        .order-table a {
          color:#1679b9;
          text-decoration:none;
          word-break:break-all;
        }
        .order-table a:hover {
          text-decoration:underline;
        }
      </style>

      <div class="card">
        <h2>📦 My Orders</h2>

        <div class="order-tabs" id="customerOrderTabs">
          <button class="active" data-filter="all">All</button>
          <button data-filter="pending">Pending</button>
          <button data-filter="in progress">In Progress</button>
          <button data-filter="completed">Completed</button>
          <button data-filter="partial">Partial</button>
          <button data-filter="processing">Processing</button>
          <button data-filter="canceled">Canceled</button>
        </div>

        <div class="order-search">
          <input id="customerOrderSearch"
            placeholder="Search Order ID..."
            type="search">
        </div>

        <div class="table-wrap">
          <table class="order-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Date</th>
                <th>Link</th>
                <th>Charge</th>
                <th>Start Count</th>
                <th>Quantity</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody id="customerOrderRows">
              ${rows || "<tr><td colspan='7'>No orders yet</td></tr>"}
            </tbody>
          </table>
        </div>
      </div>

      <script>
        let customerOrderFilter = "all";

        const customerRows = document.querySelectorAll(
          "#customerOrderRows .order-row"
        );

        function filterCustomerOrders() {
          const search = document.getElementById(
            "customerOrderSearch"
          ).value.toLowerCase();

          customerRows.forEach(row => {
            const status = row.dataset.status;
            const id = row.cells[0].textContent.toLowerCase();

            const matchStatus =
              customerOrderFilter === "all" ||
              status === customerOrderFilter;

            const matchSearch = id.includes(search);

            row.style.display =
              matchStatus && matchSearch ? "" : "none";
          });
        }

        document.querySelectorAll(
          "#customerOrderTabs button"
        ).forEach(button => {
          button.addEventListener("click", () => {
            document.querySelectorAll(
              "#customerOrderTabs button"
            ).forEach(b => b.classList.remove("active"));

            button.classList.add("active");
            customerOrderFilter = button.dataset.filter;
            filterCustomerOrders();
          });
        });

        document.getElementById(
          "customerOrderSearch"
        ).addEventListener("input", filterCustomerOrders);
      </script>
    `, req.session.user));

  } catch (e) {
    next(e);
  }
});


/* ADD FUNDS */


app.get("/funds", requireLogin, async (req, res, next) => {
  try {
    const r = await db(
      `SELECT id, amount, utr, status, created_at
       FROM payments
       WHERE user_id=$1
       ORDER BY created_at DESC
       LIMIT 100`,
      [req.session.user.id]
    );

    const historyRows = r.rows.map(p => `
      <tr>
        <td>#${esc(p.id)}</td>
        <td>₹${money(p.amount)}</td>
        <td>${esc(p.utr)}</td>
        <td>${esc(p.status)}</td>
        <td>${p.created_at ? new Date(p.created_at).toLocaleString("en-IN") : "—"}</td>
      </tr>
    `).join("");

    res.send(page("Add Funds", `
      <div class="card form-card">
        <h2>Add Funds</h2>
        <div style="text-align:center">
          <img src="/payment-qr.png" alt="UPI QR"
            style="max-width:220px;width:100%"
            onerror="this.style.display='none'">
          <p>Scan QR Code to Pay</p>
        </div>
        <p>UPI ID: <b>${esc(UPI_ID)}</b></p>
        <form method="POST" action="/funds">
          <label>Amount (₹10–₹2000)</label>
          <input name="amount" type="number" min="10" max="2000" step=".01" required>
          <label>UTR / Transaction ID</label>
          <input name="utr" required maxlength="150">
          <button style="width:100%">Submit Payment</button>
        </form>
        <p class="muted">Wallet में पैसे Admin Approval के बाद जुड़ेंगे।</p>
      </div>

      <div class="card">
        <h2>My Add Funds History</h2>
        <div class="table-wrap">
          <table>
            <tr>
              <th>ID</th>
              <th>Amount</th>
              <th>UTR</th>
              <th>Status</th>
              <th>Date & Time</th>
            </tr>
            ${historyRows || "<tr><td colspan='5'>No payment history yet</td></tr>"}
          </table>
        </div>
      </div>
    `, req.session.user));
  } catch (e) {
    next(e);
  }
});

app.post("/funds", requireLogin, async (req, res, next) => {
  try {
    const amount = Number(req.body.amount);
    const utr = String(req.body.utr || "").trim();

    if (!Number.isFinite(amount) || amount < 10 || amount > 2000 ||
        !utr || utr.length > 150) {
      return res.status(400).send("Minimum ₹10 and maximum ₹2000. Valid UTR required.");
    }

    await db(
      "INSERT INTO payments(user_id,amount,utr,status) VALUES($1,$2,$3,'Pending')",
      [req.session.user.id, amount, utr]
    );

    res.send(page("Payment", message("Payment submitted. Waiting for Admin Approval."), req.session.user));
  } catch (e) { next(e); }
});

/* REFUND */

app.get("/refund", requireLogin, (req, res) => {
  res.send(page("Refund", `
    <div class="card form-card"><h2>Refund Request</h2>
      <form method="POST" action="/refund">
        <label>Amount (₹10–₹2000)</label>
        <input name="amount" type="number" min="10" max="2000" step=".01" required>
        <label>Reason</label>
        <textarea name="reason" required maxlength="2000"></textarea>
        <button style="width:100%">Submit Refund Request</button>
      </form>
    </div>
  `, req.session.user));
});

app.post("/refund", requireLogin, async (req, res, next) => {
  const c = await pool.connect();
  try {
    await c.query("BEGIN");

    const amount = Number(req.body.amount);
    const reason = String(req.body.reason || "").trim();

    if (!Number.isFinite(amount) || amount < 10 || amount > 2000 ||
        !reason || reason.length > 2000) throw new Error("Refund must be ₹10–₹2000");

    const u = await c.query("SELECT balance FROM users WHERE id=$1 FOR UPDATE",
      [req.session.user.id]);

    if (!u.rows[0] || Number(u.rows[0].balance) < amount) {
      throw new Error("Insufficient wallet balance");
    }

    await c.query("UPDATE users SET balance=balance-$1 WHERE id=$2",
      [amount, req.session.user.id]);

    await c.query(
      `INSERT INTO refunds(user_id,amount,reason,status,funds_reserved)
       VALUES($1,$2,$3,'Pending',TRUE)`,
      [req.session.user.id, amount, reason]
    );

    await c.query("COMMIT");
    res.send(page("Refund", message("Refund request sent to Admin."), req.session.user));
  } catch (e) {
    await c.query("ROLLBACK").catch(() => {});
    res.status(400).send(page("Refund", message(e.message), req.session.user));
  } finally { c.release(); }
});
/* SUPPORT */

app.get("/support", requireLogin, (req, res) => {
  res.send(page("Support", `
    <div class="card form-card"><h2>Support</h2>
      <form method="POST" action="/support">
        <textarea name="message" required maxlength="3000" placeholder="Write your message"></textarea>
        <button>Send Message</button>
      </form>
      <p><a href="${esc(WHATSAPP_LINK)}" target="_blank">WhatsApp Support</a></p>
      <p><a href="${esc(TELEGRAM_LINK)}" target="_blank">Telegram Support</a></p>
    </div>
  `, req.session.user));
});

app.post("/support", requireLogin, async (req, res, next) => {
  try {
    const t = String(req.body.message || "").trim();
    if (!t || t.length > 3000) return res.status(400).send("Enter valid message");

    await db("INSERT INTO tickets(user_id,message,status) VALUES($1,$2,'Open')",
      [req.session.user.id, t]);
    res.redirect("/services");
  } catch (e) { next(e); }
});

/* CUSTOMER API KEY */

app.get("/api", requireLogin, async (req, res, next) => {
  try {
    const r = await db("SELECT api_key FROM users WHERE id=$1", [req.session.user.id]);
    const key = r.rows[0]?.api_key || "";

    res.send(page("My API", `
      <div class="card form-card">
        <h2>My API / API Key</h2>
        <p>Use this API key to connect your reseller application.</p>
        <label>Your API Key</label>
        <input id="apiKey" readonly value="${esc(key || "Generate your API key")}">
        <form method="POST" action="/api/generate">
          <button style="width:100%">${key ? "Regenerate API Key" : "Generate API Key"}</button>
        </form>
        <div class="notice">Keep your API key private. Regenerating it will invalidate your old key.</div>
        <h3>API Connection Details</h3>
        <p>API URL: ${esc(APP_URL || "Set APP_URL in Render")}/api/v2</p>
        <p>Method: POST</p>
        <p>Output: JSON</p>
        <p class="muted">API access is currently available for viewing your key. Order integration requires a separate API implementation.</p>
      </div>
    `, req.session.user));
  } catch(e) { next(e); }
});

app.post("/api/generate", requireLogin, async (req, res, next) => {
  try {
    const key = crypto.randomBytes(32).toString("hex");
    await db("UPDATE users SET api_key=$1 WHERE id=$2", [key, req.session.user.id]);
    res.redirect("/api");
  } catch(e) { next(e); }
});
/* REFER & EARN */

app.get("/refer", requireLogin, async (req, res, next) => {
  try {
    let r = await db(
      "SELECT referral_code FROM users WHERE id=$1",
      [req.session.user.id]
    );

    if (!r.rows[0]?.referral_code) {
      const code = referralCode();
      await db("UPDATE users SET referral_code=$1 WHERE id=$2", [code, req.session.user.id]);
      r = { rows: [{ referral_code: code }] };
    }

    const referrals = await db(
      `SELECT r.*,u.username FROM referrals r
       JOIN users u ON u.id=r.referred_user_id
       WHERE r.referrer_id=$1 ORDER BY r.id DESC`,
      [req.session.user.id]
    );

    const bonus = await setting("referral_bonus");
    const enabled = await setting("referral_enabled");
    const url = `${APP_URL}/register?ref=${encodeURIComponent(r.rows[0].referral_code)}`;

    const rows = referrals.rows.map(x => `
      <tr><td>${esc(x.username)}</td><td>₹${money(x.bonus)}</td><td>${esc(x.status)}</td></tr>
    `).join("");

    res.send(page("Refer & Earn", `
      <div class="card form-card">
        <h2>🎁 Refer & Earn</h2>
        <div class="notice">Referral Status: ${enabled === "true" ? "Active" : "Disabled"}</div>
        <p>Referral Bonus: <b>₹${money(bonus)}</b></p>
        <label>Your Referral Code</label>
        <input readonly value="${esc(r.rows[0].referral_code)}">
        <label>Your Referral Link</label>
        <input id="refLink" readonly value="${esc(url)}">
        <button onclick="navigator.clipboard.writeText(document.getElementById('refLink').value)">Copy Referral Link</button>
        <h3 style="margin-top:25px">Your Referrals</h3>
        <div class="table-wrap"><table>
          <tr><th>Username</th><th>Bonus</th><th>Status</th></tr>
          ${rows || "<tr><td colspan='3'>No referrals yet</td></tr>"}
        </table></div>
      </div>
    `, req.session.user));
  } catch(e) { next(e); }
});

/* TRANSFER FUNDS */

app.get("/transfer", requireLogin, async (req, res, next) => {
  try {
    const r = await db("SELECT balance FROM users WHERE id=$1", [req.session.user.id]);

    res.send(page("Transfer Funds", `
      <div class="card form-card">
        <h2>💸 Transfer Funds</h2>
        <p>Wallet Balance: <b>₹${money(r.rows[0]?.balance)}</b></p>
        <form method="POST" action="/transfer">
          <label>Receiver Username</label>
          <input name="username" required maxlength="100" placeholder="Enter receiver username">
          <label>Amount (₹)</label>
          <input name="amount" type="number" min="1" step=".01" required>
          <button style="width:100%">Transfer Funds</button>
        </form>
        <p class="muted">Transfer is instant and cannot be reversed automatically.</p>
        <a href="/transfer-history">View Transfer History</a>
      </div>
    `, req.session.user));
  } catch(e) { next(e); }
});

app.post("/transfer", requireLogin, async (req, res, next) => {
  const c = await pool.connect();

  try {
    await c.query("BEGIN");

    const username = String(req.body.username || "").trim();
    const amount = Number(req.body.amount);

    if (!username || !validAmount(amount, 1, 100000)) {
      throw new Error("Enter a valid username and amount");
    }

    const receiverResult = await c.query(
      "SELECT id,username FROM users WHERE LOWER(username)=LOWER($1)",
      [username]
    );

    const receiver = receiverResult.rows[0];

    if (!receiver) throw new Error("Receiver account not found");
    if (receiver.id === req.session.user.id) throw new Error("You cannot transfer money to yourself");

    const ids = [req.session.user.id, receiver.id].sort((a,b) => a-b);
    const locked = await c.query(
      "SELECT id,balance FROM users WHERE id=ANY($1::int[]) ORDER BY id FOR UPDATE",
      [ids]
    );

    const sender = locked.rows.find(u => Number(u.id) === Number(req.session.user.id));

    if (!sender || Number(sender.balance) < amount) {
      throw new Error("Insufficient wallet balance");
    }

    await c.query("UPDATE users SET balance=balance-$1 WHERE id=$2",
      [amount, req.session.user.id]);

    await c.query("UPDATE users SET balance=balance+$1 WHERE id=$2",
      [amount, receiver.id]);

    await c.query(
      `INSERT INTO transfers(sender_id,receiver_id,amount,status)
       VALUES($1,$2,$3,'Completed')`,
      [req.session.user.id, receiver.id, amount]
    );

    await c.query("COMMIT");
    res.send(page("Transfer", message(`₹${money(amount)} transferred successfully to ${receiver.username}.`), req.session.user));
  } catch(e) {
    await c.query("ROLLBACK").catch(() => {});
    res.status(400).send(page("Transfer", message(e.message), req.session.user));
  } finally { c.release(); }
});

app.get("/transfer-history", requireLogin, async (req, res, next) => {
  try {
    const r = await db(
      `SELECT t.*,s.username AS sender_name,r.username AS receiver_name
       FROM transfers t
       JOIN users s ON s.id=t.sender_id
       JOIN users r ON r.id=t.receiver_id
       WHERE t.sender_id=$1 OR t.receiver_id=$1
       ORDER BY t.id DESC LIMIT 200`,
      [req.session.user.id]
    );

    const rows = r.rows.map(t => `
      <tr><td>${esc(t.id)}</td><td>${esc(t.sender_name)}</td>
      <td>${esc(t.receiver_name)}</td><td>₹${money(t.amount)}</td>
      <td>${esc(t.status)}</td><td>${new Date(t.created_at).toLocaleString("en-IN")}</td></tr>
    `).join("");

    res.send(page("Transfer History", `
      <div class="card"><h2>Transfer History</h2>
      <div class="table-wrap"><table>
      <tr><th>ID</th><th>Sender</th><th>Receiver</th><th>Amount</th><th>Status</th><th>Date</th></tr>
      ${rows || "<tr><td colspan='6'>No transfers yet</td></tr>"}
      </table></div></div>
    `, req.session.user));
  } catch(e) { next(e); }
});
/* ACCOUNT */

app.get("/account", requireLogin, async (req, res, next) => {
  try {
    const r = await db(
      "SELECT username,email,balance,created_at FROM users WHERE id=$1",
      [req.session.user.id]
    );
    const u = r.rows[0];

    res.send(page("Account", `
      <div class="card form-card">
        <h2>👤 My Account</h2>
        <p>Username: <b>${esc(u.username)}</b></p>
        <p>Email: <b>${esc(u.email || "Not added")}</b></p>
        <p>Wallet: <b>₹${money(u.balance)}</b></p>
        <p>Joined: <b>${new Date(u.created_at).toLocaleDateString("en-IN")}</b></p>
        <hr>
        <h3>Change Password</h3>
        <form method="POST" action="/account/password">
          <label>Current Password</label>
          <input type="password" name="current_password" required>
          <label>New Password</label>
          <input type="password" name="new_password" minlength="6" required>
          <label>Confirm New Password</label>
          <input type="password" name="confirm_password" minlength="6" required>
          <button style="width:100%">Update Password</button>
        </form>
      </div>
    `, req.session.user));
  } catch(e) { next(e); }
});

app.post("/account/password", requireLogin, async (req, res, next) => {
  try {
    const r = await db(
      "SELECT password_hash,password FROM users WHERE id=$1",
      [req.session.user.id]
    );

    const oldHash = r.rows[0]?.password_hash || r.rows[0]?.password;
    const current = String(req.body.current_password || "");
    const nextPassword = String(req.body.new_password || "");

    if (!oldHash || !await bcrypt.compare(current, oldHash)) {
      throw new Error("Current password is incorrect");
    }

    if (nextPassword.length < 6 ||
        nextPassword !== String(req.body.confirm_password || "")) {
      throw new Error("New passwords do not match or are too short");
    }

    const hash = await bcrypt.hash(nextPassword, 12);
    await db(
      "UPDATE users SET password_hash=$1,password=$1 WHERE id=$2",
      [hash, req.session.user.id]
    );

    res.send(page("Account", message("Password updated successfully."), req.session.user));
  } catch(e) {
    res.status(400).send(page("Account", message(e.message), req.session.user));
  }
});

/* TERMS AND RULES */

app.get("/terms", requireLogin, async (req, res, next) => {
  try {
    const content = await setting("terms_text");
    res.send(page("Terms & Conditions", `
      <div class="card"><h2>Terms & Conditions</h2>
      <div style="white-space:pre-wrap;line-height:1.8">${esc(content)}</div></div>
    `, req.session.user));
  } catch(e) { next(e); }
});

app.get("/rules", requireLogin, async (req, res, next) => {
  try {
    const content = await setting("rules_text");
    res.send(page("Rules", `
      <div class="card"><h2>Digital Marketing Agency India Rules</h2>
      <div style="white-space:pre-wrap;line-height:1.8">${esc(content)}</div></div>
    `, req.session.user));
  } catch(e) { next(e); }
});

/* ADMIN DASHBOARD */

app.get("/admin", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const [stats, recentUsers, recentOrders, recentPayments, revenue] =
      await Promise.all([
        db(`
          SELECT
          (SELECT COUNT(*) FROM users WHERE is_admin=FALSE) AS users,
          (SELECT COUNT(*) FROM orders) AS orders,
          (SELECT COALESCE(SUM(amount),0) FROM payments WHERE status='Approved') AS revenue,
          (SELECT COUNT(*) FROM payments WHERE status='Pending') AS pending_payments,
          (SELECT COUNT(*) FROM orders WHERE LOWER(status) IN ('pending','processing')) AS pending_orders,
          (SELECT COUNT(*) FROM refunds WHERE status='Pending') AS pending_refunds,
          (SELECT COALESCE(SUM(amount),0) FROM payments WHERE status='Approved'
             AND created_at >= date_trunc('month',NOW())) AS monthly_revenue
        `),
        db("SELECT id,username,email,created_at FROM users ORDER BY id DESC LIMIT 5"),
        db("SELECT id,service_name,quantity,status,created_at FROM orders ORDER BY id DESC LIMIT 5"),
        db("SELECT id,amount,status,created_at FROM payments ORDER BY id DESC LIMIT 5"),
        db(`
          SELECT TO_CHAR(date_trunc('day',created_at),'DD Mon') AS day,
          COALESCE(SUM(amount),0) AS amount
          FROM payments WHERE status='Approved'
          AND created_at >= NOW()-INTERVAL '30 days'
          GROUP BY date_trunc('day',created_at)
          ORDER BY date_trunc('day',created_at)
        `)
      ]);

    const x = stats.rows[0];

    const userRows = recentUsers.rows.map(u => `
      <tr><td>${esc(u.username)}</td><td>${esc(u.email || "—")}</td>
      <td>${new Date(u.created_at).toLocaleDateString("en-IN")}</td></tr>
    `).join("");

    const orderRows = recentOrders.rows.map(o => `
      <tr><td>#${esc(o.id)}</td><td>${esc(o.service_name || "Service")}</td>
      <td>${esc(o.quantity)}</td><td>${esc(o.status)}</td></tr>
    `).join("");

    const paymentRows = recentPayments.rows.map(p => `
      <tr><td>₹${money(p.amount)}</td><td>${esc(p.status)}</td>
      <td>${new Date(p.created_at).toLocaleDateString("en-IN")}</td></tr>
    `).join("");

    const chartData = JSON.stringify(revenue.rows.map(r => ({
      day: r.day, amount: Number(r.amount)
    }))).replace(/</g, "\\u003c");

    res.send(page("Admin Dashboard", `
      <div class="admin-heading">
        <div><h1>▣ Admin Dashboard</h1>
        <p>Welcome back, Admin! Here's what's happening today.</p></div>
        <span class="badge">Live Dashboard</span>
      </div>

      <div class="stat-grid">
        <div class="stat-card blue"><div>♟</div>
          <div class="number">${esc(x.users)}</div><div>Total Users</div></div>
        <div class="stat-card purple"><div>🛒</div>
          <div class="number">${esc(x.orders)}</div><div>Total Orders</div></div>
        <div class="stat-card green"><div>▣</div>
          <div class="number">₹${money(x.revenue)}</div><div>Total Revenue</div></div>
        <div class="stat-card orange"><div>◷</div>
          <div class="number">${esc(x.pending_payments)}</div><div>Pending Payments</div></div>
      </div>

      <div class="content-grid" style="margin-top:16px">
        <div class="card">
          <h3 class="panel-title">Payment Statistics</h3>
          <div style="font-size:35px;font-weight:900;color:#08a96e">₹${money(x.monthly_revenue)}</div>
          <p class="muted">Approved Payments This Month</p>
          <p>Pending payments: <b>${esc(x.pending_payments)}</b></p>
          <p>Pending refunds: <b>${esc(x.pending_refunds)}</b></p>
          <p>Pending orders: <b>${esc(x.pending_orders)}</b></p>
          <a href="/admin/payments">View Payments →</a>
        </div>
        <div class="card">
          <h3 class="panel-title">Revenue Overview · Last 30 Days</h3>
          <div class="chart-box"><svg id="revenueChart" viewBox="0 0 600 190" preserveAspectRatio="none"></svg></div>
          <p class="muted">Daily approved payment totals</p>
        </div>
      </div>

      <div class="bottom-grid">
        <div class="card"><h3 class="panel-title">Recent Users</h3>
          <div class="table-wrap"><table><tr><th>User</th><th>Email</th><th>Date</th></tr>
          ${userRows || "<tr><td colspan='3'>No users yet</td></tr>"}</table></div>
          <p><a href="/admin/users">View All →</a></p>
        </div>
        <div class="card"><h3 class="panel-title">Recent Orders</h3>
          <div class="table-wrap"><table><tr><th>Order</th><th>Service</th><th>Qty</th><th>Status</th></tr>
          ${orderRows || "<tr><td colspan='4'>No orders yet</td></tr>"}</table></div>
          <p><a href="/admin/orders">View All →</a></p>
        </div>
        <div class="card"><h3 class="panel-title">Recent Payments</h3>
          <div class="table-wrap"><table><tr><th>Amount</th><th>Status</th><th>Date</th></tr>
          ${paymentRows || "<tr><td colspan='3'>No payments yet</td></tr>"}</table></div>
          <p><a href="/admin/payments">View All →</a></p>
        </div>
      </div>

      <div class="card"><h3 class="panel-title">Quick Management</h3>
        <div class="grid">
          <a href="/admin/users">👥 Manage Users</a>
          <a href="/admin/services">🛠 Manage Services</a>
          <a href="/admin/orders">📦 Manage Orders</a>
          <a href="/admin/payments">💳 Approve Payments</a>
          <a href="/admin/refunds">↩ Manage Refunds</a>
          <a href="/admin/referrals">🎁 Manage Referrals</a>
          <a href="/admin/transfers">💸 Transfer History</a>
          <a href="/admin/provider">☁ API Settings</a>
          <a href="/admin/reports">📊 Reports</a>
          <a href="/admin/settings">⚙ Website Settings</a>
        </div>
      </div>

      <script>
      const data=${chartData};
      const svg=document.getElementById('revenueChart');
      if(data.length){
        const max=Math.max(...data.map(x=>x.amount),1);
        const points=data.map((x,i)=>{
          const px=data.length===1?300:20+i*560/(data.length-1);
          const py=165-(x.amount/max)*140;
          return px+','+py;
        }).join(' ');
        svg.innerHTML='<line x1="20" y1="165" x2="580" y2="165" stroke="#dce3f1"/>'+
          '<polyline points="'+points+'" fill="none" stroke="#384cff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>'+
          points.split(' ').map(p=>{const a=p.split(',');return '<circle cx="'+a[0]+'" cy="'+a[1]+'" r="4" fill="#384cff"/>';}).join('');
      }else{
        svg.innerHTML='<text x="180" y="95" fill="#78849c">No revenue data yet</text>';
      }
      </script>
    `, req.session.user));
  } catch (e) { next(e); }
});

/* PROVIDER TOGGLES */

app.post("/admin/provider-toggle", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    await setSetting("provider_enabled", req.body.value === "true");
    res.redirect("/admin/provider");
  } catch (e) { next(e); }
});

app.post("/admin/services-toggle", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    await setSetting("services_enabled", req.body.value === "true");
    res.redirect("/admin");
  } catch (e) { next(e); }
});

/* PROVIDER PAGE */

app.get("/admin/provider", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const enabled = await setting("provider_enabled");

    res.send(page("Admin Provider", `
      <div class="admin-heading"><div><h1>API Provider Management</h1>
      <p>Manage your SocialAdd API connection</p></div></div>
      <div class="card">
        <h3>SocialAdd Provider</h3>
        <p>Connection status: <b>${enabled === "true" ? "Enabled" : "Disabled"}</b></p>
        <p>API URL: ${esc(PROVIDER_URL)}</p>
        <p>API key: ${PROVIDER_KEY ? "Configured" : "Missing"}</p>
        <form method="POST" action="/admin/provider-toggle">
          <button name="value" value="true">Enable Provider</button>
          <button name="value" value="false">Disable Provider</button>
        </form>
        <form method="POST" action="/admin/provider-test"><button>Test Provider API</button></form>
        <form method="POST" action="/admin/import"><button>Import / Update Instagram Services</button></form>
      </div>
    `, req.session.user));
  } catch (e) { next(e); }
});

app.post("/admin/provider-test", requireLogin, requireAdmin, async (req, res) => {
  try {
    const d = await providerRequest({ action: "balance" });
    res.send(page("Admin Provider", message("API response: " + JSON.stringify(d)), req.session.user));
  } catch (e) {
    res.status(500).send(page("Admin Provider", message("Provider Error: " + e.message), req.session.user));
  }
});

/* IMPORT ALL JAIMIL SERVICES */

app.post("/admin/import", requireLogin, requireAdmin, async (req, res) => {
  try {
    if (await setting("provider_enabled") !== "true") {
      throw new Error("Provider API is disabled");
    }

    const list = await providerRequest({ action: "services" });

    if (!Array.isArray(list)) {
      throw new Error("Invalid provider service list");
    }

    // Keep existing service status during provider import.

    let imported = 0;
    let skipped = 0;

    for (const item of list) {
      const providerId = String(item.service || "").trim();
      const name = String(item.name || "").trim();
      const category = String(item.category || "Other").trim().slice(0, 100);
      const providerType = String(item.type || "Default").trim().slice(0, 100);

      const providerRate = Number(item.rate);
      const min = Number(item.min || 1);
      const max = Number(item.max || 1000000);

            if (
        !providerId ||
        !name ||
        !Number.isFinite(providerRate) ||
        providerRate <= 0 ||
        !Number.isInteger(min) ||
        !Number.isInteger(max) ||
        min < 1 ||
        max < min
      ) {
        skipped++;
        continue;
      }

      // Skip services deleted by admin
      const deletedService = await db(
        `SELECT 1 FROM deleted_provider_services
         WHERE provider_source='jaimil'
         AND provider_id=$1`,
        [providerId]
      );

      if (deletedService.rows.length) {
        skipped++;
        continue;
      }

      const sellingRate = Math.round(providerRate * 1.70 * 10000) / 10000;
      
      const average = String(
        item.average_time || item.avg_time || item.time || ""
      ).slice(0, 200);

      const description = String(item.description || "").slice(0, 5000);

      await db(
        `INSERT INTO services(
          provider_id, provider_source, provider_type,
          name, category, service_group,
          description, average_time,
          rate, provider_rate, min, max, active
        )
        VALUES(
          $1, 'jaimil', $2, $3, $4, $4,
          $5, $6, $7, $8, $9, $10, TRUE
        )
        ON CONFLICT(provider_source,provider_id)
        WHERE provider_id IS NOT NULL
        DO UPDATE SET
          provider_type=EXCLUDED.provider_type,
          name=EXCLUDED.name,
          category=EXCLUDED.category,
          service_group=EXCLUDED.service_group,
          description=EXCLUDED.description,
          average_time=EXCLUDED.average_time,
          rate=CASE
            WHEN services.admin_price_locked=TRUE
            THEN services.rate
            ELSE EXCLUDED.rate
          END,
          provider_rate=EXCLUDED.provider_rate,
          min=EXCLUDED.min,
          max=EXCLUDED.max,
          active=CASE
            WHEN services.admin_disabled=TRUE THEN FALSE
            ELSE TRUE
          END`,
        [
          providerId,
          providerType,
          name,
          category,
          description,
          average,
          sellingRate,
          providerRate,
          min,
          max
        ]
      );

      imported++;
    }

    res.send(page(
      "Admin Services",
      message(`JAIMIL imported/updated: ${imported}. Skipped: ${skipped}.`),
      req.session.user
    ));

  } catch (e) {
    res.status(500).send(
      page("Admin Services", message(e.message), req.session.user)
    );
  }
});     
     
/* ADMIN SERVICES */

app.get("/admin/services", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const r = await db(
      `SELECT * FROM services ORDER BY id DESC LIMIT 1000`
    );

    const rows = r.rows.map(s => `
      <tr>
        <td>${esc(s.id)}</td>
        <td>${esc(s.service_group)}</td>
        <td>${s.provider_source === "manual" ? "Manual" : esc(s.provider_id)}</td>
        <td>${esc(s.name)}</td>
        <td>${esc(s.min)}–${esc(s.max)}</td>
        <td>₹${money(s.provider_rate)}</td>
        <td>₹${money(s.rate)}</td>
        <td>${s.active ? '<span class="badge">Active</span>' : '<span class="badge failed">Disabled</span>'}</td>
        <td>
          <form method="POST" action="/admin/service/${esc(s.id)}">
            <input name="rate" type="number" step=".0001" min="0"
              value="${esc(s.rate)}" required>
            <button name="action" value="save">Save Price</button>
            <button name="action" value="${s.active ? "disable" : "enable"}">
              ${s.active ? "Disable" : "Enable"}
            </button>
          </form>

          <a href="/admin/service/${esc(s.id)}/edit">
            <button type="button">Edit Service</button>
          </a>

          <form method="POST"
            action="/admin/service/${esc(s.id)}/delete"
            onsubmit="return confirm('Are you sure you want to delete this service?')">
            <button type="submit" style="background:#dc2626;color:white">
              Delete Service
            </button>
          </form>
        </td>
      </tr>
    `).join("");

    res.send(page("Admin Services", `
      <div class="admin-heading">
        <div>
          <h1>Services Management</h1>
          <p>Manage Instagram services and selling prices</p>
        </div>
      </div>

      <div class="card">
        <h2>Add Manual Service</h2>
        <p class="muted">अपनी खुद की Instagram service यहाँ जोड़ें।</p>

        <form method="POST" action="/admin/services/add">

<label>Instagram Category</label>
<input
  name="service_group"
  required
  maxlength="100"
  placeholder="Example: Followers, Likes, Reel Views"
>

          <label>Service Name</label>
          <input name="name" required maxlength="200"
            placeholder="Instagram Followers">

          <label>Description</label>
          <textarea name="description" maxlength="5000"
            placeholder="Service description"></textarea>

          <label>Average Time</label>
          <input name="average_time" maxlength="200"
            placeholder="Example: 0-24 Hours">

          <label>Selling Rate per 1K (₹)</label>
          <input name="rate" type="number" min="0.01"
            step="0.0001" required placeholder="Enter your price">

          <label>Minimum Quantity</label>
          <input name="min" type="number" min="1"
            step="1" required value="100">

          <label>Maximum Quantity</label>
          <input name="max" type="number" min="1"
            step="1" required value="10000">

          <button type="submit" style="width:100%;margin-top:12px">
            + Add Manual Service
          </button>
        </form>
      </div>

      <div class="card">
        <h2>Existing Instagram Services</h2>

        <form method="POST" action="/admin/import">
          <button>Import / Update SocialAdd Services</button>
        </form>

        <input id="adminSearch"
          placeholder="Search service ID, name or category">

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Category</th>
                <th>Provider ID</th>
                <th>Service</th>
                <th>Limits</th>
                <th>Provider Rate</th>
                <th>Selling Rate / 1K</th>
                <th>Status</th>
                <th>Manage Service</th>
              </tr>
            </thead>
            <tbody id="serviceRows">${rows}</tbody>
          </table>
        </div>
      </div>

      <script>
      document.getElementById('adminSearch').addEventListener('input',e=>{
        document.querySelectorAll('#serviceRows tr').forEach(r=>{
          r.style.display=r.textContent.toLowerCase()
            .includes(e.target.value.toLowerCase())?'':'none';
        });
      });
      </script>
    `, req.session.user));
  } catch (e) {
    next(e);
  }
});


/* ADD MANUAL SERVICE */

app.post("/admin/services/add", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const group = String(req.body.service_group || "").trim();
    const name = String(req.body.name || "").trim();
    const description = String(req.body.description || "").trim();
    const averageTime = String(req.body.average_time || "").trim();
    const rate = Number(req.body.rate);
    const min = Number(req.body.min);
    const max = Number(req.body.max);

    if (!group || group.length > 100) {
  throw new Error("Enter a valid Instagram category (maximum 100 characters)");
    }

    if (!name || name.length > 200) {
      throw new Error("Enter a valid service name");
    }

    if (description.length > 5000 || averageTime.length > 200) {
      throw new Error("Description or average time is too long");
    }

    if (!Number.isFinite(rate) || rate <= 0) {
      throw new Error("Enter a valid selling rate");
    }

    if (!Number.isInteger(min) || !Number.isInteger(max) ||
        min < 1 || max < min || max > 100000000) {
      throw new Error("Enter valid minimum and maximum quantities");
    }

        await db(
      `INSERT INTO services(
        provider_id,provider_source,provider_type,name,category,
        service_group,description,average_time,rate,provider_rate,
        min,max,active
      )
      VALUES(NULL,'manual','Manual',$1,'Instagram',$2,$3,$4,$5,0,$6,$7,TRUE)`,
      [name, group, description, averageTime, rate, min, max]
    );

    res.redirect("/admin/services");
  } catch (e) {
    res.status(400).send(
      page("Add Manual Service", message(e.message), req.session.user)
    );
  }
});


/* UPDATE SERVICE PRICE / STATUS */

app.post("/admin/service/:id", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).send("Invalid service ID");
    }

    if (req.body.action === "save") {
      const rate = Number(req.body.rate);

      if (!Number.isFinite(rate) || rate <= 0) {
        return res.status(400).send("Invalid price");
      }

      await db(
        `UPDATE services
         SET rate=$1, admin_price_locked=TRUE
         WHERE id=$2 AND category='Instagram'
         AND service_group=ANY($3::text[])`,
        [rate, id, INSTAGRAM_GROUPS]
      );
    } else {
      const active = req.body.action === "enable";

      await db(
        `UPDATE services
         SET active=$1, admin_disabled=$2
         WHERE id=$3`,
        [active, !active, id]
      );
    }

    res.redirect("/admin/services");
  } catch (e) {
    next(e);
  }
});


/* EDIT SERVICE PAGE */

app.get("/admin/service/:id/edit", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).send("Invalid service ID");
    }

    const r = await db(
      `SELECT * FROM services WHERE id=$1`,
      [id]
    );

    if (!r.rows.length) {
      return res.status(404).send("Service not found");
    }

    const s = r.rows[0];

    const groups = [...new Set([
      s.service_group,
      ...INSTAGRAM_GROUPS
    ])];

    res.send(page("Edit Service", `
      <div class="card">
        <h1>Edit Service #${esc(s.id)}</h1>

        <form method="POST" action="/admin/service/${esc(s.id)}/edit">

          <label>Service Category</label>
          <select name="service_group" required>
            ${groups.map(g =>
              `<option value="${esc(g)}" ${g === s.service_group ? "selected" : ""}>${esc(g)}</option>`
            ).join("")}
          </select>

          <label>Service Name</label>
          <input name="name" value="${esc(s.name)}"
            maxlength="200" required>

          <label>Description</label>
          <textarea name="description" maxlength="5000">${esc(s.description || "")}</textarea>

          <label>Average Time</label>
          <input name="average_time"
            value="${esc(s.average_time || "")}" maxlength="200">

          <label>Selling Rate per 1K (₹)</label>
          <input name="rate" type="number" min="0.0001"
            step="0.0001" value="${esc(s.rate)}" required>

          <label>Minimum Quantity</label>
          <input name="min" type="number" min="1"
            value="${esc(s.min)}" required>

          <label>Maximum Quantity</label>
          <input name="max" type="number" min="1"
            value="${esc(s.max)}" required>

          <button type="submit" style="width:100%;margin-top:12px">
            Save Changes
          </button>
        </form>

        <p><a href="/admin/services">Back to Services</a></p>
      </div>
    `, req.session.user));

  } catch (e) {
    next(e);
  }
});


/* SAVE EDITED SERVICE */

app.post("/admin/service/:id/edit", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);

    const name = String(req.body.name || "").trim();
    const group = String(req.body.service_group || "").trim();
    const description = String(req.body.description || "").trim();
    const averageTime = String(req.body.average_time || "").trim();
    const rate = Number(req.body.rate);
    const min = Number(req.body.min);
    const max = Number(req.body.max);

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).send("Invalid service ID");
    }

    if (!name || name.length > 200 || !group) {
      return res.status(400).send("Invalid service name or category");
    }

    if (description.length > 5000 || averageTime.length > 200) {
      return res.status(400).send("Description or average time is too long");
    }

    if (!Number.isFinite(rate) || rate <= 0) {
      return res.status(400).send("Invalid selling rate");
    }

    if (!Number.isInteger(min) || !Number.isInteger(max) ||
        min < 1 || max < min || max > 100000000) {
      return res.status(400).send("Invalid service limits");
    }

    await db(
      `UPDATE services
       SET name=$1,
           service_group=$2,
           description=$3,
           average_time=$4,
           rate=$5,
           admin_price_locked=TRUE,
           min=$6,
           max=$7
       WHERE id=$8`,
      [name, group, description, averageTime, rate, min, max, id]
    );

    res.redirect("/admin/services");

  } catch (e) {
    next(e);
  }
});


/* DELETE SERVICE */

app.post("/admin/service/:id/delete", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).send("Invalid service ID");
    }

    const serviceResult = await db(
  `SELECT provider_source, provider_id
   FROM services
   WHERE id=$1`,
  [id]
);

const service = serviceResult.rows[0];

if (service && service.provider_id &&
    service.provider_source !== "manual") {
  await db(
    `INSERT INTO deleted_provider_services
       (provider_source, provider_id)
     VALUES ($1, $2)
     ON CONFLICT (provider_source, provider_id)
     DO NOTHING`,
    [service.provider_source, service.provider_id]
  );
}

await db(
  `DELETE FROM services WHERE id=$1`,
  [id]
);

    res.redirect("/admin/services");

  } catch (e) {
    next(e);
  }
});


              

/* ADD MANUAL SERVICE */

app.post("/admin/services/add", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const group = String(req.body.service_group || "").trim();
    const name = String(req.body.name || "").trim();
    const description = String(req.body.description || "").trim();
    const averageTime = String(req.body.average_time || "").trim();
    const rate = Number(req.body.rate);
    const min = Number(req.body.min);
    const max = Number(req.body.max);

    if (!INSTAGRAM_GROUPS.includes(group)) {
      throw new Error("Select a valid Instagram category");
    }

    if (!name || name.length > 200) {
      throw new Error("Enter a valid service name");
    }

    if (description.length > 5000 || averageTime.length > 200) {
      throw new Error("Description or average time is too long");
    }

    if (!Number.isFinite(rate) || rate <= 0) {
      throw new Error("Enter a valid selling rate");
    }

    if (!Number.isInteger(min) || !Number.isInteger(max) ||
        min < 1 || max < min || max > 100000000) {
      throw new Error("Enter valid minimum and maximum quantities");
    }


        await db(
      `INSERT INTO services(
        provider_id,provider_source,provider_type,name,category,
        service_group,description,average_time,rate,provider_rate,
        min,max,active
      )
      VALUES(NULL,'manual','Manual',$1,'Instagram',$2,$3,$4,$5,0,$6,$7,TRUE)`,
      [name, group, description, averageTime, rate, min, max]
    );
    
    res.redirect("/admin/services");
  } catch (e) {
    res.status(400).send(
      page("Add Manual Service", message(e.message), req.session.user)
    );
  }
});


/* UPDATE SERVICE PRICE / STATUS */

app.post("/admin/service/:id", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).send("Invalid service ID");
    }

    if (req.body.action === "save") {
      const rate = Number(req.body.rate);

      if (!Number.isFinite(rate) || rate <= 0) {
        return res.status(400).send("Invalid price");
      }

      await db(
        `UPDATE services
         SET rate=$1, admin_price_locked=TRUE
         WHERE id=$2 AND category='Instagram'
         AND service_group=ANY($3::text[])`,
        [rate, id, INSTAGRAM_GROUPS]
      );
    } else {
      const active = req.body.action === "enable";

      await db(
        `UPDATE services
         SET active=$1, admin_disabled=$2
         WHERE id=$3`,
        [active, !active, id]
      );
    }

    res.redirect("/admin/services");
  } catch (e) {
    next(e);
  }
});


/* EDIT SERVICE PAGE */

app.get("/admin/service/:id/edit", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).send("Invalid service ID");
    }

    const r = await db(
      `SELECT * FROM services WHERE id=$1`,
      [id]
    );

    if (!r.rows.length) {
      return res.status(404).send("Service not found");
    }

    const s = r.rows[0];

    const groups = [...new Set([
      s.service_group,
      ...INSTAGRAM_GROUPS
    ])];

    res.send(page("Edit Service", `
      <div class="card">
        <h1>Edit Service #${esc(s.id)}</h1>

        <form method="POST" action="/admin/service/${esc(s.id)}/edit">

          <label>Service Category</label>
          <select name="service_group" required>
            ${groups.map(g =>
              `<option value="${esc(g)}" ${g === s.service_group ? "selected" : ""}>${esc(g)}</option>`
            ).join("")}
          </select>

          <label>Service Name</label>
          <input name="name" value="${esc(s.name)}"
            maxlength="200" required>

          <label>Description</label>
          <textarea name="description" maxlength="5000">${esc(s.description || "")}</textarea>

          <label>Average Time</label>
          <input name="average_time"
            value="${esc(s.average_time || "")}" maxlength="200">

          <label>Selling Rate per 1K (₹)</label>
          <input name="rate" type="number" min="0.0001"
            step="0.0001" value="${esc(s.rate)}" required>

          <label>Minimum Quantity</label>
          <input name="min" type="number" min="1"
            value="${esc(s.min)}" required>

          <label>Maximum Quantity</label>
          <input name="max" type="number" min="1"
            value="${esc(s.max)}" required>

          <button type="submit" style="width:100%;margin-top:12px">
            Save Changes
          </button>
        </form>

        <p><a href="/admin/services">Back to Services</a></p>
      </div>
    `, req.session.user));

  } catch (e) {
    next(e);
  }
});


/* SAVE EDITED SERVICE */

app.post("/admin/service/:id/edit", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);

    const name = String(req.body.name || "").trim();
    const group = String(req.body.service_group || "").trim();
    const description = String(req.body.description || "").trim();
    const averageTime = String(req.body.average_time || "").trim();
    const rate = Number(req.body.rate);
    const min = Number(req.body.min);
    const max = Number(req.body.max);

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).send("Invalid service ID");
    }

    if (!name || name.length > 200 || !group) {
      return res.status(400).send("Invalid service name or category");
    }

    if (description.length > 5000 || averageTime.length > 200) {
      return res.status(400).send("Description or average time is too long");
    }

    if (!Number.isFinite(rate) || rate <= 0) {
      return res.status(400).send("Invalid selling rate");
    }

    if (!Number.isInteger(min) || !Number.isInteger(max) ||
        min < 1 || max < min || max > 100000000) {
      return res.status(400).send("Invalid service limits");
    }

    await db(
      `UPDATE services
       SET name=$1,
           service_group=$2,
           description=$3,
           average_time=$4,
           rate=$5,
           admin_price_locked=TRUE,
           min=$6,
           max=$7
       WHERE id=$8`,
      [name, group, description, averageTime, rate, min, max, id]
    );

    res.redirect("/admin/services");

  } catch (e) {
    next(e);
  }
});


/* DELETE SERVICE */

app.post("/admin/service/:id/delete", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).send("Invalid service ID");
    }

    await db(
      `DELETE FROM services WHERE id=$1`,
      [id]
    );

    res.redirect("/admin/services");

  } catch (e) {
    next(e);
  }
});


/* ADMIN PAYMENTS */

app.post("/admin/services/add", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const group = String(req.body.service_group || "").trim();
    const name = String(req.body.name || "").trim();
    const description = String(req.body.description || "").trim();
    const averageTime = String(req.body.average_time || "").trim();
    const rate = Number(req.body.rate);
    const min = Number(req.body.min);
    const max = Number(req.body.max);

    if (!INSTAGRAM_GROUPS.includes(group)) {
      throw new Error("Select a valid Instagram category");
    }

    if (!name || name.length > 200) {
      throw new Error("Enter a valid service name");
    }

    if (description.length > 5000 || averageTime.length > 200) {
      throw new Error("Description or average time is too long");
    }

    if (!Number.isFinite(rate) || rate <= 0) {
      throw new Error("Enter a valid selling rate");
    }

    if (!Number.isInteger(min) || !Number.isInteger(max) ||
        min < 1 || max < min || max > 100000000) {
      throw new Error("Enter valid minimum and maximum quantities");
    }

    
       await db(
      `INSERT INTO services(
        provider_id,provider_source,provider_type,name,category,
        service_group,description,average_time,rate,provider_rate,
        min,max,active
      )
      VALUES(NULL,'manual','Manual',$1,'Instagram',$2,$3,$4,$5,0,$6,$7,TRUE)`,
      [name, group, description, averageTime, rate, min, max]
    ); 

    res.redirect("/admin/services");
  } catch (e) {
    res.status(400).send(
      page("Add Manual Service", message(e.message), req.session.user)
    );
  }
});

/* UPDATE SERVICE PRICE / STATUS */

app.post("/admin/service/:id", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).send("Invalid service ID");
    }

    if (req.body.action === "save") {
      const rate = Number(req.body.rate);

      if (!Number.isFinite(rate) || rate <= 0) {
        return res.status(400).send("Invalid price");
      }

      await db(
        
`UPDATE services
 SET rate=$1, admin_price_locked=TRUE
 WHERE id=$2 AND category='Instagram'
 AND service_group=ANY($3::text[])`,

        [rate, id, INSTAGRAM_GROUPS]
      );
    } else {
      const active = req.body.action === "enable";

await db(
  `UPDATE services
   SET active=$1,
       admin_disabled=$2
   WHERE id=$3`,
  [active, !active, id]
);
    }

    res.redirect("/admin/services");
  } catch (e) {
    next(e);
  }
});

/* ADMIN PAYMENTS */


app.get("/admin/payments", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const r = await db(`
      SELECT p.*,u.username,u.email FROM payments p
      JOIN users u ON u.id=p.user_id
      ORDER BY p.id DESC LIMIT 500
    `);

    const rows = r.rows.map(p => `
      <tr>
        <td>${esc(p.id)}</td>
        <td>${esc(p.username)}</td>
        <td>${esc(p.email || "")}</td>
        <td>₹${money(p.amount)}</td>
        <td>${esc(p.utr)}</td>
        <td>${esc(p.status)}</td>
        <td>${p.created_at ? new Date(p.created_at).toLocaleString("en-IN") : "—"}</td>
        <td>
          ${p.status === "Pending" ? `
            <form method="POST" action="/admin/payment/${esc(p.id)}">
              <button name="action" value="approve">Approve</button>
              <button name="action" value="reject">Reject</button>
            </form>` : "Processed"}
        </td>
      </tr>
    `).join("");

    res.send(page("Admin Payments", `
      <div class="admin-heading">
        <div><h1>Add Funds / Payments</h1>
        <p>Review and approve customer payments</p></div>
      </div>
      <div class="card">
        <div class="table-wrap">
          <table>
            <tr>
              <th>ID</th>
              <th>User</th>
              <th>Email</th>
              <th>Amount</th>
              <th>UTR</th>
              <th>Status</th>
              <th>Date & Time</th>
              <th>Action</th>
            </tr>
            ${rows || "<tr><td colspan='8'>No payments</td></tr>"}
          </table>
        </div>
      </div>
    `, req.session.user));
  } catch (e) { next(e); }
});

app.post("/admin/payment/:id", requireLogin, requireAdmin, async (req, res, next) => {
  const c = await pool.connect();

  try {
    await c.query("BEGIN");

    const r = await c.query(
      "SELECT * FROM payments WHERE id=$1 FOR UPDATE",
      [req.params.id]
    );

    const p = r.rows[0];

    if (!p || p.status !== "Pending") {
      throw new Error("Payment already processed");
    }

    if (req.body.action === "approve") {
      await c.query(
        "UPDATE users SET balance=balance+$1 WHERE id=$2",
        [p.amount, p.user_id]
      );
      await c.query(
        "UPDATE payments SET status='Approved' WHERE id=$1",
        [p.id]
      );
    } else if (req.body.action === "reject") {
      await c.query(
        "UPDATE payments SET status='Rejected' WHERE id=$1",
        [p.id]
      );
    } else {
      throw new Error("Invalid action");
    }

    await c.query("COMMIT");
    res.redirect("/admin/payments");
  } catch (e) {
    await c.query("ROLLBACK").catch(() => {});
    res.status(400).send(
      page("Admin Payments", message(e.message), req.session.user)
    );
  } finally {
    c.release();
  }
});

/* ADMIN REFUNDS */

app.get("/admin/refunds", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const r = await db(`
      SELECT f.*,u.username FROM refunds f
      JOIN users u ON u.id=f.user_id ORDER BY f.id DESC LIMIT 500
    `);

    const rows = r.rows.map(f => `
      <tr>
        <td>${esc(f.id)}</td>
        <td>${esc(f.username)}</td>
        <td>₹${money(f.amount)}</td>
        <td>${esc(f.reason)}</td>
        <td>${esc(f.status)}</td>
        <td>
          ${f.status === "Pending" ? `
            <form method="POST" action="/admin/refund/${esc(f.id)}">
              <button name="action" value="approve">Approve</button>
              <button name="action" value="reject">Reject</button>
            </form>` : "Processed"}
        </td>
      </tr>
    `).join("");

    res.send(page("Admin Refunds", `
      <div class="admin-heading">
        <div><h1>Refund Management</h1>
        <p>Approve or reject refund requests</p></div>
      </div>
      <div class="card">
        <div class="table-wrap">
          <table>
            <tr><th>ID</th><th>User</th><th>Amount</th><th>Reason</th><th>Status</th><th>Action</th></tr>
            ${rows || "<tr><td colspan='6'>No refunds</td></tr>"}
          </table>
        </div>
      </div>
    `, req.session.user));
  } catch (e) { next(e); }
});

app.post("/admin/refund/:id", requireLogin, requireAdmin, async (req, res, next) => {
  const c = await pool.connect();

  try {
    await c.query("BEGIN");

    const r = await c.query(
      "SELECT * FROM refunds WHERE id=$1 FOR UPDATE",
      [req.params.id]
    );

    const f = r.rows[0];

    if (!f || f.status !== "Pending") {
      throw new Error("Refund already processed");
    }

    if (req.body.action === "approve") {
      if (!f.funds_reserved) {
        const u = await c.query(
          "SELECT balance FROM users WHERE id=$1 FOR UPDATE",
          [f.user_id]
        );

        if (Number(u.rows[0]?.balance || 0) < Number(f.amount)) {
          throw new Error("Insufficient wallet balance");
        }

        await c.query(
          "UPDATE users SET balance=balance-$1 WHERE id=$2",
          [f.amount, f.user_id]
        );
      }

      await c.query(
        "UPDATE refunds SET status='Approved' WHERE id=$1",
        [f.id]
      );
    } else if (req.body.action === "reject") {
      if (f.funds_reserved) {
        await c.query(
          "UPDATE users SET balance=balance+$1 WHERE id=$2",
          [f.amount, f.user_id]
        );
      }

      await c.query(
        "UPDATE refunds SET status='Rejected' WHERE id=$1",
        [f.id]
      );
    } else {
      throw new Error("Invalid action");
    }

    await c.query("COMMIT");
    res.redirect("/admin/refunds");
  } catch (e) {
    await c.query("ROLLBACK").catch(() => {});
    res.status(400).send(
      page("Admin Refunds", message(e.message), req.session.user)
    );
  } finally {
    c.release();
  }
});

/* ADMIN USERS */

app.get("/admin/users", requireLogin, requireAdmin, async (req, res, next) => {
  try {
           const r = await db(`
      SELECT id,username,email,balance,is_admin,created_at
      FROM users ORDER BY id DESC LIMIT 500
    `); 


    const rows = r.rows.map(u => `
      <tr>
        <td>${esc(u.id)}</td>
        <td>${esc(u.username)}</td>
        <td>${esc(u.email || "")}</td>
        <td>₹${money(u.balance)}</td>
        <td>${u.is_admin ? "Admin" : "Customer"}</td>
        <td>
          ${!u.is_admin ? `
            <form method="POST" action="/admin/user/${esc(u.id)}">
              <input name="amount" type="number" step=".01" min="0"
                placeholder="Wallet amount" required>
              <button name="action" value="add">Add</button>
              <button name="action" value="remove">Deduct</button>
            </form>` : "Protected"}
        </td>
      </tr>
    `).join("");

    res.send(page("Admin Users", `
      <div class="admin-heading">
        <div><h1>Users Management</h1>
        <p>Customer accounts and wallet management</p></div>
      </div>
      <div class="card">
        <input id="userSearch" placeholder="Search users">
        <div class="table-wrap">
          <table>
            <tr><th>ID</th><th>Username</th><th>Email</th><th>Balance</th><th>Role</th><th>Wallet Control</th></tr>
            <tbody id="userRows">${rows}</tbody>
          </table>
        </div>
      </div>
      <script>
      document.getElementById('userSearch').addEventListener('input',e=>{
        document.querySelectorAll('#userRows tr').forEach(r=>{
          r.style.display=r.textContent.toLowerCase()
            .includes(e.target.value.toLowerCase())?'':'none';
        });
      });
      </script>
    `, req.session.user));
  } catch (e) { next(e); }
});

app.post("/admin/user/:id", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const amount = Number(req.body.amount);

    if (!Number.isInteger(id) || id < 1 ||
        !Number.isFinite(amount) || amount <= 0) {
      return res.status(400).send("Invalid user or amount");
    }

    if (!["add", "remove"].includes(req.body.action)) {
      return res.status(400).send("Invalid wallet action");
    }

    const change = req.body.action === "add" ? amount : -amount;

    const r = await db(
      `UPDATE users SET balance=balance+$1
       WHERE id=$2 AND is_admin=FALSE AND balance+$1>=0 RETURNING id`,
      [change, id]
    );

    if (!r.rows.length) {
      throw new Error("User not found or insufficient balance");
    }

    res.redirect("/admin/users");
  } catch (e) {
    res.status(400).send(
      page("Admin Users", message(e.message), req.session.user)
    );
  }
});



/* ADMIN ORDERS */

app.get("/admin/orders", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const r = await db(`
      SELECT o.*,u.username
      FROM orders o
      JOIN users u ON u.id=o.user_id
      ORDER BY o.id DESC
      LIMIT 500
    `);

    const rows = r.rows.map(o => {
      let safeLink = "";

      try {
        const parsed = new URL(String(o.link || ""));
        if (["http:", "https:"].includes(parsed.protocol)) {
          safeLink = parsed.href;
        }
      } catch {}

      const date = o.created_at
        ? new Date(o.created_at).toLocaleString("en-IN", {
            day: "2-digit",
            month: "2-digit",
            year: "numeric",
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit"
          })
        : "—";

      return `
        <tr class="admin-order-row"
            data-status="${esc(String(o.status || "").toLowerCase())}">
          <td>${esc(o.id)}</td>
<td>${esc(o.username)}</td>
<td>${esc(o.service_name || "Service")}</td>
<td>${date}</td>
          <td>
            ${safeLink
              ? `<a href="${esc(safeLink)}" target="_blank" rel="noopener noreferrer">${esc(o.link)}</a>`
              : "—"}
          </td>
          <td>₹${money(o.charge)}</td>
          <td>${esc(o.start_count ?? "—")}</td>
          <td>${esc(o.quantity)}</td>
          <td>${esc(o.status)}</td>
          <td>${esc(o.provider_order_id || "—")}</td>
          <td>
            <form method="POST" action="/admin/order/${esc(o.id)}">
              <select name="status">
                ${["Pending","Processing","In Progress","Completed","Partial","Canceled","Failed"].map(s =>
                  `<option value="${s}" ${o.status===s?"selected":""}>${s}</option>`
                ).join("")}
              </select>
              <button>Update</button>
            </form>
          </td>
        </tr>
      `;
    }).join("");

    res.send(page("Admin Orders", `
      <style>
        .admin-order-tabs {
          display:flex;
          gap:7px;
          overflow-x:auto;
          padding:8px 0 14px;
        }
        .admin-order-tabs button {
          white-space:nowrap;
          padding:9px 13px;
          font-size:12px;
          background:#dceff1;
          color:#31515b;
        }
        .admin-order-tabs button.active {
          background:#16b5d0;
          color:white;
        }
        .admin-order-table {
          min-width:1100px;
          font-size:12px;
        }
        .admin-order-table th {
          background:#e8f5f3;
        }
        .admin-order-table td {
          background:#f5fcfa;
          vertical-align:middle;
          overflow-wrap:anywhere;
        }
        .admin-order-table a {
          color:#1679b9;
          word-break:break-all;
        }
        .admin-order-table select {
          min-width:120px;
        }
      </style>

      <div class="admin-heading">
        <div>
          <h1>Orders Management</h1>
          <p>Customer Orders History</p>
        </div>
      </div>

      <div class="card">
        <div class="admin-order-tabs" id="adminOrderTabs">
          <button class="active" data-filter="all">All</button>
          <button data-filter="pending">Pending</button>
          <button data-filter="in progress">In Progress</button>
          <button data-filter="completed">Completed</button>
          <button data-filter="partial">Partial</button>
          <button data-filter="processing">Processing</button>
          <button data-filter="canceled">Canceled</button>
        </div>

        <input
          type="search"
          id="adminOrderSearch"
          placeholder="Search Order ID, username or link...">

        <div class="table-wrap">
          <table class="admin-order-table">
            <thead>
              <tr>
                <th>ID</th>
<th>User</th>
<th>Service</th>
<th>Date</th>
<th>Link</th>
                <th>Charge</th>
                <th>Start Count</th>
                <th>Quantity</th>
                <th>Status</th>
                <th>Provider ID</th>
                <th>Update</th>
              </tr>
            </thead>
            <tbody id="adminOrderRows">
              ${rows || "<tr><td colspan='11'>No orders</td></tr>"}
            </tbody>
          </table>
        </div>
      </div>

      <script>
        let adminOrderFilter = "all";

        const adminRows = document.querySelectorAll(
          "#adminOrderRows .admin-order-row"
        );

        function filterAdminOrders() {
          const search = document.getElementById(
            "adminOrderSearch"
          ).value.toLowerCase();

          adminRows.forEach(row => {
            const status = row.dataset.status;
            const matchStatus =
              adminOrderFilter === "all" ||
              status === adminOrderFilter;

            const matchSearch =
              row.textContent.toLowerCase().includes(search);

            row.style.display =
              matchStatus && matchSearch ? "" : "none";
          });
        }

        document.querySelectorAll(
          "#adminOrderTabs button"
        ).forEach(button => {
          button.addEventListener("click", () => {
            document.querySelectorAll(
              "#adminOrderTabs button"
            ).forEach(b => b.classList.remove("active"));

            button.classList.add("active");
            adminOrderFilter = button.dataset.filter;
            filterAdminOrders();
          });
        });

        document.getElementById(
          "adminOrderSearch"
        ).addEventListener("input", filterAdminOrders);
      </script>
    `, req.session.user));

  } catch (e) {
    next(e);
  }
});


/* ADMIN MANUAL ORDER STATUS UPDATE */

app.post("/admin/order/:id", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const status = String(req.body.status || "").trim();

    const allowedStatuses = [
      "Pending",
      "Processing",
      "In Progress",
      "Completed",
      "Partial",
      "Canceled",
      "Failed"
    ];

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).send("Invalid order ID");
    }

    if (!allowedStatuses.includes(status)) {
      return res.status(400).send("Invalid order status");
    }

    const result = await db(
      `UPDATE orders
       SET status=$1
       WHERE id=$2
       RETURNING id`,
      [status, id]
    );

    if (!result.rows.length) {
      return res.status(404).send("Order not found");
    }

    res.redirect("/admin/orders");

  } catch (e) {
    next(e);
  }
});



/* TRANSACTION HISTORY */

app.get("/admin/transactions", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const r = await db(`
      SELECT p.id,p.user_id,u.username,p.amount,p.utr,p.status,p.created_at
      FROM payments p JOIN users u ON u.id=p.user_id
      ORDER BY p.id DESC LIMIT 500
    `);

    const rows = r.rows.map(p => `
      <tr>
        <td>${esc(p.id)}</td>
        <td>${esc(p.username)}</td>
        <td>₹${money(p.amount)}</td>
        <td>${esc(p.utr)}</td>
        <td>${esc(p.status)}</td>
        <td>${new Date(p.created_at).toLocaleString("en-IN")}</td>
      </tr>
    `).join("");

    res.send(page("Admin Transactions", `
      <div class="admin-heading">
        <div><h1>Transactions History</h1>
        <p>Payment transaction records</p></div>
      </div>
      <div class="card">
        <div class="table-wrap">
          <table>
            <tr><th>ID</th><th>User</th><th>Amount</th><th>UTR</th><th>Status</th><th>Date</th></tr>
            ${rows}
          </table>
        </div>
      </div>
    `, req.session.user));
  } catch (e) { next(e); }
});

/* ADMIN TRANSFER HISTORY */

app.get("/admin/transfers", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const r = await db(`
      SELECT t.*,s.username AS sender_name,r.username AS receiver_name
      FROM transfers t
      JOIN users s ON s.id=t.sender_id
      JOIN users r ON r.id=t.receiver_id
      ORDER BY t.id DESC LIMIT 1000
    `);

    const rows = r.rows.map(t => `
      <tr>
        <td>${esc(t.id)}</td>
        <td>${esc(t.sender_name)}</td>
        <td>${esc(t.receiver_name)}</td>
        <td>₹${money(t.amount)}</td>
        <td>${esc(t.status)}</td>
        <td>${new Date(t.created_at).toLocaleString("en-IN")}</td>
      </tr>
    `).join("");

    res.send(page("Admin Transfers", `
      <div class="admin-heading">
        <div><h1>Transfer History</h1>
        <p>All customer wallet transfers</p></div>
      </div>
      <div class="card">
        <div class="table-wrap">
          <table>
            <tr><th>ID</th><th>Sender</th><th>Receiver</th><th>Amount</th><th>Status</th><th>Date</th></tr>
            ${rows || "<tr><td colspan='6'>No transfers yet</td></tr>"}
          </table>
        </div>
      </div>
    `, req.session.user));
  } catch(e) { next(e); }
});

/* ADMIN REFERRAL MANAGEMENT */

app.get("/admin/referrals", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const [r, bonus, enabled] = await Promise.all([
      db(`
        SELECT f.*,a.username AS referrer_name,b.username AS referred_name
        FROM referrals f
        JOIN users a ON a.id=f.referrer_id
        JOIN users b ON b.id=f.referred_user_id
        ORDER BY f.id DESC LIMIT 1000
      `),
      setting("referral_bonus"),
      setting("referral_enabled")
    ]);

    const rows = r.rows.map(f => `
      <tr>
        <td>${esc(f.id)}</td>
        <td>${esc(f.referrer_name)}</td>
        <td>${esc(f.referred_name)}</td>
        <td>₹${money(f.bonus)}</td>
        <td>${esc(f.status)}</td>
        <td>
          ${f.status === "Pending" ? `
            <form method="POST" action="/admin/referral/${esc(f.id)}">
              <button name="action" value="approve">Approve Bonus</button>
              <button name="action" value="reject">Reject</button>
            </form>` : "Processed"}
        </td>
      </tr>
    `).join("");

    res.send(page("Admin Referrals", `
      <div class="admin-heading">
        <div><h1>Referral Management</h1>
        <p>Manage referral rewards and bonus approvals</p></div>
      </div>
      <div class="card">
        <p>Referral Program: <b>${enabled === "true" ? "Enabled" : "Disabled"}</b></p>
        <p>Current Bonus: <b>₹${money(bonus)}</b></p>
        <form method="POST" action="/admin/referral-settings">
          <label>Referral Bonus (₹)</label>
          <input name="bonus" type="number" min="0" max="10000"
            step=".01" value="${esc(bonus)}" required>
          <button name="enabled" value="true">Save & Enable</button>
          <button name="enabled" value="false">Save & Disable</button>
        </form>
      </div>
      <div class="card">
        <div class="table-wrap">
          <table>
            <tr><th>ID</th><th>Referrer</th><th>New User</th><th>Bonus</th><th>Status</th><th>Action</th></tr>
            ${rows || "<tr><td colspan='6'>No referrals</td></tr>"}
          </table>
        </div>
      </div>
    `, req.session.user));
  } catch(e) { next(e); }
});

app.post("/admin/referral-settings", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const bonus = Number(req.body.bonus);

    if (!validAmount(bonus, 0, 10000)) {
      throw new Error("Invalid referral bonus");
    }

    await setSetting("referral_bonus", bonus);
    await setSetting("referral_enabled", req.body.enabled === "true");

    res.redirect("/admin/referrals");
  } catch(e) {
    res.status(400).send(
      page("Admin Referrals", message(e.message), req.session.user)
    );
  }
});

app.post("/admin/referral/:id", requireLogin, requireAdmin, async (req, res, next) => {
  const c = await pool.connect();

  try {
    await c.query("BEGIN");

    const r = await c.query(
      "SELECT * FROM referrals WHERE id=$1 FOR UPDATE",
      [req.params.id]
    );

    const f = r.rows[0];

    if (!f || f.status !== "Pending") {
      throw new Error("Referral already processed");
    }

    if (req.body.action === "approve") {
      const bonus = Number(await setting("referral_bonus"));

      if (!Number.isFinite(bonus) || bonus < 0) {
        throw new Error("Invalid referral bonus setting");
      }

      await c.query(
        "UPDATE users SET balance=balance+$1 WHERE id=$2",
        [bonus, f.referrer_id]
      );

      await c.query(
        "UPDATE referrals SET bonus=$1,status='Approved' WHERE id=$2",
        [bonus, f.id]
      );
    } else if (req.body.action === "reject") {
      await c.query(
        "UPDATE referrals SET status='Rejected' WHERE id=$1",
        [f.id]
      );
    } else {
      throw new Error("Invalid action");
    }

    await c.query("COMMIT");
    res.redirect("/admin/referrals");
  } catch(e) {
    await c.query("ROLLBACK").catch(() => {});
    res.status(400).send(
      page("Admin Referrals", message(e.message), req.session.user)
    );
  } finally {
    c.release();
  }
});

/* REPORTS */

app.get("/admin/reports", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const r = await db(`
      SELECT
        (SELECT COUNT(*) FROM users) AS users,
        (SELECT COUNT(*) FROM orders) AS orders,
        (SELECT COALESCE(SUM(charge),0) FROM orders) AS order_sales,
        (SELECT COALESCE(SUM(amount),0) FROM payments WHERE status='Approved') AS payments,
        (SELECT COUNT(*) FROM payments WHERE status='Approved') AS successful_payments,
        (SELECT COUNT(*) FROM payments WHERE status='Rejected') AS rejected_payments,
        (SELECT COUNT(*) FROM transfers) AS transfers,
        (SELECT COUNT(*) FROM referrals) AS referrals
    `);

    const x = r.rows[0];

    res.send(page("Admin Reports", `
      <div class="admin-heading">
        <div><h1>Reports & Analytics</h1>
        <p>Website performance overview</p></div>
      </div>
      <div class="stat-grid">
        <div class="stat-card blue"><div class="number">${esc(x.users)}</div><div>Users</div></div>
        <div class="stat-card purple"><div class="number">${esc(x.orders)}</div><div>Orders</div></div>
        <div class="stat-card green"><div class="number">₹${money(x.payments)}</div><div>Approved Payments</div></div>
        <div class="stat-card orange"><div class="number">₹${money(x.order_sales)}</div><div>Order Charges</div></div>
      </div>
      <div class="card">
        <h3>Website Report</h3>
        <p>Successful payments: <b>${esc(x.successful_payments)}</b></p>
        <p>Rejected payments: <b>${esc(x.rejected_payments)}</b></p>
        <p>Total transfers: <b>${esc(x.transfers)}</b></p>
        <p>Total referrals: <b>${esc(x.referrals)}</b></p>
        <p>Total approved payment amount: <b>₹${money(x.payments)}</b></p>
      </div>
    `, req.session.user));
  } catch (e) { next(e); }
});

/* WEBSITE SETTINGS */

app.get("/admin/settings", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const [servicesEnabled, providerEnabled, terms, rules] = await Promise.all([
      setting("services_enabled"),
      setting("provider_enabled"),
      setting("terms_text"),
      setting("rules_text")
    ]);

    res.send(page("Admin Settings", `
      <div class="admin-heading">
        <div><h1>Website Settings</h1>
        <p>Manage website availability and customer rules</p></div>
      </div>
      <div class="card">
        <h3>Website Service Settings</h3>
        <p>Customer services: <b>${servicesEnabled === "true" ? "Enabled" : "Disabled"}</b></p>
        <form method="POST" action="/admin/services-toggle">
          <button name="value" value="true">Enable Services</button>
          <button name="value" value="false">Disable Services</button>
        </form>
        <hr>
        <p>API Provider: <b>${providerEnabled === "true" ? "Enabled" : "Disabled"}</b></p>
        <a href="/admin/provider">Manage API Provider →</a>
      </div>
      <div class="card">
        <h3>Terms & Conditions</h3>
        <form method="POST" action="/admin/settings/content">
          <label>Terms Text</label>
          <textarea name="terms" rows="7" required>${esc(terms)}</textarea>
          <label>Rules Text</label>
          <textarea name="rules" rows="7" required>${esc(rules)}</textarea>
          <button style="width:100%">Save Terms & Rules</button>
        </form>
      </div>
      <div class="card">
        <h3>Website Information</h3>
        <p>Brand: Digital Marketing Agency India</p>
        <p>Currency: Indian Rupees (₹)</p>
        <p>Support: WhatsApp and Telegram</p>
        <p class="muted">Google OAuth, payment QR and API credentials are controlled through Render Environment Variables and the public folder.</p>
      </div>
    `, req.session.user));
  } catch (e) { next(e); }
});

app.post("/admin/settings/content", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const terms = String(req.body.terms || "").trim();
    const rules = String(req.body.rules || "").trim();

    if (!terms || !rules || terms.length > 15000 || rules.length > 15000) {
      throw new Error("Terms and Rules are required and must be under 15000 characters");
    }

    await setSetting("terms_text", terms);
    await setSetting("rules_text", rules);

    res.redirect("/admin/settings");
  } catch(e) {
    res.status(400).send(
      page("Admin Settings", message(e.message), req.session.user)
    );
  }
});

/* SUPPORT MESSAGES */

app.get("/admin/support", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const r = await db(`
      SELECT t.*,u.username,u.email FROM tickets t
      JOIN users u ON u.id=t.user_id ORDER BY t.id DESC LIMIT 300
    `);

    const rows = r.rows.map(t => `
      <tr>
        <td>${esc(t.id)}</td>
        <td>${esc(t.username)}</td>
        <td>${esc(t.email || "")}</td>
        <td>${esc(t.message)}</td>
        <td>${esc(t.status)}</td>
        <td>
          <form method="POST" action="/admin/ticket/${esc(t.id)}">
            <select name="status"><option>Open</option><option>Closed</option></select>
            <button>Update</button>
          </form>
        </td>
      </tr>
    `).join("");

    res.send(page("Admin Support", `
      <div class="admin-heading">
        <div><h1>Support Messages</h1>
        <p>Customer support requests</p></div>
      </div>
      <div class="card">
        <div class="table-wrap">
          <table>
            <tr><th>ID</th><th>User</th><th>Email</th><th>Message</th><th>Status</th><th>Action</th></tr>
            ${rows}
          </table>
        </div>
      </div>
    `, req.session.user));
  } catch (e) { next(e); }
});

app.post("/admin/ticket/:id", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    if (!["Open", "Closed"].includes(req.body.status)) {
      return res.status(400).send("Invalid ticket status");
    }

    await db(
      "UPDATE tickets SET status=$1 WHERE id=$2",
      [req.body.status, req.params.id]
    );

    res.redirect("/admin/support");
  } catch (e) { next(e); }
});

/* LOGOUT */

app.get("/logout", (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("royal.sid");
    res.redirect("/login");
  });
});

/* HEALTH */

app.get("/health", async (req, res) => {
  try {
    await db("SELECT 1");

    res.status(200).json({
      status: "ok",
      app: "Digital Marketing Agency India",
      database: "connected",
      timestamp: new Date().toISOString()
    });
  } catch (e) {
    console.error("Health error:", e.message);

    res.status(503).json({
      status: "error",
      app: "Digital Marketing Agency India",
      database: "disconnected",
      timestamp: new Date().toISOString()
    });
  }
});

/* ERROR HANDLER */

app.use((err, req, res, next) => {
  console.error("Server error:", err);

  if (res.headersSent) return next(err);

  res.status(500).send("Server error. Please try again later.");
});

/* SERVER START */

const PORT = Number(process.env.PORT) || 3000;
let server;
let shuttingDown = false;

async function startServer() {
  try {
    console.log("Starting Digital Marketing Agency India...");
    await setupDatabase();
    console.log("Database setup completed");

    server = app.listen(PORT, "0.0.0.0", () => {
      console.log("Digital Marketing Agency India running on port " + PORT);
      console.log("Health check: /health");
    });

    server.on("error", err => {
      console.error("HTTP server error:", err);
      process.exit(1);
    });
  } catch (err) {
    console.error("Startup failed:", err);
    await pool.end().catch(() => {});
    process.exit(1);
  }
}

/* GRACEFUL SHUTDOWN */

async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;

  console.log(signal + " received. Shutting down...");

  const forceExit = setTimeout(() => {
    console.error("Forced shutdown");
    process.exit(1);
  }, 10000);

  forceExit.unref();

  try {
    if (server) {
      await new Promise(resolve => server.close(resolve));
    }

    await pool.end();
    clearTimeout(forceExit);
    process.exit(0);
  } catch (e) {
    console.error("Shutdown error:", e);
    clearTimeout(forceExit);
    process.exit(1);
  }
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

process.on("unhandledRejection", reason => {
  console.error("Unhandled Promise Rejection:", reason);
});

process.on("uncaughtException", err => {
  console.error("Uncaught Exception:", err);
  shutdown("UNCAUGHT_EXCEPTION");
});

startServer();
