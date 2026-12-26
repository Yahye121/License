"use strict";

const express = require("express");
const crypto = require("crypto");
const path = require("path");
const { Pool } = require("pg");
const rateLimit = require("express-rate-limit");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ADMIN_USERNAME = process.env.ADMIN_USERNAME;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
const APP_NAME = process.env.APP_NAME || "YAAYA_OWNERS_834987";

if (!process.env.DATABASE_URL || !ADMIN_USERNAME || !ADMIN_PASSWORD || !SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error("Missing required env vars: DATABASE_URL, ADMIN_USERNAME, ADMIN_PASSWORD, SESSION_SECRET (32+ chars).");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

app.set("trust proxy", 1);
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));
app.use(express.static(path.join(__dirname, "public")));

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });
const verifyLimiter = rateLimit({ windowMs: 60 * 1000, limit: 60, standardHeaders: true, legacyHeaders: false });

function sha256(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function sign(value) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("hex");
}
function makeCookie(value) {
  const payload = Buffer.from(JSON.stringify(value)).toString("base64url");
  return payload + "." + sign(payload);
}
function readCookie(raw) {
  if (!raw) return null;
  const [payload, signature] = raw.split(".");
  if (!payload || !signature || !safeEqual(signature, sign(payload))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.exp || data.exp < Date.now()) return null;
    return data;
  } catch { return null; }
}
function getAdmin(req) {
  const cookies = Object.fromEntries((req.headers.cookie || "").split(";").map(x => {
    const i = x.indexOf("=");
    return i < 0 ? ["", ""] : [x.slice(0, i).trim(), decodeURIComponent(x.slice(i + 1).trim())];
  }));
  return readCookie(cookies.yaya_admin);
}
function requireAdmin(req, res, next) {
  const session = getAdmin(req);
  if (!session || session.role !== "admin") return res.status(401).json({ error: "Login required" });
  req.admin = session;
  next();
}
function cleanText(value, max = 100) {
  return String(value ?? "").trim().slice(0, max);
}
function makeKey() {
  return "YAYA-" + crypto.randomBytes(3).toString("hex").toUpperCase() + "-" +
    crypto.randomBytes(3).toString("hex").toUpperCase() + "-" +
    crypto.randomBytes(3).toString("hex").toUpperCase();
}
function expiryFromDays(days) {
  const n = Number(days);
  if (n === 0) return null; // lifetime
  if (!Number.isInteger(n) || n < 1 || n > 3650) throw new Error("Days must be 0 (lifetime) or 1-3650.");
  return new Date(Date.now() + n * 86400000);
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS licenses (
      id BIGSERIAL PRIMARY KEY,
      key_hash CHAR(64) UNIQUE NOT NULL,
      key_hint VARCHAR(32) NOT NULL,
      product VARCHAR(80) NOT NULL DEFAULT 'LUA-SCRIPT',
      note VARCHAR(250) NOT NULL DEFAULT '',
      status VARCHAR(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active','banned','revoked')),
      max_devices INTEGER NOT NULL DEFAULT 1 CHECK (max_devices BETWEEN 1 AND 20),
      expires_at TIMESTAMPTZ NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS license_devices (
      id BIGSERIAL PRIMARY KEY,
      license_id BIGINT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
      device_hash CHAR(64) NOT NULL,
      first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (license_id, device_hash)
    );
    CREATE INDEX IF NOT EXISTS idx_licenses_created ON licenses(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_devices_license ON license_devices(license_id);
  `);
}

app.get("/health", async (_req, res) => {
  try { await pool.query("SELECT 1"); res.json({ ok: true, app: APP_NAME }); }
  catch { res.status(503).json({ ok: false }); }
});

app.get("/api/config", (_req, res) => res.json({ appName: APP_NAME }));

app.post("/admin/login", loginLimiter, (req, res) => {
  const username = cleanText(req.body.username, 100);
  const password = String(req.body.password || "");
  if (!safeEqual(username, ADMIN_USERNAME) || !safeEqual(password, ADMIN_PASSWORD)) {
    return res.status(401).json({ error: "Username ama password waa khaldan yahay." });
  }
  const cookie = makeCookie({ role: "admin", exp: Date.now() + 8 * 60 * 60 * 1000 });
  res.setHeader("Set-Cookie", `yaya_admin=${encodeURIComponent(cookie)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`);
  res.json({ ok: true });
});

app.post("/admin/logout", (_req, res) => {
  res.setHeader("Set-Cookie", "yaya_admin=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");
  res.json({ ok: true });
});

app.get("/admin/me", requireAdmin, (_req, res) => res.json({ ok: true, username: ADMIN_USERNAME }));

app.get("/admin/stats", requireAdmin, async (_req, res) => {
  const q = await pool.query(`
    SELECT COUNT(*)::int AS total,
      COUNT(*) FILTER (WHERE status='active' AND (expires_at IS NULL OR expires_at > NOW()))::int AS active,
      COUNT(*) FILTER (WHERE status='banned')::int AS banned,
      COUNT(*) FILTER (WHERE status='revoked' OR (expires_at IS NOT NULL AND expires_at <= NOW()))::int AS expired
    FROM licenses
  `);
  res.json(q.rows[0]);
});

app.get("/admin/licenses", requireAdmin, async (req, res) => {
  const search = `%${cleanText(req.query.search, 80)}%`;
  const q = await pool.query(`
    SELECT l.id, l.key_hint, l.product, l.note, l.status, l.max_devices, l.expires_at, l.created_at,
      COUNT(d.id)::int AS device_count
    FROM licenses l LEFT JOIN license_devices d ON d.license_id=l.id
    WHERE l.key_hint ILIKE $1 OR l.product ILIKE $1 OR l.note ILIKE $1
    GROUP BY l.id ORDER BY l.created_at DESC LIMIT 200
  `, [search]);
  res.json(q.rows);
});

app.post("/admin/licenses", requireAdmin, async (req, res) => {
  try {
    const product = cleanText(req.body.product || "LUA-SCRIPT", 80);
    const note = cleanText(req.body.note, 250);
    const maxDevices = Number(req.body.maxDevices || 1);
    if (!Number.isInteger(maxDevices) || maxDevices < 1 || maxDevices > 20) return res.status(400).json({ error: "Device limit: 1 ilaa 20." });
    const expiresAt = expiryFromDays(req.body.days === undefined ? 30 : req.body.days);
    const rawKey = makeKey();
    const result = await pool.query(
      `INSERT INTO licenses (key_hash,key_hint,product,note,max_devices,expires_at)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
      [sha256(rawKey), rawKey.slice(-4), product, note, maxDevices, expiresAt]
    );
    res.status(201).json({ ok: true, id: result.rows[0].id, key: rawKey });
  } catch (e) { res.status(400).json({ error: e.message || "Could not create key." }); }
});

app.patch("/admin/licenses/:id/status", requireAdmin, async (req, res) => {
  const status = cleanText(req.body.status, 16);
  if (!["active", "banned", "revoked"].includes(status)) return res.status(400).json({ error: "Invalid status." });
  const q = await pool.query("UPDATE licenses SET status=$1, updated_at=NOW() WHERE id=$2 RETURNING id", [status, req.params.id]);
  if (!q.rowCount) return res.status(404).json({ error: "Key not found." });
  res.json({ ok: true });
});

app.post("/admin/licenses/:id/reset-devices", requireAdmin, async (req, res) => {
  await pool.query("DELETE FROM license_devices WHERE license_id=$1", [req.params.id]);
  res.json({ ok: true });
});

app.delete("/admin/licenses/:id", requireAdmin, async (req, res) => {
  const q = await pool.query("DELETE FROM licenses WHERE id=$1 RETURNING id", [req.params.id]);
  if (!q.rowCount) return res.status(404).json({ error: "Key not found." });
  res.json({ ok: true });
});

// Generic Lua software license verification. No game-memory or gameplay integration.
async function verifyLicense(req, res) {
  const key = cleanText(req.body.key || req.body.user_key, 100);
  const product = cleanText(req.body.product || req.body.game || "LUA-SCRIPT", 80);
  const deviceId = cleanText(req.body.device_id || req.body.serial, 200);
  if (!key || !deviceId) return res.status(400).json({ status: false, message: "key and device_id are required" });

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const found = await client.query("SELECT * FROM licenses WHERE key_hash=$1 FOR UPDATE", [sha256(key)]);
    if (!found.rowCount) {
      await client.query("ROLLBACK");
      return res.status(403).json({ status: false, message: "Invalid key" });
    }
    const license = found.rows[0];
    if (license.product !== product) {
      await client.query("ROLLBACK");
      return res.status(403).json({ status: false, message: "Wrong product" });
    }
    if (license.status !== "active") {
      await client.query("ROLLBACK");
      return res.status(403).json({ status: false, message: "Key is not active" });
    }
    if (license.expires_at && new Date(license.expires_at).getTime() <= Date.now()) {
      await client.query("ROLLBACK");
      return res.status(403).json({ status: false, message: "Key expired" });
    }

    const deviceHash = sha256(deviceId);
    const existing = await client.query("SELECT id FROM license_devices WHERE license_id=$1 AND device_hash=$2", [license.id, deviceHash]);
    if (!existing.rowCount) {
      const count = await client.query("SELECT COUNT(*)::int AS n FROM license_devices WHERE license_id=$1", [license.id]);
      if (count.rows[0].n >= license.max_devices) {
        await client.query("ROLLBACK");
        return res.status(403).json({ status: false, message: "Device limit reached" });
      }
      await client.query("INSERT INTO license_devices (license_id,device_hash) VALUES ($1,$2)", [license.id, deviceHash]);
    } else {
      await client.query("UPDATE license_devices SET last_seen=NOW() WHERE license_id=$1 AND device_hash=$2", [license.id, deviceHash]);
    }
    await client.query("COMMIT");
    return res.json({ status: true, data: { valid: true, expires_at: license.expires_at, product: license.product } });
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("verify error", e.message);
    return res.status(500).json({ status: false, message: "Verification temporarily unavailable" });
  } finally { client.release(); }
}
app.post("/api/verify", verifyLimiter, verifyLicense);
app.post("/api/verify.php", verifyLimiter, verifyLicense);
app.post("/connect", verifyLimiter, verifyLicense);

app.get("*", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

initDb().then(() => {
  app.listen(PORT, "0.0.0.0", () => console.log(`${APP_NAME} listening on ${PORT}`));
}).catch(err => {
  console.error("Database initialization failed:", err);
  process.exit(1);
});
