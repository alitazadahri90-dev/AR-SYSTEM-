const express = require("express");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ADMIN_SECRET = process.env.ADMIN_SECRET;
const DB_FILE = path.join(__dirname, "licenses.json");

if (!ADMIN_SECRET || ADMIN_SECRET.length < 24) {
  console.error("Set ADMIN_SECRET to a random secret of at least 24 characters.");
  process.exit(1);
}

app.disable("x-powered-by");
app.use(express.json({ limit: "32kb" }));
app.use(express.static(path.join(__dirname, "public")));

function loadDB() {
  if (!fs.existsSync(DB_FILE)) return { licenses: [], logs: [] };
  try {
    const data = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    return { licenses: Array.isArray(data.licenses) ? data.licenses : [],
             logs: Array.isArray(data.logs) ? data.logs : [] };
  } catch {
    throw new Error("licenses.json is invalid JSON; back it up and repair it before starting.");
  }
}
function saveDB(db) {
  const temp = DB_FILE + ".tmp";
  fs.writeFileSync(temp, JSON.stringify(db, null, 2), { mode: 0o600 });
  fs.renameSync(temp, DB_FILE);
}
function logEvent(db, action, key, hwid, status) {
  db.logs.unshift({ id: crypto.randomUUID(), timestamp: new Date().toISOString(),
    action, key, hwid: hwid || "N/A", status });
  db.logs.length = Math.min(db.logs.length, 300);
}
function adminAuth(req, res, next) {
  const supplied = Buffer.from(String(req.get("x-admin-key") || ""));
  const expected = Buffer.from(ADMIN_SECRET);
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected))
    return res.status(401).json({ error: "UNAUTHORIZED" });
  next();
}
function cleanString(value, max = 120) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}
function publicCors(req, res, next) {
  // Verification uses no cookies. Configure EXTENSION_ORIGIN to restrict browser origins.
  const allowed = process.env.EXTENSION_ORIGIN;
  const origin = req.get("origin");
  if (!allowed || allowed === "*" || origin === allowed) {
    res.set("Access-Control-Allow-Origin", allowed === "*" ? "*" : (origin || "*"));
    res.set("Vary", "Origin");
    res.set("Access-Control-Allow-Headers", "Content-Type, X-Fingerprint");
    res.set("Access-Control-Allow-Methods", "POST, OPTIONS");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
}
app.use("/api/v1", publicCors);

app.post("/api/v1/verify", (req, res) => {
  const key = cleanString(req.body?.license_key, 100).toUpperCase();
  const deviceId = cleanString(req.body?.fingerprint || req.body?.hwid || req.get("x-fingerprint"), 256);
  if (!key || !deviceId) return res.status(400).json({ valid: false, code: "MISSING_PARAMS" });

  const db = loadDB();
  const record = db.licenses.find(x => x.key === key);
  const deny = (code, message) => {
    logEvent(db, "VERIFY_ATTEMPT", key, deviceId, code);
    saveDB(db);
    return res.status(403).json({ valid: false, code, message });
  };
  if (!record) return deny("INVALID_KEY", "License key does not exist.");
  if (["banned", "revoked"].includes(record.status)) return deny("REVOKED", "License is suspended.");
  const now = Date.now();
  if (record.expiresAt && now > record.expiresAt) {
    record.status = "expired";
    return deny("EXPIRED", "License has expired.");
  }
  if (!record.hwid) {
    record.hwid = deviceId;
    record.activatedAt = now;
    record.status = "active";
  } else if (record.hwid !== deviceId) {
    return deny("HWID_MISMATCH", "License is bound to another device.");
  }
  record.lastSeen = now;
  record.checkCount = (record.checkCount || 0) + 1;
  logEvent(db, "VERIFY_SUCCESS", key, deviceId, "OK");
  saveDB(db);
  const signature = crypto.createHmac("sha256", ADMIN_SECRET)
    .update(`${record.key}:${deviceId}:${record.expiresAt || "LIFETIME"}`).digest("hex");
  res.json({ valid: true, code: "ACTIVE", plan: record.plan,
    expiresAt: record.expiresAt, serverTime: now, signature });
});

app.get("/api/admin/state", adminAuth, (req, res) => {
  const db = loadDB(), now = Date.now();
  for (const item of db.licenses) {
    if (item.expiresAt && now > item.expiresAt && item.status === "active") item.status = "expired";
  }
  saveDB(db);
  res.json({ licenses: db.licenses, logs: db.logs });
});
app.post("/api/admin/generate", adminAuth, (req, res) => {
  const prefix = cleanString(req.body?.prefix || "KEY", 12).replace(/[^a-z0-9]/gi, "").toUpperCase() || "KEY";
  const label = cleanString(req.body?.label || "User", 80);
  const plan = ["PRO", "VIP", "TRIAL"].includes(req.body?.plan) ? req.body.plan : "PRO";
  const days = Number(req.body?.days);
  const count = Number(req.body?.count);
  if (!Number.isInteger(days) || days < 0 || days > 36500 ||
      !Number.isInteger(count) || count < 1 || count > 50)
    return res.status(400).json({ error: "days must be 0..36500 and count 1..50" });
  const db = loadDB(), created = [];
  for (let i = 0; i < count; i++) {
    let key;
    do {
      key = `${prefix}-${crypto.randomBytes(2).toString("hex").toUpperCase()}-${crypto.randomBytes(2).toString("hex").toUpperCase()}-${crypto.randomBytes(2).toString("hex").toUpperCase()}`;
    } while (db.licenses.some(x => x.key === key));
    const durationMs = days > 0 ? days * 86400000 : null;
    const entry = { key, label, plan, status: "unused", hwid: null, createdAt: Date.now(),
      activatedAt: null, expiresAt: durationMs ? Date.now() + durationMs : null,
      durationDays: days, lastSeen: null, checkCount: 0 };
    db.licenses.unshift(entry); created.push(entry);
    logEvent(db, "KEY_GENERATED", key, null, plan);
  }
  saveDB(db);
  res.json({ success: true, created });
});
app.post("/api/admin/action", adminAuth, (req, res) => {
  const key = cleanString(req.body?.key, 100).toUpperCase();
  const action = cleanString(req.body?.action, 24);
  const db = loadDB(), record = db.licenses.find(x => x.key === key);
  if (!record) return res.status(404).json({ error: "KEY_NOT_FOUND" });
  if (action === "reset_hwid") {
    record.hwid = null; record.activatedAt = null;
    record.status = record.expiresAt && Date.now() > record.expiresAt ? "expired" : "unused";
    logEvent(db, "HWID_RESET", key, null, "UNBOUND");
  } else if (action === "ban") {
    record.status = "banned"; logEvent(db, "KEY_BANNED", key, record.hwid, "BANNED");
  } else if (action === "unban") {
    record.status = record.expiresAt && Date.now() > record.expiresAt ? "expired" : (record.hwid ? "active" : "unused");
    logEvent(db, "KEY_UNBANNED", key, record.hwid, record.status.toUpperCase());
  } else if (action === "extend") {
    const extraDays = Number(req.body?.extraDays || 30);
    if (!Number.isInteger(extraDays) || extraDays < 1 || extraDays > 36500)
      return res.status(400).json({ error: "extraDays must be 1..36500" });
    const base = record.expiresAt && record.expiresAt > Date.now() ? record.expiresAt : Date.now();
    record.expiresAt = base + extraDays * 86400000;
    if (record.status === "expired") record.status = record.hwid ? "active" : "unused";
    logEvent(db, "KEY_EXTENDED", key, record.hwid, `+${extraDays}D`);
  } else if (action === "delete") {
    db.licenses = db.licenses.filter(x => x.key !== key);
    logEvent(db, "KEY_DELETED", key, null, "REMOVED");
  } else return res.status(400).json({ error: "UNKNOWN_ACTION" });
  saveDB(db);
  res.json({ success: true });
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(400).json({ error: "BAD_REQUEST" });
});
app.listen(PORT, "0.0.0.0", () => console.log(`License admin listening on port ${PORT}`));
