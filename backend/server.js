"use strict";
const dotenv = require("dotenv");
dotenv.config({ path: require("path").join(__dirname, ".env") });
dotenv.config();
const path = require("path");
const express = require("express");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const { createApi } = require("./api");
const { createMongoStore } = require("./mongo-store");

const env = process.env;
const MONGO = env.MONGODB_URI || env.MONGO_URI || env.MONGODB_URL || env.DATABASE_URL || "";
const DB_NAME = env.MONGODB_DB || env.DB_NAME || "moas_expense";
const PUBLIC_DIR = path.join(__dirname, "..", "public");

const app = express();
app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      "default-src": ["'self'"],
      "script-src": ["'self'", "https://cdnjs.cloudflare.com"],
      "style-src": ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      "font-src": ["'self'", "https://fonts.gstatic.com", "data:"],
      "img-src": ["'self'", "data:", "blob:"],
      "connect-src": ["'self'"],
      "object-src": ["'none'"],
      "frame-ancestors": ["'self'"],
    },
  },
  crossOriginEmbedderPolicy: false,
}));
app.use(express.json({ limit: "3mb" }));
app.use(cookieParser());

/* small in-memory rate limiter (no extra npm package needed) */
function limiter(windowMs, limit, message) {
  const hits = new Map();
  return (req, res, next) => {
    const now = Date.now(), key = req.ip || "x";
    let h = hits.get(key);
    if (!h || h.reset < now) { h = { n: 0, reset: now + windowMs }; hits.set(key, h); }
    if (++h.n > limit) return res.status(429).json({ error: "rate_limited", message });
    if (hits.size > 5000) for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
    next();
  };
}
/* block cross-site writes (same check as the old backend) */
function checkOrigin(req, res, next) {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  const origin = req.get("origin");
  if (origin) { try { if (new URL(origin).host !== req.get("host")) return res.status(403).json({ error: "invalid_origin" }); } catch { return res.status(403).json({ error: "invalid_origin" }); } }
  next();
}
app.use("/api", checkOrigin);
app.use("/api/auth/login", limiter(15 * 60 * 1000, 25, "অনেকবার চেষ্টা হয়েছে — ১৫ মিনিট পর আবার চেষ্টা করুন"));
app.use("/api/ai", limiter(10 * 60 * 1000, 150, "একসাথে অনেক স্ক্যান হয়েছে — কিছুক্ষণ পর আবার চেষ্টা করুন"));
app.use("/api", limiter(60 * 1000, 600, "একটু ধীরে — কিছুক্ষণ পর আবার চেষ্টা করুন"));

let apiPromise = null;
function getApi() {
  if (!apiPromise) {
    apiPromise = createMongoStore(MONGO, DB_NAME).then((store) => createApi({ store, env }));
    apiPromise.catch(() => { apiPromise = null; });
  }
  return apiPromise;
}

app.all("/api/*", async (req, res) => {
  res.set("Cache-Control", "no-store");
  let api;
  try { api = await getApi(); }
  catch (e) { console.error("[MOAS] database connection failed:", e.message); return res.status(503).json({ error: "db_unavailable", message: "ডেটাবেসের সাথে সংযোগ হয়নি" }); }
  const out = await api.handle({ method: req.method, path: req.path, body: req.body, cookies: req.cookies || {} });
  (out.cookies || []).forEach((c) => res.cookie(c.name, c.value, c.options));
  res.status(out.status).json(out.body);
});

app.use(express.static(PUBLIC_DIR, { index: "index.html", maxAge: "1h", setHeaders: (res, p) => { if (p.endsWith(".html")) res.set("Cache-Control", "no-cache"); } }));
app.get("*", (req, res) => res.sendFile(path.join(PUBLIC_DIR, "index.html")));

if (require.main === module) {
  const port = Number(env.PORT) || 3000;
  app.listen(port, () => console.log("MOAS Expense Manager running on http://localhost:" + port));
}
module.exports = app;
