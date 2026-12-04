"use strict";
const crypto = require("crypto");

const b64u = (buf) => Buffer.from(buf).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
const fromB64u = (s) => Buffer.from(String(s).replace(/-/g, "+").replace(/_/g, "/"), "base64");

function signToken(payload, secret) {
  const head = b64u(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64u(JSON.stringify(payload));
  const sig = b64u(crypto.createHmac("sha256", secret).update(head + "." + body).digest());
  return head + "." + body + "." + sig;
}

function verifyToken(token, secret, nowSec) {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const expected = crypto.createHmac("sha256", secret).update(parts[0] + "." + parts[1]).digest();
  const given = fromB64u(parts[2]);
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
  let payload;
  try { payload = JSON.parse(fromB64u(parts[1]).toString("utf8")); } catch { return null; }
  if (!payload || typeof payload.exp !== "number" || payload.exp < nowSec) return null;
  return payload;
}

function hashPassword(password, salt) {
  salt = salt || crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(String(password), salt, 64, { N: 16384, r: 8, p: 1 }).toString("hex");
  return { salt, hash };
}

function verifyPassword(password, salt, hash) {
  if (!salt || !hash) return false;
  const test = Buffer.from(hashPassword(password, salt).hash, "hex");
  const ref = Buffer.from(String(hash), "hex");
  return test.length === ref.length && crypto.timingSafeEqual(test, ref);
}

function safeEqualText(a, b) {
  const x = crypto.createHash("sha256").update(String(a)).digest();
  const y = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
}

// Verifies the existing "scrypt$<salt hex>$<hash hex>" format (ADMIN_PASSWORD_HASH, N=131072)
function verifyScryptString(password, stored) {
  const parts = String(stored || "").split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const salt = Buffer.from(parts[1], "hex"), ref = Buffer.from(parts[2], "hex");
  if (!salt.length || !ref.length) return false;
  try {
    const test = crypto.scryptSync(String(password), salt, ref.length, { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 });
    return crypto.timingSafeEqual(test, ref);
  } catch { return false; }
}

const shortHash = (s) => crypto.createHash("sha256").update(String(s)).digest("hex").slice(0, 12);
const newId = () => Date.now().toString(36) + crypto.randomBytes(5).toString("hex");

module.exports = { verifyScryptString, signToken, verifyToken, hashPassword, verifyPassword, safeEqualText, shortHash, newId };
