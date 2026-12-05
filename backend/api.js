"use strict";
/*
 * MOAS BD Expense Manager — API core.
 * Framework-free: server.js (Express) and the local test server both call handle().
 * Roles:
 *   ceo      — full panel (env login or a DB user with role "ceo")
 *   approver — submits for own team + approves every team's expenses (e.g. Accounts manager)
 *   member   — submits expenses for own team, sees only own team's entries
 */
const { verifyScryptString, signToken, verifyToken, hashPassword, verifyPassword, safeEqualText, shortHash, newId } = require("./security");

const COLS = ["expenses", "income", "employees", "payroll", "vendors", "vouchers", "dollars", "plans", "transfers", "reminders", "floats", "assets", "stock"];
const ROLES = ["member", "approver", "ceo"];
const CONTENT_FIELDS = ["date", "title", "amount", "category", "team", "account", "status", "vendor", "submittedBy", "notes", "txnId", "salaryFor", "salaryMonth", "salaryType", "dollar", "receiptData", "receiptType", "receiptId"];
const SALARY_TYPES = ["salary", "bonus", "incentive", "advance"];
const COOKIE = "moas_sid";

const pickEnv = (env, names) => { for (const n of names) if (env[n] && String(env[n]).trim()) return String(env[n]).trim(); return ""; };
const norm = (s) => String(s || "").toLowerCase().replace(/\s+/g, " ").trim();
const txnKeyOf = (s) => String(s || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
const isDate = (s) => /^\d{4}-\d{2}-\d{2}$/.test(String(s || ""));
const isMonth = (s) => /^\d{4}-\d{2}$/.test(String(s || ""));
const clip = (s, n) => String(s == null ? "" : s).slice(0, n);
const clone = (o) => JSON.parse(JSON.stringify(o));

class HttpError extends Error {
  constructor(status, code, message, info) { super(message || code); this.status = status; this.code = code; this.info = info; }
}

function createApi({ store, env = process.env, now = () => Date.now(), fetchImpl = globalThis.fetch }) {
  const ceoUser = pickEnv(env, ["CEO_USERNAME", "ADMIN_EMAIL", "ADMIN_USERNAME", "LOGIN_EMAIL", "CEO_EMAIL"]);
  const ceoPass = pickEnv(env, ["CEO_PASSWORD", "ADMIN_PASSWORD", "LOGIN_PASSWORD"]);
  const ceoHash = pickEnv(env, ["ADMIN_PASSWORD_HASH", "CEO_PASSWORD_HASH"]);
  const ceoName = pickEnv(env, ["CEO_NAME"]) || "CEO";
  const secret = pickEnv(env, ["JWT_SECRET", "SESSION_SECRET", "AUTH_SECRET"]) ||
    "moas-fallback-" + shortHash(pickEnv(env, ["MONGODB_URI", "MONGO_URI", "MONGODB_URL", "DATABASE_URL"]) + ceoPass + ceoHash);
  const secureCookie = env.NODE_ENV === "production" || env.VERCEL === "1" || env.COOKIE_SECURE === "true";

  /* ---------- users ---------- */
  const publicUser = (u) => u && ({ id: u.id, username: u.username, name: u.name, role: u.role, team: u.team || "", employeeId: u.employeeId || "", active: u.active !== false, env: !!u.env, createdAt: u.createdAt, lastLogin: u.lastLogin || null });
  const envCeo = () => ceoUser && (ceoPass || ceoHash) ? { id: "ceo", username: ceoUser.toLowerCase(), name: ceoName, role: "ceo", team: "", employeeId: "", active: true, env: true, pv: shortHash(ceoHash || ceoPass) } : null;

  async function findUserByUsername(username) {
    const list = await store.find("users", { username });
    return list[0] || null;
  }

  async function sessionUser(cookies) {
    const p = verifyToken(cookies && cookies[COOKIE], secret, Math.floor(now() / 1000));
    if (!p) return null;
    if (p.sub === "ceo") { const c = envCeo(); return c && c.pv === p.pv ? c : null; }
    const u = await store.get("users", p.sub);
    if (!u || u.active === false || u.pv !== p.pv) return null;
    return u;
  }

  function sessionCookie(user, remember) {
    const days = remember ? 30 : 0.5;
    const exp = Math.floor(now() / 1000) + Math.round(days * 86400);
    const value = signToken({ sub: user.id, pv: user.pv, role: user.role, exp }, secret);
    const options = { httpOnly: true, sameSite: "lax", secure: secureCookie, path: "/" };
    if (remember) options.maxAge = days * 86400 * 1000;
    return { name: COOKIE, value, options };
  }
  const clearCookie = () => ({ name: COOKIE, value: "", options: { httpOnly: true, sameSite: "lax", secure: secureCookie, path: "/", maxAge: 0 } });

  /* ---------- config & helpers ---------- */
  async function getCfg() { return (await store.getConfig()) || {}; }
  const publicCfg = (cfg) => {
    const c = clone(cfg || {});
    delete c.auth; delete c.budgets; delete c.monthlyBudget;
    if (Array.isArray(c.accounts)) c.accounts = c.accounts.map((a) => ({ id: a.id, name: a.name, type: a.type }));
    return c;
  };
  const accountType = (cfg, id) => { const a = (cfg.accounts || []).find((x) => x.id === id); return a ? a.type : id === "__float" ? "float" : ""; };
  const teamName = (cfg, id) => ((cfg.teams || []).find((t) => t.id === id) || {}).name || id || "—";

  async function nextVno(cfg) {
    const prefix = cfg.voucherPrefix || "MOAS-V-";
    const seq = await store.nextSeq("vno", async () => {
      const num = (s) => parseInt(String(s || "").replace(/\D/g, ""), 10) || 0;
      let max = 0;
      for (const e of await store.all("expenses")) max = Math.max(max, num(e.vno));
      for (const v of await store.all("vouchers")) max = Math.max(max, num(v.no));
      return max;
    });
    return prefix + String(seq).padStart(5, "0");
  }

  async function describeMatch(cfg, m) {
    let by = m.createdByName || "";
    if (m.submittedBy) { const e = await store.get("employees", m.submittedBy); if (e) by = e.name + (by && by !== e.name ? " (" + by + ")" : ""); }
    return { id: m.id, vno: m.vno || "", date: m.date, title: m.title, amount: m.amount, team: teamName(cfg, m.team), by: by || "—", approval: m.approval || "approved", txnId: m.txnId || "" };
  }

  async function checkDuplicates(cfg, doc, existing, { soft }) {
    const active = (x) => x.id !== doc.id && x.approval !== "rejected";
    if (doc.txnKey && (!existing || existing.txnKey !== doc.txnKey)) {
      const m = (await store.find("expenses", { txnKey: doc.txnKey })).find(active);
      if (m) throw new HttpError(409, "duplicate", "এই ট্রানজ্যাকশন আইডি দিয়ে আগেই এন্ট্রি হয়েছে", { kind: "txn", match: await describeMatch(cfg, m) });
    }
    if (doc.salaryKey && (!existing || existing.salaryKey !== doc.salaryKey)) {
      const m = (await store.find("expenses", { salaryKey: doc.salaryKey })).find(active);
      if (m) throw new HttpError(409, "duplicate", "এই কর্মীর এই মাসের এই পেমেন্ট আগেই তোলা হয়েছে", { kind: "salary", match: await describeMatch(cfg, m) });
    }
    if (soft) {
      const sameDay = (await store.find("expenses", { date: doc.date })).filter(active);
      const v = norm(doc.vendor), t = norm(doc.title);
      const m = sameDay.find((x) => Number(x.amount) === Number(doc.amount) && ((v && norm(x.vendor) === v) || (t && norm(x.title) === t)));
      if (m) throw new HttpError(409, "possible_duplicate", "একই দিনে একই টাকার একই রকম খরচ আগেই আছে", { kind: "similar", match: await describeMatch(cfg, m) });
    }
  }

  function computeKeys(doc) {
    delete doc.txnKey; delete doc.salaryKey;
    if (doc.approval === "rejected") return;
    const tk = txnKeyOf(doc.txnId);
    if (tk.length >= 3) doc.txnKey = tk;
    const isAdvance = doc.salaryType === "advance" || doc.source === "advance";
    if (doc.category === "salary" && doc.salaryFor && isMonth(doc.salaryMonth) && !isAdvance)
      doc.salaryKey = doc.salaryFor + "|" + doc.salaryMonth + "|" + (SALARY_TYPES.includes(doc.salaryType) ? doc.salaryType : "salary");
  }

  async function maybeCreateDollar(doc, user) {
    if (doc.approval === "pending" || doc.approval === "rejected" || doc.dollarId) return;
    if (doc.category !== "dollar" || !doc.dollar || !(Number(doc.dollar.usd) > 0)) return;
    const usd = Number(doc.dollar.usd), rate = Number(doc.dollar.rate) || (Number(doc.amount) / usd);
    const d = { id: newId(), date: doc.date, usd, rate: Math.round(rate * 100) / 100, bdt: Number(doc.amount), vendor: doc.vendor || "", account: doc.account, purpose: doc.title, team: doc.team || "", expenseId: doc.id, txnId: doc.txnId || "", createdBy: user.id, createdAt: now(), updatedAt: now() };
    await store.put("dollars", d);
    doc.dollarId = d.id;
  }

  /* dollar vendors (set by CEO with a fixed rate): taka ÷ rate = USD, worked out on the server */
  async function applyDollarVendor(doc) {
    const dv = (await store.all("vendors")).filter((v) => Number(v.dollarRate) > 0);
    if (!dv.length) return;
    const v = dv.find((x) => norm(x.name) === norm(doc.vendor));
    if (!v) throw new HttpError(422, "dollar_vendor", "ডলার ভেন্ডর বেছে নিন");
    const rate = Number(v.dollarRate);
    doc.vendor = v.name;
    doc.dollar = { usd: Math.round((Number(doc.amount) / rate) * 100) / 100, rate };
  }

  function sanitizeContent(body) {
    const out = {};
    for (const f of CONTENT_FIELDS) if (body[f] !== undefined) out[f] = body[f];
    out.title = clip(out.title, 140).trim();
    out.vendor = clip(out.vendor, 100).trim();
    out.notes = clip(out.notes, 1500);
    out.txnId = clip(out.txnId, 80).trim();
    out.amount = Math.round(Number(out.amount) * 100) / 100;
    out.status = out.status === "pending" ? "pending" : "paid";
    if (out.dollar) { const usd = Number(out.dollar.usd), rate = Number(out.dollar.rate); out.dollar = usd > 0 ? { usd, rate: rate > 0 ? rate : 0 } : undefined; if (!out.dollar) delete out.dollar; }
    if (out.receiptData && !/^data:image\/(jpeg|png|webp);base64,/.test(String(out.receiptData))) delete out.receiptData;
    if (out.receiptData && String(out.receiptData).length > 400000) throw new HttpError(413, "receipt_too_large", "রসিদের ছবি অনেক বড়");
    if (out.salaryType && !SALARY_TYPES.includes(out.salaryType)) delete out.salaryType;
    return out;
  }

  async function validateContent(cfg, doc, user, isNew) {
    if (!isDate(doc.date)) throw new HttpError(422, "invalid", "সঠিক তারিখ দিন");
    if (!(doc.amount > 0) || doc.amount > 1e9) throw new HttpError(422, "invalid", "সঠিক টাকার পরিমাণ দিন");
    if (!doc.title) throw new HttpError(422, "invalid", "খরচের বিবরণ দিন");
    const cats = (cfg.categories || []).map((c) => c.id);
    if (cats.length && !cats.includes(doc.category)) throw new HttpError(422, "invalid", "ক্যাটাগরি সঠিক নয়");
    if (user.role === "ceo") return;
    const accs = (cfg.accounts || []).map((a) => a.id);
    if (accs.length && doc.account !== "__float" && !accs.includes(doc.account)) throw new HttpError(422, "invalid", "পেমেন্ট মাধ্যম সঠিক নয়");
    const needTxn = doc.category === "dollar" || (accountType(cfg, doc.account) !== "cash" && doc.account !== "__float");
    if (isNew && needTxn && txnKeyOf(doc.txnId).length < 3) throw new HttpError(422, "txn_required", "ব্যাংক, বিকাশ, নগদ বা ডলার খরচে ট্রানজ্যাকশন আইডি দিতে হবে");
    if (doc.category === "salary" && isNew) {
      if (!doc.salaryFor || !isMonth(doc.salaryMonth)) throw new HttpError(422, "salary_fields", "বেতনের খরচে কর্মী আর মাস বেছে নিন");
      if (!(await store.get("employees", doc.salaryFor))) throw new HttpError(422, "salary_fields", "কর্মী পাওয়া যায়নি");
    }
    if (doc.category === "dollar" && isNew && !(doc.dollar && doc.dollar.usd > 0)) throw new HttpError(422, "dollar_fields", "ডলারের পরিমাণ দিন");
  }

  async function resolveSubmitter(user, wanted) {
    if (user.employeeId) return user.employeeId;
    if (!wanted) {
      const teamEmps = (await store.all("employees")).filter((e) => e.team === user.team && e.active !== false);
      if (teamEmps.length) throw new HttpError(422, "submitter_required", "কে খরচ করেছেন সেটা বেছে নিন");
      return "";
    }
    const e = await store.get("employees", wanted);
    if (!e || e.team !== user.team) throw new HttpError(422, "submitter_invalid", "এই কর্মী আপনার টিমের নন");
    return e.id;
  }

  /* ---------- expense write ---------- */
  async function writeExpense(user, id, body) {
    const cfg = await getCfg();
    const existing = await store.get("expenses", id);
    const isCeo = user.role === "ceo";
    const canApprove = isCeo || user.role === "approver";
    const t = now();
    let doc;

    const approvalOnly = existing && CONTENT_FIELDS.every((f) => JSON.stringify(existing[f] ?? null) === JSON.stringify(body[f] ?? existing[f] ?? null)) &&
      (body.approval !== existing.approval || (body.rejectReason || "") !== (existing.rejectReason || ""));

    if (existing && approvalOnly) {
      if (!canApprove) throw new HttpError(403, "forbidden", "অনুমোদনের অনুমতি নেই");
      if (!["approved", "rejected", "pending"].includes(body.approval)) throw new HttpError(422, "invalid", "অবস্থা সঠিক নয়");
      doc = { ...existing, approval: body.approval, rejectReason: body.approval === "rejected" ? clip(body.rejectReason, 300) : "", updatedAt: t };
      if (body.approval === "pending") { delete doc.approvedAt; doc.approvedBy = ""; doc.approvedByName = ""; }
      else {
        doc.approvedAt = t;
        if (isCeo) { doc.approvedBy = clip(body.approvedBy, 60); doc.approvedByName = user.name; }
        else { doc.approvedBy = user.employeeId || ""; doc.approvedByName = user.name; }
      }
      computeKeys(doc);
      if (doc.approval !== "rejected") await checkDuplicates(cfg, doc, existing, { soft: false });
      await maybeCreateDollar(doc, user);
    } else if (isCeo) {
      doc = { ...(existing || {}), ...body, id, updatedAt: t };
      delete doc.confirmDup; delete doc.keepVno;
      if (!existing) {
        doc.createdAt = Number(body.createdAt) || t;
        doc.createdBy = body.createdBy || user.id;
        doc.createdByName = body.createdByName || user.name;
        if (body.keepVno && body.vno) await store.nextSeq("vno", null, parseInt(String(body.vno).replace(/\D/g, ""), 10) || 0);
        else delete doc.vno;
      }
      if (doc.approval === "approved" && (!existing || existing.approval !== "approved")) {
        doc.approvedAt = doc.approvedAt || t;
        doc.approvedByName = doc.approvedByName || user.name;
      }
      await validateContent(cfg, doc, user, !existing);
      computeKeys(doc);
      const soft = !existing && !body.confirmDup && ["form", "quick", "ai", undefined, ""].includes(body.source);
      if (doc.approval !== "rejected") await checkDuplicates(cfg, doc, existing, { soft });
      await maybeCreateDollar(doc, user);
    } else {
      if (existing && existing.createdBy !== user.id) throw new HttpError(403, "forbidden", "অন্যের এন্ট্রি বদলানো যায় না");
      if (existing && existing.approval === "approved") throw new HttpError(403, "locked", "অনুমোদিত এন্ট্রি আর বদলানো যায় না");
      const content = sanitizeContent(body);
      doc = { ...(existing || {}), ...content, id, updatedAt: t };
      doc.team = user.team || "";
      doc.submittedBy = await resolveSubmitter(user, content.submittedBy);
      doc.approval = "pending"; doc.approvedBy = ""; doc.approvedByName = ""; doc.rejectReason = ""; delete doc.approvedAt;
      if (!existing) {
        doc.createdAt = t; doc.createdBy = user.id; doc.createdByName = user.name;
        doc.source = ["form", "quick", "ai"].includes(body.source) ? body.source : "form";
        delete doc.vno;
      }
      if (doc.category === "dollar") await applyDollarVendor(doc);
      await validateContent(cfg, doc, user, !existing);
      computeKeys(doc);
      await checkDuplicates(cfg, doc, existing, { soft: !existing && !body.confirmDup });
    }

    if (!doc.vno) doc.vno = await nextVno(cfg);
    try { await store.put("expenses", doc); }
    catch (e) {
      if (e && e.code === 11000) { await checkDuplicates(cfg, doc, null, { soft: false }); throw new HttpError(409, "duplicate", "একই এন্ট্রি আগেই আছে", { kind: "txn" }); }
      throw e;
    }
    return doc;
  }


  /* ---------- AI receipt scan (Anthropic API, key in env) ---------- */
  const aiKey = pickEnv(env, ["ANTHROPIC_API_KEY", "CLAUDE_API_KEY"]);
  const aiModel = pickEnv(env, ["AI_MODEL"]) || "claude-sonnet-5-5";
  async function aiScan(cfg, body) {
    if (!aiKey) throw new HttpError(503, "ai_off", "AI স্ক্যান চালু নেই — সার্ভারে ANTHROPIC_API_KEY সেট করুন");
    const m = /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(String(body.image || ""));
    if (!m) throw new HttpError(422, "invalid", "ছবি পড়া যায়নি");
    if (m[2].length > 2_000_000) throw new HttpError(413, "too_large", "ছবিটি অনেক বড়");
    const vendors = (await store.all("vendors")).map((v) => v.name + (Number(v.dollarRate) > 0 ? " (dollar vendor, rate " + v.dollarRate + ")" : ""));
    const accounts = (cfg.accounts || []).map((a) => `${a.id}: ${a.name} (${a.type})`);
    const cats = (cfg.categories || []).map((c) => `${c.id}: ${c.name}`);
    const prompt = `This is a payment screenshot or receipt from a Bangladeshi company (bank app, bKash, Nagad, card, invoice). Extract the payment.
Known vendors: ${vendors.join("; ") || "none"}
Company accounts (id: name (type)): ${accounts.join("; ") || "none"}
Expense categories (id: name): ${cats.join("; ") || "none"}
Reply with ONLY a JSON object, no prose:
{"is_payment":true|false,"date":"YYYY-MM-DD or empty","amount":number (taka paid, total incl. charge only if the charge is part of the payment; 0 if unknown),"txn_id":"transaction ID / reference exactly as shown, or empty","payee":"who received the money as shown","vendor":"exact name from Known vendors if it clearly matches, else empty","account":"account id from Company accounts that paid (match bank/bKash/Nagad name or last digits), else empty","category":"category id that fits best (use the dollar category if the vendor is a dollar vendor)","title":"short Bangla description, e.g. Shopperty থেকে ডলার"}`;
    const r = await fetchImpl("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": aiKey, "anthropic-version": "2023-06-01" },
      body: JSON.stringify({ model: aiModel, max_tokens: 600, messages: [{ role: "user", content: [{ type: "image", source: { type: "base64", media_type: m[1], data: m[2] } }, { type: "text", text: prompt }] }] }),
    });
    if (!r.ok) { const t = await r.text().catch(() => ""); console.error("[MOAS] AI scan", r.status, t.slice(0, 300)); throw new HttpError(502, "ai_failed", "AI এখন ছবি পড়তে পারছে না"); }
    const j = await r.json();
    const text = ((j.content || []).find((c) => c.type === "text") || {}).text || "";
    const jm = text.match(/\{[\s\S]*\}/);
    let out = {};
    try { out = JSON.parse(jm ? jm[0] : text); } catch { throw new HttpError(502, "ai_failed", "AI উত্তর বোঝা যায়নি"); }
    const accIds = (cfg.accounts || []).map((a) => a.id), catIds = (cfg.categories || []).map((c) => c.id);
    return {
      isPayment: out.is_payment !== false,
      date: isDate(out.date) ? out.date : "",
      amount: Math.max(0, Math.round(Number(out.amount) * 100) / 100 || 0),
      txnId: clip(out.txn_id, 80).trim(),
      payee: clip(out.payee, 100).trim(),
      vendor: clip(out.vendor, 100).trim(),
      account: accIds.includes(out.account) ? out.account : "",
      category: catIds.includes(out.category) ? out.category : "",
      title: clip(out.title, 140).trim(),
    };
  }

  /* ---------- state ---------- */
  async function stateFor(user) {
    const cfg = await getCfg();
    const out = {};
    if (user.role === "ceo") {
      for (const c of COLS) out[c] = await store.all(c);
      const cc = clone(cfg); delete cc.auth; out.cfg = cc;
      return out;
    }
    for (const c of COLS) out[c] = [];
    const all = await store.all("expenses");
    out.expenses = user.role === "approver" ? all : all.filter((e) => (user.team && e.team === user.team) || e.createdBy === user.id || (user.employeeId && e.submittedBy === user.employeeId));
    out.employees = (await store.all("employees")).map((e) => ({ id: e.id, name: e.name, team: e.team || "", role: e.role || "", active: e.active !== false }));
    out.vendors = (await store.all("vendors")).map((v) => ({ id: v.id, name: v.name, ...(Number(v.dollarRate) > 0 ? { dollarRate: Number(v.dollarRate) } : {}) }));
    out.cfg = publicCfg(cfg);
    return out;
  }

  /* ---------- users admin ---------- */
  async function usersList() { return (await store.all("users")).map(publicUser).sort((a, b) => String(a.team).localeCompare(String(b.team)) || String(a.name).localeCompare(String(b.name))); }

  async function saveUser(id, body, isNew) {
    const existing = isNew ? null : await store.get("users", id);
    if (!isNew && !existing) throw new HttpError(404, "not_found", "ইউজার পাওয়া যায়নি");
    const u = existing ? { ...existing } : { id: newId(), createdAt: now() };
    if (body.name !== undefined) u.name = clip(body.name, 60).trim();
    if (body.username !== undefined) {
      const un = String(body.username || "").trim().toLowerCase();
      if (!/^[a-z0-9._@-]{3,40}$/.test(un)) throw new HttpError(422, "invalid_username", "ইউজারনেম ৩–৪০ অক্ষরের হবে (a-z, 0-9, . _ - @)");
      if (envCeo() && un === envCeo().username) throw new HttpError(409, "username_taken", "এই ইউজারনেম CEO-এর");
      const other = await findUserByUsername(un);
      if (other && other.id !== u.id) throw new HttpError(409, "username_taken", "এই ইউজারনেম আগে থেকেই আছে");
      u.username = un;
    }
    if (body.role !== undefined) { if (!["member", "approver"].includes(body.role)) throw new HttpError(422, "invalid", "ভূমিকা সঠিক নয়"); u.role = body.role; }
    if (body.team !== undefined) u.team = clip(body.team, 40);
    if (body.employeeId !== undefined) u.employeeId = clip(body.employeeId, 60);
    if (body.active !== undefined) u.active = body.active !== false;
    if (body.password) {
      if (String(body.password).length < 6) throw new HttpError(422, "weak_password", "পাসওয়ার্ড অন্তত ৬ অক্ষরের হবে");
      Object.assign(u, hashPassword(body.password)); u.pv = shortHash(u.hash + now());
    }
    if (!u.name || !u.username || !u.role) throw new HttpError(422, "invalid", "নাম, ইউজারনেম আর ভূমিকা দিন");
    if (!u.hash) throw new HttpError(422, "weak_password", "পাসওয়ার্ড দিন");
    if (!u.team) throw new HttpError(422, "invalid", "টিম বেছে নিন");
    if (u.active === undefined) u.active = true;
    u.updatedAt = now();
    await store.put("users", u);
    return publicUser(u);
  }

  /* ---------- router ---------- */
  async function route(req) {
    const { method, path } = req;
    const body = req.body && typeof req.body === "object" ? req.body : {};

    if (path === "/api/health") return { status: 200, body: { ok: true } };

    if (path === "/api/auth/login" && method === "POST") {
      const ident = String(body.username || body.email || "").trim().toLowerCase();
      const pass = String(body.password || "");
      if (!ident || !pass) throw new HttpError(400, "missing", "ইউজারনেম আর পাসওয়ার্ড দিন");
      let user = null;
      const c = envCeo();
      if (c && safeEqualText(ident, c.username) && (ceoHash ? verifyScryptString(pass, ceoHash) : safeEqualText(pass, ceoPass))) user = c;
      if (!user) {
        const u = await findUserByUsername(ident);
        if (u && u.active !== false && verifyPassword(pass, u.salt, u.hash)) { user = u; await store.put("users", { ...u, lastLogin: now() }); }
      }
      if (!user) {
        if (!c && !(await store.all("users")).length) throw new HttpError(503, "not_configured", "সার্ভারে ADMIN_EMAIL আর ADMIN_PASSWORD_HASH (বা CEO_USERNAME/CEO_PASSWORD) সেট করা নেই");
        throw new HttpError(401, "invalid_login", "ইউজারনেম বা পাসওয়ার্ড সঠিক নয়");
      }
      return { status: 200, body: { user: publicUser(user) }, cookies: [sessionCookie(user, body.remember !== false)] };
    }
    if (path === "/api/auth/logout" && method === "POST") return { status: 200, body: { ok: true }, cookies: [clearCookie()] };

    const user = await sessionUser(req.cookies);
    if (!user) throw new HttpError(401, "unauthorized", "আবার লগইন করুন");

    if (path === "/api/ai/scan" && method === "POST") return { status: 200, body: { ok: true, scan: await aiScan(await getCfg(), body) } };
    if (path === "/api/ai/status" && method === "GET") return { status: 200, body: { ok: true, enabled: !!aiKey } };
    if (path === "/api/auth/me" && method === "GET") return { status: 200, body: { user: publicUser(user) } };
    if (path === "/api/auth/password" && method === "POST") {
      if (user.env) throw new HttpError(400, "env_user", "CEO-এর পাসওয়ার্ড সার্ভারের env (ADMIN_PASSWORD_HASH) থেকে বদলাতে হয়");
      if (!verifyPassword(body.current, user.salt, user.hash)) throw new HttpError(403, "wrong_password", "বর্তমান পাসওয়ার্ড সঠিক নয়");
      if (String(body.next || "").length < 6) throw new HttpError(422, "weak_password", "নতুন পাসওয়ার্ড অন্তত ৬ অক্ষরের হবে");
      const u = { ...user, ...hashPassword(body.next), updatedAt: now() }; u.pv = shortHash(u.hash + now());
      await store.put("users", u);
      return { status: 200, body: { ok: true }, cookies: [sessionCookie(u, true)] };
    }

    if (path === "/api/state" && method === "GET") return { status: 200, body: await stateFor(user) };

    if (path === "/api/state/config" && method === "PUT") {
      if (user.role !== "ceo") throw new HttpError(403, "forbidden", "শুধু CEO সেটিংস বদলাতে পারেন");
      const cfg = clone(body); delete cfg.auth;
      await store.putConfig(cfg);
      return { status: 200, body: { ok: true } };
    }

    let m = path.match(/^\/api\/state\/([a-z]+)\/([A-Za-z0-9._~:@+-]{1,80})$/);
    if (m) {
      const col = m[1], id = m[2];
      if (!COLS.includes(col)) throw new HttpError(404, "not_found", "মডিউল পাওয়া যায়নি");
      if (method === "PUT") {
        if (col === "expenses") return { status: 200, body: { ok: true, doc: await writeExpense(user, id, body) } };
        if (user.role === "ceo") {
          const doc = { ...body, id, updatedAt: now() };
          if (!doc.createdAt) doc.createdAt = now();
          if (!doc.createdBy) doc.createdBy = user.id;
          await store.put(col, doc);
          return { status: 200, body: { ok: true, doc } };
        }
        if (col === "vendors") {
          if (await store.get("vendors", id)) return { status: 200, body: { ok: true, doc: await store.get("vendors", id) } };
          const name = clip(body.name, 100).trim();
          if (!name) throw new HttpError(422, "invalid", "নাম দিন");
          const doc = { id, name, createdBy: user.id, createdAt: now(), updatedAt: now() };
          await store.put("vendors", doc);
          return { status: 200, body: { ok: true, doc } };
        }
        throw new HttpError(403, "forbidden", "এই কাজের অনুমতি নেই");
      }
      if (method === "DELETE") {
        if (user.role !== "ceo") {
          if (col !== "expenses") throw new HttpError(403, "forbidden", "এই কাজের অনুমতি নেই");
          const e = await store.get("expenses", id);
          if (!e) return { status: 200, body: { ok: true } };
          if (e.createdBy !== user.id) throw new HttpError(403, "forbidden", "অন্যের এন্ট্রি মোছা যায় না");
          if (e.approval === "approved") throw new HttpError(403, "locked", "অনুমোদিত এন্ট্রি মোছা যায় না");
        }
        await store.del(col, id);
        return { status: 200, body: { ok: true } };
      }
    }

    if (path.startsWith("/api/users")) {
      if (user.role !== "ceo") throw new HttpError(403, "forbidden", "শুধু CEO");
      if (path === "/api/users" && method === "GET") return { status: 200, body: { users: await usersList(), ceo: envCeo() ? { username: envCeo().username, name: ceoName } : null } };
      if (path === "/api/users" && method === "POST") return { status: 200, body: { user: await saveUser(null, body, true) } };
      m = path.match(/^\/api\/users\/([A-Za-z0-9]{6,40})$/);
      if (m && method === "PATCH") return { status: 200, body: { user: await saveUser(m[1], body, false) } };
      if (m && method === "DELETE") { await store.del("users", m[1]); return { status: 200, body: { ok: true } }; }
    }

    throw new HttpError(404, "not_found", "পাওয়া যায়নি");
  }

  async function handle(req) {
    try { return await route(req); }
    catch (e) {
      if (e instanceof HttpError) return { status: e.status, body: { error: e.code, message: e.message, info: e.info || null } };
      console.error("[MOAS API]", e);
      return { status: 500, body: { error: "server_error", message: "সার্ভারে সমস্যা হয়েছে" } };
    }
  }

  return { handle, COLS };
}

module.exports = { createApi, COLS, ROLES, txnKeyOf };
