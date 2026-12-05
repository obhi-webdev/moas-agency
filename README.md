# MOAS BD Expense Manager — v4 (Team logins + Duplicate guard)

## কী নতুন
- **রোল:** CEO (সব কিছু), Approver (যেমন Mugdho — সব টিমের খরচ approve করতে পারে), Member (শুধু খরচ জমা দেয়, নিজের/টিমের এন্ট্রি দেখে; বেতন/পেরোল/সেটিংস দেখতে পারে না)।
- **মেম্বার লগইন** পেজ (CEO): টিম-ভিত্তিক শেয়ার্ড লগইন (যেমন `beta`) বা ব্যক্তিগত লগইন (যেমন `mugdho`) বানান।
- **ডুপ্লিকেট ব্লক:** একই Transaction ID আরেকবার দিলে ব্লক — দেখায় কে, কোন টিম আগে তুলেছে। একই কর্মীর একই মাসের বেতন দুইবার তোলা যায় না। একই দিনে একই টাকা + একই vendor হলে সতর্কবার্তা।
- **ডলার কেনা:** USD × রেট = টাকা; approve হলে ডলার রেকর্ড অটো তৈরি হয়।
- **ড্যাশবোর্ড:** কোন টিম/কোন মেম্বার এই মাসে কত জমা দিয়েছে।
- ভাউচার নম্বর এখন সার্ভার দেয় (দুইজন একসাথে দিলেও নম্বর মিলবে না)।

## v5
- **ডলার কেনা (শর্টকাট):** ভেন্ডর বাছুন → টাকা লিখুন → অ্যাকাউন্ট → TrxID → জমা। ডলার নিজে হিসাব হয় (CEO-র সেট করা রেটে, সার্ভার যাচাই করে)।
- **ডলার ভেন্ডর ও রেট:** ডলার পেজে CEO একবার সেট করে রাখবেন।
- **স্ক্রিনশট আপলোড:** একসাথে অনেকগুলো স্ক্রিনশট → AI টাকা, ভেন্ডর, ব্যাংক, TrxID পড়ে → একবার দেখে “সব জমা দিন”। একই TrxID আগে থাকলে আটকে যায়।
- ব্রাউজারে MOAS লোগো (favicon)।

## ডেটা
আগের মতোই একই MongoDB, একই ডেটাবেস (`MONGODB_DB`, ডিফল্ট `moas_expense`), একই `app_config` কালেকশন — আগের সব ডেটা থাকবে। নতুন কালেকশন: `users`, `counters`।

## Environment variables (Vercel → Settings → Environment Variables)
আগেরগুলোই যথেষ্ট:

| নাম | কাজ |
|---|---|
| `MONGODB_URI` | MongoDB কানেকশন |
| `MONGODB_DB` | (ঐচ্ছিক) ডেটাবেস নাম, ডিফল্ট `moas_expense` |
| `JWT_SECRET` | ৩২+ অক্ষরের র‍্যান্ডম টেক্সট |
| `ADMIN_EMAIL` | CEO লগইন |
| `ADMIN_PASSWORD_HASH` | CEO পাসওয়ার্ড (আগের scrypt হ্যাশ) |
| `CEO_NAME` | (ঐচ্ছিক) উপরে যে নাম দেখাবে |
| `ANTHROPIC_API_KEY` | (ঐচ্ছিক) স্ক্রিনশট থেকে AI দিয়ে খরচ পড়ার জন্য — console.anthropic.com থেকে |
| `AI_MODEL` | (ঐচ্ছিক) ডিফল্ট `claude-sonnet-5-5` |

বিকল্প: `CEO_USERNAME` + `CEO_PASSWORD` (প্লেইন) — হ্যাশ না থাকলে ব্যবহার হবে।

## Deploy
```bash
# প্রজেক্ট ফোল্ডারে এই ফাইলগুলো বসিয়ে (.env আগের মতোই থাকবে)
npm install
git add .
git commit -m "v4: team logins, approvals, duplicate guard"
git push            # Vercel অটো ডিপ্লয় করবে
# অথবা: npx vercel --prod
```
লোকাল টেস্ট: `npm start` → http://localhost:3000

## ফাইল
- `backend/server.js` — Express, নিরাপত্তা হেডার, রেট লিমিট, static `public/`
- `backend/api.js` — সব API ও রোল/ডুপ্লিকেট নিয়ম
- `backend/mongo-store.js` — MongoDB
- `backend/security.js` — পাসওয়ার্ড হ্যাশ ও সেশন টোকেন
- `public/` — অ্যাপ (index.html, script.js, style.css)
