# EuroJob BD Server (free-tier backend)

Zero-dependency Node >=18 API. Built without owner credentials or spending.

## Run locally
```bash
cp .env.example .env   # set JWT_SECRET, OWNER_EMAIL
npm start              # :8787
npm test               # 17 smoke tests
```

## Roles
- **owner** (only Mohammad, bootstrapped by `OWNER_EMAIL` first registration): full access,
  make/remove admins, set verify code, payment settings, delete trusted agencies, audit log.
- **admin** (limited): view users/interest forms + phone/WhatsApp, update status, share,
  add trusted agency **only with owner verify code**. Cannot change owner/payment/roles/code.
- **user**: own profile, coins/referral/gift, tracker, CV/cover library sync, notifications,
  interest form. Public: companies (320, agency warning flag), trusted agencies (empty until verified).

## Safety rules baked in
- Interest form rejects `passport*` / `payment` fields: **আপাতত টাকা আর পাসপোর্ট বন্ধ**.
- Passwords + verify code: scrypt-hashed, never returned. Tokens: HMAC-signed, 7 days.
- No job/visa guarantee wording in responses.

## API (summary)
`GET /health` · `GET /api/companies?country=&q=` · `POST /api/auth/register|login` ·
`GET /api/me` · `POST /api/me/password` · `POST|GET /api/interest` · `PATCH /api/interest/:id` ·
`GET /api/notifications` · `POST /api/notifications/read` · `GET|POST /api/tracker` ·
`GET|POST /api/library` · `POST /api/coins/gift` · `GET /api/admin/users` ·
`POST /api/admin/role` (owner) · `POST /api/owner/verify-code` (owner) ·
`GET|POST /api/owner/settings` (owner) · `GET|POST /api/agencies/trusted` ·
`DELETE /api/agencies/trusted/:id` (owner) · `GET /api/admin/audit` (owner)

## Notifications
Stored per-user; owner+admins notified on new account & interest form; users notified on
status/role/coin changes. App/website poll `GET /api/notifications` (client SDK included).
Real push (FCM) needs owner's Firebase + Play Store app — later step, not faked here.

## Free-tier deploy path
1. **Now (free):** Render free web service (or Railway) running this Node app.
   Caveat: free instance sleeps, JSON file disk is ephemeral → data can reset on redeploy.
   Fine for testing/first users, **not** for real customer data at scale.
2. **Next (free):** Supabase/Neon free Postgres using `db/schema.sql`; swap JSON store for
   Postgres before taking real users. Owner creates account himself (see OWNER-STEPS-Bengali.txt).
3. **Later (paid, only with owner approval + income):** always-on instance, backups, FCM push,
   AdMob/Play Store. Free-tier limits change — verify on provider site before signup.

## Connect app/website
Include `client/eurojob-api.js`, set `window.EUROJOB_API_BASE = 'https://<deployed>'`.
If empty/offline, app keeps current localStorage offline mode. Do not put secrets in client.
