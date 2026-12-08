# Artur Hudenko — early invitation page

Minimal Times New Roman landing page for **For Those Who Been Here**. Artur Hudenko sits on the upper left and the book title on the upper right, aligned to the right edge of the blue London clock. A small blinking cursor at the centre opens the borderless signup form. The invitation phrase is small, regular-weight Times New Roman. The London clock updates every second, syncs with server time, and uses Europe/London for daylight saving. The page stays white in both browser colour modes. Cursor animation is disabled for reduced-motion preferences.

## Status

The invitation page is live. This revision adds automatic mailbox verification and must only be deployed after the Emailable live secret key is configured in production. No secret credentials are included. `npm run dev` starts the visual preview at http://127.0.0.1:4173; it deliberately cannot send email. `npm test` runs the security and clock tests. `npm run build` copies the page into the static deployment directory.

The repository's previous photography assets and portfolio file remain available in Git, but Vercel serves only `public/` and `api/`. `/portfolio.html` redirects to the new page. There are no runtime package dependencies.

## Activate on the existing Vercel project

1. Create a Cloudflare Turnstile **Managed** widget for `arthurhudenko.com` and `www.arthurhudenko.com`. Set TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY in Vercel. Test keys are not accepted for production. Use `invitation` as the client action (already in app.js).
2. Connect Resend, verify a sending domain using its DNS records, and set RESEND_API_KEY and EMAIL_FROM, e.g. `Artur Hudenko <invitations@arthurhudenko.com>`. The recipient is fixed server-side to **arthurhudenkobeenhere@gmail.com**. It must not be used as the sender unless the provider explicitly authorizes that address. Verify actual inbox receipt before launch.
3. Connect a persistent Upstash Redis database. The Vercel integration's KV_REST_API_URL and KV_REST_API_TOKEN are supported automatically; manually configured UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN take precedence. Do not use a temporary database or a read-only token. Do not configure eviction of deduplication keys.
4. Generate a cryptographically random secret (32 bytes or more), set SIGNUP_HASH_SECRET and keep it stable. Set ALLOWED_ORIGINS to `https://arthurhudenko.com,https://www.arthurhudenko.com`. Add an exact preview HTTPS origin only when testing that deployment; do not use wildcard origins.
5. Create an Emailable account and set EMAILABLE_API_KEY to a live secret key in Vercel Production. Test keys are rejected. Each uncached check consumes a verification credit; the free allowance is finite. No automatic purchase or refill is configured by the app. If credits run out, new signups fail closed until credits are supplied.
6. Deploy with the included vercel.json (Node 24). Vercel supplies VERCEL=1 and the trusted x-vercel-forwarded-for IP header. Do not reuse this trust policy on a different host without adapting it.
7. Make one authorized real signup and confirm receipt in the Gmail inbox. Repeat the same address: no second notification should arrive. Check Turnstile, Redis and delivery error handling in the deployed environment. Enable host firewall/rate-limit and spending controls appropriate to the hosting plan before public launch.

The public `/api/config` response exposes only readiness and the public Turnstile site key. All other credentials stay server-side. Do not add secrets to HTML, browser code, Git, screenshots or chat.

## Abuse controls and limits

- Allowlisted same-origin JSON POSTs; no CORS access, no other methods, maximum application body 4 KiB, fixed schema, bounded ASCII email validation and rejection of header-injection characters.
- Honeypot; server-verified Turnstile action and hostname; short-lived, single-use provider tokens.
- Persistent atomic per-IP quotas: 5 requests per 10 minutes and 20 per day. Vercel's overwritten header is trusted; arbitrary forwarding headers are ignored.
- Global limits: 500 attempts per day, 20 verified requests per hour, 100 per day. These are conservative inbox-protection limits, **not a mailing-service plan guarantee**. They can also block legitimate users during an attack or busy launch.
- Automatic mailbox verification runs only after syntax/domain checks, Turnstile and persistent quotas. Emailable receives the submitted address; its secret key stays server-side. Only deliverable, non-disposable addresses without unresolved catch-all behaviour are accepted. Risky/unknown results ask for a retry or another address; they are not declared invalid. Provider outages and depleted credits never bypass verification. Definitive results are cached in Redis under an HMAC identifier for 24 hours (deliverable) or 1 hour (undeliverable), with no raw address in Redis.
- HMAC-based email and IP identifiers; no raw addresses in Redis. Completed signup identifiers expire after one year; IP quotas after their time window. Gmail aliases are normalised for duplicate detection, while the submitted address is sent as plain text to the owner.
- Atomic per-email lock and provider idempotency prevent concurrent/retried sends. Pending delivery attempts reuse the same provider key for 23 hours. An older ambiguous pending record fails closed and needs operator review rather than risking a duplicate after the provider's 24-hour idempotency window. Check provider delivery records before clearing any pending state.
- Fixed notification recipient, sender and subject; visitors cannot supply recipients, URLs, attachments or HTML. No automatic email is sent to the visitor, so the form cannot be used to email-bomb third parties.
- Unavailable protection/database/delivery services produce an error, never a success message. No user PII or upstream secrets are logged by the application.
- CSP, anti-framing, MIME-sniffing and browser-permission restrictions. No analytics, tracking pixels, remote fonts or application cookies. Cloudflare verification loads only when the form opens.

No public form can guarantee zero spam or protection against every attack. Neither a solved bot challenge nor a deliverable mailbox result proves ownership of an email address; this flow does **not** claim email ownership verification or create a marketing subscription. Infrastructure-level floods, provider availability and spending protection still need hosting controls. The default quotas prefer limiting inbox noise over accepting every request during an attack.

## Verification performed

Node tests cover request validation, origin spoofing, injection attempts, oversized bodies, missing configuration, provider/database failures, duplicate and concurrent submissions, Gmail aliasing, per-IP/global quotas, fixed recipient, provider idempotency, Vercel integration credentials and London daylight saving. Network services are mocked: these tests do not replace an end-to-end test of configured production services. Desktop and 390px mobile layout inspected in the browser; dark mode, live clock, focus, closed-service state and lack of horizontal overflow verified.
