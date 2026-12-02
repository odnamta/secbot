# Bounty Pool Triage — Updated 2026-12-02 (Session 9)

## Submission Priority

### TIER 1 — Submit (strongest signal)

| # | Target | Finding | Severity | Notes |
|---|--------|---------|----------|-------|
| 1 | indeed.com | CSRF cookie missing Secure on login page | Medium | Inconsistency between CSRF and INDEED_CSRF_TOKEN strengthens report. **CAVEAT:** Cookie set via JS, not HTTP header — curl won't reproduce. Needs Playwright/browser to verify. Submission draft ready: `2026-03-14-indeed-csrf-cookie-SUBMISSION.md` |

### TIER 2 — Hold (needs more work)

| # | Target | Finding | Severity | Notes |
|---|--------|---------|----------|-------|
| 2 | twitch.tv | server_session_id + api_token missing HttpOnly | Medium | HOLD — needs auth scan to verify these are actual auth tokens. Need Twitch account + login. |
| 3 | bugcrowd.com | PathSession + FirstSession missing HttpOnly/Secure | Medium | Weak standalone — needs XSS chain to be credible. Submitting to their own program is bad optics. |
| 4 | openproject | Session Fixation: _open_project_session not regenerated | Medium | Scan detected same session cookie pre/post login on `community.openproject.org/login?layout=1`. **CAVEAT:** Scanner had no credentials — POST without valid credentials = failed login = session regeneration not triggered. Need authenticated test to confirm. Community instance is fully patched — test against local Docker (see OPENPROJECT-CVE-ANALYSIS.md). |

### TIER 3 — Archived (non-bounty)

Moved to `bounty-pool/archived/`:
- shopify.com CORS /__dux — Non-exploitable (SameSite+empty body)
- konghq.com missing headers — Informational, auto-rejected by triagers
- gitlab.com GraphQL introspection — By design, publicly documented

### OWN APPS — Fix These

| # | Target | Finding | Severity | Notes |
|---|--------|---------|----------|-------|
| A1 | finance.atmando.app | No rate limiting on /login and /graphql | HIGH | Brute-force risk on finance app. Add Cloudflare rate limiting + app-level throttle. |
| A2 | finance.atmando.app | Missing HSTS header | MEDIUM | Middleware has HSTS configured but it's not appearing in response. Docker rebuild or middleware bug. |

---

## Session 9 Analysis — Previously Unreviewed Scans (Triaged 2026-12-02)

Five scan files had not been covered in prior triage sessions: **kredivo** (blog.kredivo.com, 2026-03-22), **cal-com v1** (cal.com, 2026-03-22), **openproject v1** (community.openproject.org, 2026-03-22), and the three **moneybird pending drafts** created by the previous Report Drafter.

### Kredivo — `scan-results/kredivo/secbot-2026-03-22T12-37-39-601Z.json`

**Target: `blog.kredivo.com`** — Note: `blog.kredivo.com` IS explicitly listed in `scopes/kredivo.txt` as in-scope. Findings dismissed on their individual merits below, not on scope.

| Finding | Verdict | Reason |
|---------|---------|--------|
| Exposed WordPress Login (/wp-login.php) without protection | **Informational** | WordPress login exposure is auto-rejected as informational on bug bounty platforms — not exploitable without credentials. Worth noting if combined with a credential exposure elsewhere, but not submittable standalone. |
| Missing Content-Security-Policy | **FP** | Marketing blog. Triagers auto-reject missing header findings on blog/content pages — not actionable without a confirmed XSS chain. |
| `_hcc` cookie missing HttpOnly/Secure | **FP** | `_hcc` is HubSpot's analytics cookie (third-party). Classic FP pattern — analytics cookies are intentionally accessible to JS for state management. |

**Verdict: 0 actionable findings. All dismissed on individual evidence merits (informational-level WordPress login, marketing-page header FP, third-party analytics cookie). Scope is not the reason for dismissal — `blog.kredivo.com` is in scope.**

### Cal.com v1 — `scan-results/cal-com/secbot-2026-03-22T11-36-33-679Z.json`

**Note:** This is the v1 scan from March 22. The calcom-v2 scan (March 26) was already triaged in Session 8. Both target the same app — this v1 analysis extends those conclusions.

| Finding | Verdict | Reason |
|---------|---------|--------|
| Directory Traversal on /api/geolocation [critical/medium] | **FP** | Scanner itself warned "may be a false positive caused by misinterpreting a generic error." Next.js URL normalization + AWS WAF + Cloudflare blocks path traversal at the edge. `/api/geolocation` is a geocoding endpoint, not a file reader. |
| XXE Injection on /api/geolocation [critical/medium] | **FP** | Geolocation endpoint accepts JSON, not XML. Scanner probed `Content-Type: application/xml` on a JSON endpoint — would return 400/415. Cal.com is open source: no XML parsing in `api/geolocation`. |
| Exposed Admin Routes (/admin, /administrator, etc.) [high/low] | **FP** | Cal.com is open-source scheduling. `/admin` routes to user dashboard (cal.com/admin = user's own scheduling page, not an admin panel). Confidence is **low**. No sensitive admin functionality exposed. |
| Sensitive Token in URL (/api/web_experiments/?token=) [high/medium] | **FP** | GrowthBook/feature-flag API key — public read-only experiment token loaded client-side. Not an auth token; not exploitable. |
| Missing Rate Limiting on auth endpoints [medium/medium] | **FP** | GET probe on `/api/auth/session` and `/api/geolocation`. Same pattern as Session 8: rate limiting applies to POST auth submissions, not page-load GETs. |
| OAuth State not enforced [medium/low] | **FP** | Wrong endpoint: `/api/auth/session` is NextAuth's session getter, not an OAuth authorization endpoint. |
| Missing SRI for external scripts [medium/high] | **FP** | Standard SaaS pattern. Already noted in calcom-v2 Session 8. |
| Auth cookie missing HttpOnly [low/high] | **FP** | Same as calcom-v2 Session 8: `__Secure-next-auth.callback-url` stores post-login redirect URL, not auth token. |

**Verdict: 0 actionable findings. All FPs — consistent with calcom-v2 Session 8 analysis.**

### OpenProject v1 — `scan-results/openproject/secbot-2026-03-22T12-38-03-985Z.json`

| Finding | Verdict | Reason |
|---------|---------|--------|
| Missing Rate Limiting on auth endpoints [medium/medium] | **FP** | GET probe FP — same pattern documented in Sessions 8 for openproject-v2. |
| Missing SRI for external scripts [medium/high] | **FP** | Standard SaaS pattern. |

**Verdict: 0 actionable findings. All FPs — consistent with openproject-v2 Session 8 analysis.**

### Moneybird Pending Drafts — Review

Three reports were drafted and placed in `bounty-pool/pending/moneybird/`. Reviewed against raw scan data:

| Draft | Verdict | Action |
|-------|---------|--------|
| `09dd5267-missing-content-security-policy-header.md` | **FP** | Raw scan shows `content-security-policy-report-only` IS set — Moneybird is deploying CSP progressively. Scanner flagged "missing CSP" but it exists in report-only mode. Draft is factually incorrect. → **Archived** |
| `6d09cce8-dom-based-cross-site-scripting-(xss)-via-url-fragment.md` | **HOLD — needs manual verification** | Playwright detected `innerHTML-set` sink with the XSS marker at `www.moneybird.com/#<img src=x onerror=alert("secbot-xss-37")>`. Detection is Playwright-confirmed (not just heuristic). BUT: (1) confidence was `medium` not `high` as the draft states; (2) this is the marketing homepage `www.moneybird.com`, not the app `app.moneybird.com`; (3) need to verify the XSS actually fires in a real browser and that this URL is in Moneybird's HackerOne scope. → **Keep in HOLD, requires Dio manual browser test.** |
| `8c0823c1-postmessage-handlers-missing-origin-validation.md` | **FP** | Handler snippet `function(i){(i=i||window.event).pageX...` is a mouse event shim (jQuery compat layer), not a data-processing handler. Moneybird homepage has Intercom/Freshdesk/analytics — these third-party postMessage handlers are by design. No data processing risk. → **Archived** |
| Race condition on /features/bookkeeping/ [not drafted] | **Clear FP** | 10 concurrent GET requests to a static marketing page returning 200 is expected behavior. Not a TOCTOU vulnerability. Not in pending, nothing to do. |

---

## Session 9 Summary

- **4 scan files newly triaged** (kredivo, cal-com v1, openproject v1, moneybird pending review)
- **0 new bounty reports drafted** — all new findings are FPs
- **2 existing drafts archived** (moneybird CSP — CSP actually exists in report-only mode; moneybird postMessage — jQuery mouse event shim, not a real handler)
- **1 existing draft kept on HOLD** (moneybird DOM XSS — needs Dio's manual browser verification)
- **Bounty readiness: Still LOW.** Same root cause: unauthenticated scans on hardened targets yield only passive findings.

---

## Session 8 Analysis — March 26, 2026 Scans (Triaged 2026-06-13)

Three new v2 scans processed: **cal.com**, **neon.tech**, **openproject** (all 2026-03-26).
Also reviewed: moneybird (2026-03-22).

### Cal.com (HackerOne) — `scan-results/calcom-v2/secbot-2026-03-26T08-17-21-602Z.json`

| Finding | Verdict | Reason |
|---------|---------|--------|
| `__Secure-next-auth.callback-url` missing HttpOnly | **FP** | Stores post-login redirect URL, not auth token. Not sensitive. |
| Missing CSP on /signup | **Informational** | Auth pages (login) have nonce-CSP; /signup inconsistently missing. Not exploitable standalone, but noteworthy inconsistency. Not submittable without XSS proof. |
| Missing HSTS on /administrator | **FP** | /administrator returns 404; 404 handler has different header set. |
| Source Map Exposure on `_next/static/chunks/` | **FP** | Cal.com is MIT open source on GitHub. Source maps expose nothing not already public. |
| Missing SRI for Intercom widget | **FP** | Third-party analytics/chat widget. SRI not applicable for CDN scripts that auto-update. |
| Rate limiting on GET /auth/login, /login, /signup, /register, /forgot-password, /api/auth/session | **FP** | Scanner fires 15 GET requests at page-load endpoints. Rate limiting applies to POST auth submissions, not page loads. No POST credential test performed. |
| OAuth missing state on /api/auth/session | **FP** | Wrong endpoint — `/api/auth/session` is NextAuth's current-session getter, not an OAuth authorization endpoint. |
| Web Cache Deception via /admin/30min | **FP** | Response shows `cf-cache-status: DYNAMIC`. DYNAMIC = not cached by Cloudflare = WCD not exploitable. |

### Neon.tech (NOT in hunt registry) — `scan-results/neon-v2/secbot-2026-03-26T13-22-18-825Z.json`

**Note:** neon.tech is not in `hunt-registry.yaml`. Findings noted for completeness but no bounty action.

| Finding | Verdict | Reason |
|---------|---------|--------|
| Open redirects via url/redirect/next/return/returnTo/redirect_uri/goto/dest params on /login | **FP** | Evidence: `Location: https://neon.com/login?url=...evil...` — redirect target is `neon.com` (same org), NOT `evil.example.com`. Scanner detects redirect parameter being forwarded, not an actual open redirect. |
| `neon_consent` cookie missing HttpOnly/Secure | **FP** | `_consent` suffix = GDPR consent cookie. Consent widgets intentionally expose these to JS for state management. Classic FP pattern. |
| Missing CSP on neon.com marketing page | **FP** | Marketing site homepage. Auto-rejected as informational by triagers. |
| Missing HSTS on `neon.com/?chatId=1` | **FP** | Parameterized chat widget URL. If other pages have HSTS, this is a scanner artifact not a real gap. |
| Missing SRI (24 external resources) | **FP** | 24 external scripts without SRI = common pattern for SaaS marketing sites. Not exploitable without a XSS vector. |
| Verbose error on `/undefined` endpoint | **Artifact** | URL is literally "undefined" — JavaScript `undefined` leaking into a URL during crawl. Not a real endpoint. Response details are scanner noise, not real server error exposure. |

### OpenProject (YesWeHack) — `scan-results/openproject-v2/secbot-2026-03-26T08-07-04-707Z.json`

| Finding | Verdict | Reason |
|---------|---------|--------|
| Missing HSTS/CSP on /login.php | **FP** | OpenProject is a Rails app. `/login.php` → 404. 404 handler doesn't include security headers set on main app. Scanner is probing non-existent PHP page. |
| Rate limiting on GET /login, /login?back_url=..., /login?layout=1 | **FP** | GET page-load probes only. Same false-positive as cal.com rate limit findings. |
| Session Fixation: `_open_project_session` not regenerated | **HOLD** | Pre-login and post-login cookie values match. BUT: scanner had no credentials — failed login (no creds) = session not regenerated by design. Need authenticated test to confirm. Move to Tier 2. |

### Moneybird (HackerOne) — `scan-results/moneybird/secbot-2026-03-22T12-37-45-339Z.json`

| Finding | Verdict | Reason |
|---------|---------|--------|
| Missing CSP on www.moneybird.com | **FP** | Marketing homepage. Triagers auto-reject header findings on marketing pages. |
| Mixed Content: http://www.moneybird.com/artikelen/ (and 10+ others) | **Informational** | Same-domain http:// href links on HTTPS page. If Moneybird has HSTS (they do), browser auto-upgrades. No actual insecure request made. Weak finding, likely informational. |

---

## Honest Assessment (Jun 2026, Session 8)

**Bounty readiness: Still LOW.** Three more scans, same pattern:
- 0 injection vulnerabilities found (XSS, SQLi, SSTI, SSRF, etc.)
- All "high/medium" findings are passive (headers, cookies) — none submittable
- Rate limiting findings are all GET-probe FPs
- Open redirect findings are same-org redirect FPs
- No authenticated scanning performed on any target

**Root cause unchanged:** Unauthenticated scan + hardened targets = passive findings only.

**Bright spot:** OpenProject CVE analysis (`OPENPROJECT-CVE-ANALYSIS.md`) documents 22 real CVEs
with exact endpoints and payloads. The path forward is a local Docker test → authenticated scan.

---

## Next Steps (Priority Order)

1. **Submit Indeed finding** — CSRF cookie inconsistency. Only if Dio confirms willingness (cookie is JS-set, needs Playwright reproduction).
2. **Authenticate Twitch** — Get Twitch account, run `secbot scan --auth-cookie` to unlock Tier 2 cookie findings.
3. **OpenProject Docker test** — Spin up `openproject/openproject:16.6.2` (pre-patch), create two user accounts, run `secbot scan --auth ... --idor-alt-auth ...`. This is the highest-ROI next step.
   - CVE-2026-27716 (`GET /api/v3/custom_fields/{id}/items`) — quick IDOR win
   - CVE-2026-23646 (`DELETE /my/sessions/{id}`) — session IDOR
   - CVE-2026-27731 (emoji reaction → internal comment leak) — reader-level IDOR
   - CVE-2026-24685 (git rev argument injection → file write) — Critical RCE if repo enabled
4. **Add neon.tech to hunt registry** — Neon has an active HackerOne program. App is PostgreSQL-as-a-service with real auth (console.neon.tech). Auth scan could find IDOR/BAC in API.
5. **Fix own app** — rate limiting + HSTS on finance.atmando.app (unchanged from March).
