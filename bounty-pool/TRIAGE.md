# Bounty Pool Triage — Updated 2026-12-12 (Session 9)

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
| 5 | moneybird.com | DOM XSS via URL Fragment on homepage | Medium | **NEEDS BROWSER VERIFICATION.** Playwright detected payload reaching 2 `innerHTML` sinks on `www.moneybird.com/#<img src=x onerror=alert(...)>`. Detection method: dom-sink (not direct alert confirmation). Open reproduction URL in browser and confirm alert fires. If confirmed, this is a credible HackerOne submission (~$100-500). Draft: `bounty-pool/pending/moneybird/6d09cce8-dom-based-cross-site-scripting-(xss)-via-url-fragment.md` |
| 6 | kredivo | WordPress login exposed without rate limiting on blog.kredivo.com | Low | `blog.kredivo.com/wp-login.php` returns HTTP 200. blog.kredivo.com IS in scope per scopes/kredivo.txt. Rate limit finding is GET-probe only (FP) — the wp-login exposure alone may qualify as Low/Informational on RedStorm. Only worth submitting if combined with evidence of brute-force risk. HOLD pending scope clarification. |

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

## Session 9 Analysis — Dec 12, 2026 (Report Drafter automated run)

No new scans since Session 8. Triaged backlog from March 2026 scans not covered previously.

### Moneybird pending drafts (bounty-pool/pending/moneybird/) — first reviewed this session

Three auto-generated drafts were found unreviewed from the 2026-03-22 scan:

| Finding | Verdict | Reason |
|---------|---------|--------|
| DOM XSS via URL Fragment | **HOLD — VERIFY** | Playwright detected payload reaching 2 `innerHTML` sinks. Detection is dom-sink (payload reached assignment, alert not directly confirmed). Marketing homepage but `moneybird.com` is in scope. If browser confirms the alert, this is submittable as Medium on HackerOne. Draft improved (curl replaced with browser steps, caveat added). |
| postMessage Handlers Missing Origin Validation | **FP** | Marketing homepage postMessage handlers are almost certainly third-party chat/widget code (Intercom/Drift/etc.) that intentionally accept any origin. Report itself admits "automated testing could not fully enumerate handler logic." Classic false positive pattern. |
| Missing CSP on www.moneybird.com | **FP** | Already triaged in Session 8 as FP — marketing homepage, auto-rejected by triagers. |

### Kredivo scan — `scan-results/kredivo/secbot-2026-03-22T12-37-39-601Z.json` (not in TRIAGE before)

| Finding | Verdict | Reason |
|---------|---------|--------|
| Exposed WordPress Login (/wp-login.php) | **HOLD — LOW** | `blog.kredivo.com` is explicitly in scope (scopes/kredivo.txt). wp-login.php returns HTTP 200 — default WordPress behavior. Potentially submittable as Low on RedStorm (brute-force exposure). Rate limiting finding is GET-probe FP. Weak standalone. |
| Missing CSP on blog.kredivo.com | **FP** | Marketing blog. Informational, auto-rejected. |
| `_hcc` cookie missing HttpOnly/Secure | **FP** | `_hcc` is a HubSpot marketing cookie (third-party). Classic FP — marketing tools set cookies this way intentionally. |

### Cal.com v1 scan — `scan-results/cal-com/secbot-2026-03-22T11-36-33-679Z.json` (not in TRIAGE before)

| Finding | Verdict | Reason |
|---------|---------|--------|
| Directory Traversal on /api/geolocation (CRITICAL/medium) | **FP** | The description itself flagged this for verification. `/api/geolocation` is a standard IP-to-location lookup endpoint (not filesystem access). Path traversal probe blocked by Cloudflare WAF. |
| XXE Injection on /api/geolocation (CRITICAL/medium) | **FP** | Same endpoint, same issues. Geolocation APIs don't parse XML from request body. WAF present. Same FP pattern as cal.com v2 session. |
| Sensitive Token in URL /api/web_experiments/?token= (HIGH/medium) | **FP / Informational** | Vercel web experiments or Cloudflare Zaraz feature flag token. These are typically low-sensitivity configuration tokens for A/B testing frameworks. Not session tokens. |
| Rate Limit on auth endpoints (MEDIUM/medium) | **FP** | GET-probe FP, same pattern as all other targets. |
| Missing SRI (MEDIUM/high) | **FP** | Same as cal.com v2 — third-party scripts. |

### OpenProject v1 scan — `scan-results/openproject/secbot-2026-03-22T12-38-03-985Z.json` (not in TRIAGE before)

| Finding | Verdict | Reason |
|---------|---------|--------|
| Rate Limiting on auth endpoints | **FP** | GET-probe FP as usual. |
| Missing SRI | **FP** | Informational. |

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

## Honest Assessment (Dec 2026, Session 9)

**Bounty readiness: Still LOW, but one lead worth chasing.**

Session 9 cleared the backlog of untriaged March 2026 scans. No new scans have run since
Session 8 (June 2026 — 6 months ago). The pipeline has stalled.

One new lead worth browser-testing: **Moneybird DOM XSS** (Tier 2, item #5).

**Root cause unchanged:** Unauthenticated scan + hardened targets = passive findings only.
Active injection vulnerabilities require auth context to find.

**Bright spot:** OpenProject CVE analysis (`OPENPROJECT-CVE-ANALYSIS.md`) documents 22 real CVEs
with exact endpoints and payloads. The path forward is a local Docker test → authenticated scan.

---

## Next Steps (Priority Order)

1. **Verify Moneybird DOM XSS** (NEW — 30 min) — Open `https://www.moneybird.com/#<img src=x onerror=alert(document.domain)>` in browser. If alert fires: improve draft and submit to HackerOne. If not: archive and add to FP memory. **This is the fastest potential win right now.**
2. **Submit Indeed finding** — CSRF cookie inconsistency. Only if Dio confirms willingness (cookie is JS-set, needs Playwright reproduction).
3. **Authenticate Twitch** — Get Twitch account, run `secbot scan --auth-cookie` to unlock Tier 2 cookie findings.
4. **OpenProject Docker test** — Spin up `openproject/openproject:16.6.2` (pre-patch), create two user accounts, run `secbot scan --auth ... --idor-alt-auth ...`. This is the highest-ROI next step.
   - CVE-2026-27716 (`GET /api/v3/custom_fields/{id}/items`) — quick IDOR win
   - CVE-2026-23646 (`DELETE /my/sessions/{id}`) — session IDOR
   - CVE-2026-27731 (emoji reaction → internal comment leak) — reader-level IDOR
   - CVE-2026-24685 (git rev argument injection → file write) — Critical RCE if repo enabled
5. **Run fresh scans** — 6 months since last scan. Run `secbot hunt` to pick up any new findings on all 5 targets.
6. **Add neon.tech to hunt registry** — Neon has an active HackerOne program. App is PostgreSQL-as-a-service with real auth (console.neon.tech). Auth scan could find IDOR/BAC in API.
7. **Fix own app** — rate limiting + HSTS on finance.atmando.app (unchanged from March).
