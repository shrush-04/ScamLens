# ScamLens

**ScamLens** is a privacy-first web tool that helps US users evaluate suspicious text messages, emails, and links for common scam red flags in plain English—without storing pasted messages or relying on paid external APIs.

## What It Does
- **Message & Link Checker (`/` & `POST /check`):** Users paste up to 5,000 characters and immediately receive:
  - A numeric red-flag score (`0–100`, capped at `100`)
  - A conservative risk level (`Low signals`, `Suspicious`, or `Likely scam`)—never claiming a message is "safe" or 100% accurate
  - Plain-English explanations for every matched red flag
  - Defanged links (`hxxps://example[.]com`) that are never clickable, with per-link risk checks
  - Actionable next steps and official reporting resources
- **20 Common US Scam Guides (`/scams` & `/scams/{slug}`):** Original educational guides covering USPS smishing, unpaid toll texts, IRS/SSA impersonation, bank fraud alerts, gift card scams, fake jobs, and more—complete with `FAQPage` JSON-LD and direct links to `ftc.gov/reportfraud`.
- **SEO & Compliance:** Dynamic `/robots.txt` and `/sitemap.xml`, canonical and Open Graph meta tags, Privacy Policy (covering zero message storage, CSRF cookies, and future AdSense disclosure), Terms of Use, About, Contact form, and Disclaimer.

## Setup Steps (PHP 8.2+)

Make sure PHP 8.2+ is installed with `pdo_sqlite` and `mbstring` enabled.

1. **Initialize the SQLite database:**
   ```bash
   php data/init_db.php
   ```
2. **Seed the 20 rules, 19 US brands, and 20 scam guides:**
   ```bash
   php data/seed_db.php
   ```
3. **Run the 55-case test suite (no PHPUnit required):**
   ```bash
   php tests/run.php
   ```
4. **Start the local development server:**
   ```bash
   php -S localhost:8000 -t public
   ```
   Then visit `http://localhost:8000/`.

## Folder Structure

```text
scamlens/
├── data/
│   ├── .htaccess              # Blocks direct HTTP access on Apache if misconfigured
│   ├── init_db.php            # CLI script to create/upgrade data/scamlens.sqlite
│   ├── logs/
│   │   ├── .htaccess          # Blocks direct HTTP access to error logs
│   │   └── php_errors.log     # Runtime PHP errors (created automatically)
│   ├── schema.sql             # SQLite tables: rules, brands, scam_types, reports, rate_limits
│   ├── scamlens.sqlite        # SQLite database file (created by init_db.php)
│   ├── seed.sql               # 20 rules, 19 brands, 20 US scam guides
│   └── seed_db.php            # CLI script to load seed.sql safely
├── public/
│   ├── assets/
│   │   ├── css/styles.css     # Custom styles, WCAG AA contrast overrides, CSP-safe score bars
│   │   └── js/app.js          # Live character counter & clear button (vanilla JS)
│   └── index.php              # Front controller, security headers, error handler, routes
├── src/
│   ├── Analyzer.php           # Weighted text + URL scoring engine & scam-type guesser
│   ├── Csrf.php               # Session CSRF token generation and hash_equals verification
│   ├── Database.php           # PDO SQLite connection factory (exceptions + foreign keys)
│   ├── RateLimiter.php        # SQLite fixed-window rate limiter (hashed IP, 20 / 10 min)
│   ├── Router.php             # Minimal GET/POST router with {slug} parameters & 404/405
│   └── UrlInspector.php       # Regex URL extractor, defanger, and link-risk analyzer
├── templates/
│   ├── about.php              # About ScamLens page
│   ├── contact.php            # Feedback / wrong-result form (CSRF + rate limited)
│   ├── disclaimer.php         # Non-guarantee & official-channel verification notice
│   ├── home.php               # Hero, paste form (max 5,000 chars), how-it-works cards
│   ├── layout.php             # Shared Bootstrap 5 layout, skip link, SEO tags, AdSense slot
│   ├── placeholder.php        # Generic fallback view (404 / 405)
│   ├── privacy.php            # Privacy Policy (zero message storage + AdSense cookies)
│   ├── result.php             # Risk badge, score bar, red flags, defanged links, next steps
│   ├── scam-list.php          # Directory of 20 common US scams + FAQ schema
│   ├── scam-type.php          # Individual scam guide + recovery steps + FAQ schema
│   └── terms.php              # Terms of Use page
├── tests/
│   └── run.php                # 55-case standalone CLI accuracy & security-contract suite
└── README.md
```

## How the Rule Engine Works
1. **Text Pattern Rules (`src/Analyzer.php` + `rules` table):**
   - Loads 20 weighted regex rules across 7 categories (`urgency`, `payment_request`, `credential_request`, `threats`, `too_good_to_be_true`, `impersonation`, `generic_greeting`) using a PDO prepared statement.
   - Evaluates each pattern case-insensitively (`#...#iu`) against the pasted message and collects plain-English explanations for every match.
2. **Link Inspection (`src/UrlInspector.php` + `brands` table):**
   - Extracts `http://`, `https://`, `www.`, and bare domain links while ignoring email addresses.
   - Defangs every URL (`http` → `hxxp`, `.` → `[.]`) so links are never clickable.
   - Checks each link for known shorteners (`bit.ly`, `tinyurl.com`, etc.), suspicious TLDs (`.top`, `.xyz`, `.click`, `.icu`, etc.), raw IP addresses, excessive hyphens/subdomains, non-HTTPS (`http://`), and brand names appearing on domains that are not the brand's official root or subdomain.
3. **Scoring & Level Mapping:**
   - Sums matched rule weights and deduplicated link flags, capped at `100`.
   - `0–24`: **Low signals** (`0` matches explicitly returns `"Low signals found"` + an official-channel verification reminder)
   - `25–54`: **Suspicious**
   - `55–100`: **Likely scam**
4. **Security by Design:**
   - Pasted messages stay strictly in PHP request memory and are never written to SQLite, sessions, or log files.
   - All SQL uses PDO prepared statements (`ATTR_EMULATE_PREPARES => false`); all HTML output is escaped via `e()`; all POST forms validate CSRF tokens (`hash_equals`) and IP-hashed rate limits; strict `Content-Security-Policy` avoids `'unsafe-inline'`.

## Known Limitations
- **Heuristic / Regex Scope:** Scammers constantly rephrase messages or use images/QR codes; novel wording or subtle social engineering may score `Low signals`.
- **No Live Network Lookups:** By design (no paid APIs, fast responses, zero SSRF risk), ScamLens does not perform live WHOIS, DNS, SSL-cert, or Safe Browsing lookups on pasted URLs.
- **US & English Focus:** Rules, brands, and reporting resources (`7726`, `ftc.gov/reportfraud`, `ic3.gov`) are tailored for US users and English-language messages.
- **Educational Framing Only:** A low score never guarantees a message is genuine or safe.

## Future Scope
- **Anonymous Scam Counter:** Wire the `"Report this scam"` modal button to a CSRF/rate-limited `POST /report` endpoint recording only `(scam_type_id, created_at)` in the existing `reports` table to show trending US scam categories.
- **Additional Languages & Regional Guides:** Add Spanish-language rules and guides for US Spanish speakers.
- **Screenshot / OCR Intake (Optional):** Client-side or local OCR extraction so users can check text inside scam screenshots without uploading images for storage.
- **Google AdSense Activation:** Populate the empty `<aside data-adsense-status="awaiting-approval">` slot in `templates/layout.php` (and update CSP directives accordingly) after site approval.
