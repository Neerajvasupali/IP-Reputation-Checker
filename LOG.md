# Development Log

This is the development history and learning journal for the IP Reputation Checker. It records what was done, how it works and why. See `PLAN.md` for the phases and `AGENTS.md` for the rules.

## How to Add Entries

- Add an entry after each meaningful change.
- Append new entries at the bottom, oldest first.
- Never delete or rewrite earlier entries. If one is wrong or outdated, add a correction in a new entry.
- Keep entries short. Link to `PLAN.md` or an earlier entry instead of repeating it.
- Record only what really happened. If something was not tested, say so.
- Never record API keys, credentials, sensitive data or full API responses.

## Entry Template

Copy this block. Write "None" where a section does not apply.

```markdown
## YYYY-MM-DD - Short title

**Phase:**

**Completed:**

**Files created or modified:**

**What was implemented:**

**How it works:**

**Important functions:**
- `function_name()`: purpose

**Decisions and reasons:**

**Official API documentation consulted:**

**Problems and solutions:**

**Tests and actual results:**

**Next step:**
```

---

## 2026-12-30 - Project planning and documentation

**Phase:** Planning (before Phase 1)

**Completed:** Project rules, development plan and this log.

**Files created or modified:**
- Created `AGENTS.md`, `PLAN.md` and `LOG.md`.

**What was implemented:** Documentation only. There is no application code yet, and no Phase 1 work has started.

**How it works:** `AGENTS.md` sets the rules for AI coding agents. `PLAN.md` splits the work into five phases with checklists. `LOG.md` keeps the history.

**Important functions:** None.

**Decisions and reasons:**
- Use simple functions and a small file structure, so the code is easy to explain in an interview.
- No database or background workers, because the first version only needs to check one IP at a time.
- Show each provider's result separately with no combined score. The providers measure different things, and a score would hide disagreement.
- Never call an IP safe, because a lack of reports does not prove it is harmless.
- Check for multicast addresses separately during validation (see the test below).
- Ask AbuseIPDB for 90 days of reports instead of the default 30, to include older activity.
- Build the CSV download into the result page, to avoid a database or a second API request.

**Official API documentation consulted:**
- AbuseIPDB: https://docs.abuseipdb.com/
- VirusTotal IP report: https://docs.virustotal.com/reference/ip-info
- VirusTotal IP object: https://docs.virustotal.com/reference/ip-object
- VirusTotal authentication: https://docs.virustotal.com/reference/authentication
- VirusTotal errors: https://docs.virustotal.com/reference/errors
- VirusTotal public API limits: https://docs.virustotal.com/reference/public-vs-premium-api

**Problems and solutions:**
- The web extraction tool had reached its usage limit, so the official pages were downloaded directly with `curl`.

**Tests and actual results:**
- No application tests, because there is no code. No live API requests were made.
- Checked addresses with `ipaddress` in Python 3.13.15. The multicast addresses `224.0.0.1` and `239.1.1.1` returned `is_global` as true, so `is_global` alone is not enough.
- Checked `PLAN.md`: all 36 checklist items are unchecked.

**Next step:** Phase 1 (project setup, basic Flask application and IP validation). `LOG.md` already exists, so Phase 1 only needs to add to it. API keys for both providers will be needed for the live checks in Phases 2 and 3.

## 2026-12-30 - Setup files and repository review

**Phase:** Planning (before Phase 1)

**Completed:** README, `.gitignore`, `.env.example` and a consistency review of all project files.

**Files created or modified:**
- Created `.gitignore` and `.env.example`.
- Modified `README.md`, `AGENTS.md`, `PLAN.md` and `LOG.md`.

**What was implemented:** Documentation and setup files only. No application code.

**How it works:** `.gitignore` keeps key files, caches and generated reports out of Git. `.env.example` lists the two API key variables with empty values.

**Important functions:** None.

**Decisions and reasons:**
- Allow `unittest.TestCase` classes in tests, because the planned test tool needs them.
- Add `tests/__init__.py` to the plan so `python -m unittest` finds the tests.
- Add Flask in Phase 1 and Requests in Phase 2, when each is first needed.
- No `.env` loading library. Keys come from environment variables.
- Require Python 3.13 or later for its `ipaddress` fixes.
- Run the app locally only, because it has no login or request limit.
- Treat all-zero VirusTotal counts as no data, not as a clean result.
- Protect CSV files against more formula characters, following OWASP.

**Official API documentation consulted:** No new API documentation. Also checked:
- https://docs.python.org/3/library/ipaddress.html
- https://owasp.org/www-community/attacks/CSV_Injection

**Problems and solutions:**
- `python -m unittest` found no tests in a `tests/` folder without `__init__.py`. Fixed in the plan.

**Tests and actual results:**
- Temporary sample project: 0 tests ran without `tests/__init__.py`, 1 test ran and passed with it.
- `git check-ignore`: key files, caches and reports were ignored; `.env.example` and the planned project files were not.
- Loading `.env.example` in a shell set both variables to empty values.
- No application tests, because there is no code.

**Next step:** Phase 1. Flask is not installed yet in the current environment.

## 2026-12-30 - Permanent development rules and first push

**Phase:** Planning (before Phase 1)

**Completed:** Stricter rules for future agents and a sensitive data review of the setup files.

**Files created or modified:**
- Modified `AGENTS.md` and `LOG.md`.
- Committing `AGENTS.md`, `PLAN.md`, `LOG.md`, `README.md`, `.gitignore` and `.env.example`.

**What was implemented:** Documentation only. No application code.

**How it works:** `AGENTS.md` now covers Git synchronization, scope limits, code simplicity, API documentation, testing, writing style and the completion report. Each task ends with a commit and push.

**Important functions:** None.

**Decisions and reasons:**
- Merge the new rules with the old ones, so each rule appears once.
- Synchronize with `git pull --ff-only`, which stops instead of creating an unexpected merge.

**Official API documentation consulted:** None. No API work.

**Problems and solutions:** None.

**Tests and actual results:**
- `git fetch`: local `main` and `origin/main` were at the same commit before the changes.
- Pattern search of the six files for keys, tokens, private keys, passwords in URLs and email addresses: no matches. `.env.example` values are empty.
- No application tests, because there is no code.
- This entry is written before the commit, so it does not record the push result.

**Next step:** Phase 1.

## 2026-12-30 - Phase 1 complete: Flask application and IP validation

**Phase:** Phase 1

**Completed:** Basic Flask application with public IPv4 validation and defanged IP support.

**Files created or modified:**
- Created `requirements.txt`
- Created `validator.py`
- Created `app.py`
- Created `templates/index.html`
- Created `static/style.css`
- Created `tests/__init__.py`
- Created `tests/test_validator.py`
- Created `tests/test_app.py`
- Modified `README.md`, `PLAN.md` and `LOG.md`

**What was implemented:** A simple Flask web page with one form that accepts an IPv4 address and shows whether it is valid and publicly routable. Defanged formats like `8[.]8[.]8[.]8` are supported.

**How it works:** The validator has two functions. `defang_to_clean` removes defanging patterns (`[.]`, `(.)`, `{.}`, `[dot]`) and whitespace. `is_valid_public_ipv4` parses the cleaned text with `ipaddress.IPv4Address` and checks both `is_global` and `is_multicast` to ensure only public, non-multicast addresses are accepted.

**Important functions:**
- `defang_to_clean(text)`: Converts defanged input to clean dotted-decimal format.
- `is_valid_public_ipv4(text)`: Returns a tuple of (is_valid, cleaned_ip_or_none, error_message_or_none).

**Decisions and reasons:**
- Kept the file structure simple with only a few files as specified in PLAN.md.
- Used Python's built-in `ipaddress` module for validation (no external dependencies for this part).
- Flask debug mode is off by default for safety.
- Error messages are clear and specific to help users understand why input was rejected.

**Official API documentation consulted:** None for Phase 1.

**Problems and solutions:** None encountered.

**Tests and actual results:**
- 30 tests ran and all passed.
- Tests cover: normal IPs, defanged formats, empty input, invalid text, incomplete addresses, numbers above 255, private IPs, loopback, link-local, multicast, reserved, documentation, and IPv6 addresses.
- Flask routes tested: page loads, valid IP shows result, defanged IP shows result, empty input shows error, invalid IP shows error, private IP shows error, multicast IP shows error.

**Next step:** Phase 2 (AbuseIPDB integration).

## 2026-12-30 - Phase 2 complete: AbuseIPDB integration

**Phase:** Phase 2

**Completed:** AbuseIPDB API integration showing abuse confidence score, total reports, distinct reporters, country, ISP, domain, usage type and last reported date.

**Files created or modified:**
- Created `providers.py`
- Created `tests/test_providers.py`
- Modified `app.py`
- Modified `templates/index.html`
- Modified `static/style.css`
- Modified `tests/test_app.py`
- Modified `requirements.txt` (added Requests)
- Modified `README.md`, `PLAN.md` and `LOG.md`

**What was implemented:** Added `providers.py` with `check_ip_with_abuseipdb(ip_address)` function that calls the AbuseIPDB API, reads all the data fields and returns a dictionary with `status` of `ok` or `unavailable`. Updated the Flask app to call this function for valid IPs and display the results.

**How it works:** When the user submits a valid public IPv4 address, `app.py` calls `check_ip_with_abuseipdb` which sends a GET request to `https://api.abuseipdb.com/api/v2/check` with the API key in the `Key` header and `Accept: application/json`. The response JSON is parsed and fields are extracted. All error conditions (missing key, timeout, connection error, 401, 422, 429, server errors, invalid JSON) return `status: "unavailable"` with a friendly message. The template displays the results as labeled rows, or a warning box when unavailable.

**Important functions:**
- `check_ip_with_abuseipdb(ip_address)`: Calls AbuseIPDB API and returns a dictionary with `status`, `abuse_confidence_score`, `total_reports`, `num_distinct_users`, `country_code`, `country_name`, `isp`, `domain`, `usage_type`, `last_reported_at` and `is_whitelisted`.

**Decisions and reasons:**
- Used `maxAgeInDays=30` instead of 90 because the API rejects values above 30 for free accounts. This is noted in the code.
- Used `requests.exceptions.Timeout` and `requests.exceptions.ConnectionError` to catch the correct exception types from the Requests library.
- Kept the API integration separate from Flask routes, following the plan.
- Zero reports show the message "No reports found. This does not mean the IP is safe."

**Official API documentation consulted:**
- AbuseIPDB API v2 docs: https://docs.abuseipdb.com/api/v2
- Free accounts limited to `maxAgeInDays` <= 30
- Rate limit headers: `X-RateLimit-Limit`
- Error format: `errors[].detail` in JSON:API format

**Problems and solutions:**
- Tests using plain `TimeoutError()` and `ConnectionError()` failed because the code catches `requests.exceptions.Timeout` and `requests.exceptions.ConnectionError`. Fixed by using the correct exception classes in tests.

**Tests and actual results:**
- 42 tests ran and all passed.
- Provider tests cover: missing key, timeout, connection error, 401, 422, 429, 500, invalid JSON, clean IP response, malicious IP response, and API key not exposed.
- App tests updated to mock `check_ip_with_abuseipdb` for valid IP tests.
- Live check not completed (no real API key available).

**Next step:** Phase 3 (VirusTotal integration and result comparison).

## 2026-12-30 - Phase 3 complete: VirusTotal integration and result comparison

**Phase:** Phase 3

**Completed:** VirusTotal API integration and side-by-side result comparison with AbuseIPDB.

**Files created or modified:**
- Modified `providers.py` (added `check_ip_with_virustotal`)
- Modified `tests/test_providers.py` (added 10 VirusTotal tests)
- Modified `app.py` (added `compare_results`, calls both providers)
- Modified `templates/index.html` (side-by-side display)
- Modified `static/style.css` (side-by-side layout with flexbox)
- Modified `tests/test_app.py` (updated for both providers, added 7 comparison tests)
- Modified `README.md`, `PLAN.md` and `LOG.md`

**What was implemented:** Added `check_ip_with_virustotal(ip_address)` to providers.py that calls the VirusTotal API v3 endpoint `GET /v3/ip_addresses/{ip}` with the `x-apikey` header. Returns a dictionary with `status` of `ok`, `no_data` (404) or `unavailable`. The Flask app now calls both providers and passes results to `compare_results()`, which uses simple if/else rules to generate a plain English summary. The template shows both result cards side by side.

**How it works:** When the user submits a valid public IPv4 address, `app.py` calls both `check_ip_with_abuseipdb` and `check_ip_with_virustotal`. The `compare_results` function checks if AbuseIPDB has a positive confidence score (abuse_warning) and if VirusTotal has any malicious or suspicious detections (vt_warning). Based on the combination, it returns one of several summary messages explaining agreement, disagreement, or unavailability. No combined score is created.

**Important functions:**
- `check_ip_with_virustotal(ip_address)`: Calls VirusTotal API v3 and returns `status`, `malicious`, `suspicious`, `harmless`, `undetected`, `country`, `as_owner`, `network`, `last_analysis_date`.
- `compare_results(abuseipdb_result, virustotal_result)`: Returns `summary` string, `abuse_warning` and `vt_warning` booleans based on if scores are above zero.

**Decisions and reasons:**
- Used `no_data` status for VT 404 responses (distinct from `unavailable`) to show different messaging.
- Placed `both_unavailable` check before `only_one_has_warning` and `neither_has_warning` to ensure unavailable providers take precedence.
- Kept providers independent - one failure does not hide the other.
- No combined risk score to avoid misleading users about overall safety.

**Official VirusTotal API documentation consulted:**
- VT API v3 IP info: https://docs.virustotal.com/reference/ip-info
- Endpoint: `GET https://www.virustotal.com/api/v3/ip_addresses/{ip}`
- Authentication: `x-apikey` header
- Attributes: `last_analysis_stats` (malicious, suspicious, harmless, undetected, timeout), `country`, `as_owner`, `network`, `last_analysis_date`
- Note: IoC submitted/queried via VT API is added to VT dataset and accessible to community.

**Official AbuseIPDB documentation verified:**
- `maxAgeInDays=30` is the correct maximum for free accounts on the `/check` endpoint (not 90 as previously documented in PLAN.md - corrected)
- PLAN.md Phase 2 updated to reflect correct maxAgeInDays value.

**Tests and actual results:**
- 60 tests ran and all passed.
- Provider tests: 12 AbuseIPDB + 11 VirusTotal = 23 provider tests.
- App tests: 5 route tests (updated for dual providers).
- Comparison tests: 7 tests covering all rows in the comparison table.
- No combined score used - verified by `test_no_combined_score`.
- Live check not completed (no real API keys available).

**Next step:** Phase 4 (CSV report export).

## 2026-12-30 - Phase 4 complete: CSV report export

**Phase:** Phase 4

**Completed:** CSV report download with OWASP formula injection protection.

**Files created or modified:**
- Modified `app.py` (added `protect_csv_field`, `results_to_csv_row`, session storage, `/download` route)
- Modified `templates/index.html` (added Download CSV button)
- Modified `static/style.css` (added download button styles)
- Modified `tests/test_app.py` (added 37 CSV-related tests)
- Modified `README.md`, `PLAN.md`, `LOG.md`
- Fixed inaccurate AbuseIPDB `maxAgeInDays` documentation in `providers.py` and `PLAN.md`

**What was implemented:** Added a CSV download feature that lets users export IP reputation check results. The CSV is generated in memory using Python's built-in `csv` and `io` modules. Results are stored in the Flask session after the API calls so the download route can generate the CSV without making additional API requests. Added OWASP CSV formula injection protection by prefixing cells that start with `=`, `+`, `-`, `@`, tab or carriage return with a single quote.

**How it works:** When the user submits an IP, both provider results and the comparison are stored in the session. Clicking "Download CSV" triggers the `/download` route, which reads from the session, builds the CSV row using `results_to_csv_row`, and returns it as a downloadable file with `Content-Disposition: attachment`. Zero values are preserved as integers (not blank). Missing provider data is left blank. A secret key was added to the Flask app for session support.

**Important functions:**
- `protect_csv_field(value)`: Prefixes dangerous CSV formula characters with single quote
- `results_to_csv_row(ip_address, lookup_date, abuseipdb, virustotal, comparison)`: Builds a single CSV row dictionary
- `/download` route: Returns CSV file using `io.StringIO` and `csv.DictWriter`

**OWASP CSV Injection protection:**
- Cells starting with `=`, `+`, `-`, `@`, tab or carriage return are prefixed with `'`
- This forces spreadsheets to treat them as plain text, preventing formula execution
- Implemented per OWASP guidance: https://owasp.org/www-community/attacks/CSV_Injection

**AbuseIPDB maxAgeInDays correction:**
- The single-IP `check` endpoint supports `maxAgeInDays` from 1 to 365 (no plan-specific limit)
- The `check-block` endpoint (CIDR networks) has plan-specific limits: free=30, basic=60, premium=365
- The code comment and PLAN.md Phase 2 were updated to reflect the correct distinction
- We continue to use `maxAgeInDays=30` to limit results to recent reports and reduce response size

**Official AbuseIPDB documentation sources:**
- `check` endpoint (single IP): https://docs.abuseipdb.com/api/v2#check-endpoint - `maxAgeInDays` constraint: 1-365, no plan-specific limit mentioned
- `check-block` endpoint (CIDR networks): https://docs.abuseipdb.com/api/v2#check-block - `maxAgeInDays` has plan limits (free=30, basic=60, premium=365)
- Rate limits table: `check` endpoint free tier = 1000 requests/day; `check-block` = 100 requests/day

**Tests and actual results:**
- 84 tests ran and all passed.
- New tests cover: formula injection (`=`, `+`, `-`, `@`, tab, CR), zero values, partial results, no API calls on download, no API keys in output, download button presence, 400 without results, correct headers.
- Formula protection verified by checking cells do not start with dangerous prefixes.
- No live check completed (no real API keys available).

**Next step:** Phase 5 (Dashboard refinement, testing and documentation).

## 2026-12-30 - Fix misleading comparison and missing data handling

**Phase:** Phase 5 (preparation). Corrects parts of the Phase 2, 3 and 4 entries.

**Completed:** The comparison message and provider results no longer present missing information as a finding.

**Files created or modified:**
- Modified `app.py`, `providers.py`, `tests/test_app.py`, `tests/test_providers.py` and `LOG.md`.

**What was implemented:**
- When one provider returns no data, the message now says so. Before, it could say "either provider" found nothing, or claim VirusTotal showed no detections when it had not answered.
- An AbuseIPDB report count above 0 is a warning sign, as `PLAN.md` describes.
- VirusTotal with no engine results returns `no_data` instead of zero counts.
- AbuseIPDB requests use `verbose`, because `countryName` is only returned in that mode. Without it the page showed "None" for the country.
- An AbuseIPDB response without a score or report count is `unavailable` instead of crashing the page.
- The Flask secret key is generated at startup instead of being written in the code.

**How it works:** `compare_results` now also returns a `level` and `title` for the dashboard. It handles missing providers first, then compares.

**Important functions:**
- `compare_results()`: Explains both results without combining them.

**Decisions and reasons:**
- One old test expected the incorrect "one provider unavailable" message, so it was replaced.
- A new secret key on each start means a CSV link stops working after a restart. That is acceptable for a local app.

**Official API documentation consulted:**
- https://docs.abuseipdb.com/ (check endpoint: `verbose` adds `countryName`)
- https://docs.virustotal.com/reference/ip-object (`last_analysis_stats`, `last_analysis_date`)

**Problems and solutions:**
- The web extraction tool had reached its usage limit, so the pages were downloaded with `curl`.

**Tests and actual results:**
- 90 tests ran and all passed.
- No live API check (no real API keys available).

**Next step:** Phase 5 dashboard design.

## 2026-12-30 - Phase 5 complete: dashboard redesign

**Phase:** Phase 5

**Completed:** Dark, responsive dashboard with loading, empty, error and result states.

**Files created or modified:**
- Rewrote `templates/index.html` and `static/style.css`.
- Created `static/script.js`, `static/favicon.svg`, `static/inter.woff2`, `static/inter-license.txt` and `docs/screenshots/`.
- Modified `app.py`, `tests/test_app.py`, `README.md`, `PLAN.md` and `LOG.md`.

**What was implemented:** Header with a GitHub link, search form, IP overview, comparison summary, two provider cards and a CSV export section.

**How it works:** Flask renders the whole page. `script.js` only shows the loading state, blocks a second submit and copies the IP. Lookups still work without JavaScript.

**Important functions:**
- `readable_date()`: Formats both providers' dates in UTC.
- `build_overview()`: Picks the country and owner, preferring AbuseIPDB.
- `setLoading()`: Switches the page between normal and loading.

**Decisions and reasons:**
- Bundle Inter (version 6.0.2 of `@fontsource-variable/inter`, Latin only) so text looks the same on every system without external requests.
- Buttons use `#2563eb`, because white text on `#3b82f6` has a contrast of only 3.68:1.
- A confidence score of 75 or more is red and a lower score above 0 is amber. This is only a color choice; the number is always shown.
- A green dot means the provider answered. It does not mean the IP is safe.
- Provider cards stack below 54rem, because the four VirusTotal counts did not fit side by side at 800px.
- Added the full-width and line feed characters to CSV protection. `PLAN.md` listed them and Phase 4 had not included them.

**Official API documentation consulted:** None beyond the previous entry.

**Problems and solutions:**
- The first screenshots showed a tall header area above results and a privacy notice that wrapped badly. Both were tightened.

**Tests and actual results:**
- 101 tests ran and all passed, also in a new virtual environment installed from `requirements.txt`.
- Chromium with mocked provider responses: empty, both providers, heavy abuse reports, disagreement, one unavailable, both unavailable, no data, long values, invalid and private input, at widths 1280, 800, 375 and 320px. No horizontal overflow, console errors or external requests.
- Repeated Enter and clicks sent one request. Copy, keyboard order, browser Back and use without JavaScript worked.
- CSV downloaded in the browser with the expected values.
- With empty keys, a valid IP and a defanged IP showed both providers as not configured, and the CSV still downloaded.
- Not tested: live API calls, Firefox, Safari, real phones, screen readers and opening the CSV in a spreadsheet program.

**Next step:** Live check with real API keys.

## 2026-12-31 - Fix comparison logic, add RequestException fallback, restructure code

**Phase:** Maintenance (fixes and refactoring)

**Completed:** Comparison rule corrected, RequestException fallback added, code restructured into new modules, full beginner-friendly comments added, tests updated and expanded.

**Files created or modified:**
- Created `comparison.py` (moved `compare_results` from `app.py`)
- Created `report.py` (moved CSV functions from `app.py`)
- Modified `providers.py` (added `unavailable()` helper, added `RequestException` catch, added full comments)
- Modified `app.py` (uses new modules, removed moved functions, added full comments)
- Modified `validator.py` (added full beginner-friendly comments)
- Modified `tests/test_app.py` (fixed imports, updated comparison tests, added new tests)
- Modified `tests/test_providers.py` (added `TooManyRedirects` tests for both providers, added AbuseIPDB score-0-with-reports test)
- Modified `AGENTS.md` (added "Comments and Documentation" section replacing the "avoid excessive comments" rule)
- Modified `README.md` (added "How It Works" table)
- Modified `PLAN.md` (fixed AbuseIPDB warning rule)

**What was implemented:**

1. **Fixed comparison logic**: AbuseIPDB now warns only when `abuse_confidence_score > 0`. The `total_reports` field alone no longer triggers a warning. A score of 0 with reports present returns `abuse_warning = False` and the neutral "no warning signs" summary, which says "this does not mean the IP is safe". The summary does not say "no reports".

2. **Fixed unhandled request errors**: Both providers now catch `requests.exceptions.RequestException` as a fallback (after `Timeout` and `ConnectionError`), returning `"unavailable"` with a generic message. This handles `TooManyRedirects`, `InvalidURL`, and any other subclass.

3. **Simplified and restructured**: Added `unavailable(message)` helper in `providers.py`. Moved `compare_results` to `comparison.py`. Moved CSV functions (with column names defined once in `_CSV_COLUMNS`) to `report.py`. Flask routes remain in `app.py`.

4. **Full beginner-friendly comments**: Every Python file now has a file-level docstring, per-function docstrings, and inline comments explaining each logical step and why. Topics covered: defanged IPs, public IPv4 vs multicast, HTTP status codes, timeouts, RequestException hierarchy, Flask routes, session secret key, session storage, CSV formula injection, mocking.

**How it works:** See each file's top docstring. Key changes: `comparison.py` is the single place for comparison rules; `report.py` is the single place for CSV columns; `providers.py` uses `unavailable()` for all error returns.

**Important functions:**
- `compare_results()` in `comparison.py`: warning condition now only checks `score > 0`
- `unavailable(message)` in `providers.py`: replaces repeated dict literals
- `protect_csv_field()` in `report.py`: OWASP CSV injection protection
- `_CSV_COLUMNS` in `report.py`: written once, used by both `results_to_csv_row()` and `build_csv()`

**Decisions and reasons:**
- A score of 0 means "no confident abuse determination" per AbuseIPDB semantics. Reporting that as a warning would be inaccurate and alarming for IPs that are simply unrated.
- `RequestException` is the base class for `Timeout`, `ConnectionError`, `TooManyRedirects`, etc. Catching it after the specific subclasses means those specific messages are preserved while unknown subclasses still return a clean error.
- Moved CSV columns to a single `_CSV_COLUMNS` constant to prevent drift between `results_to_csv_row` and the `/download` route.
- Comments in every file because this is a learning project; beginners should not need external documentation to follow the logic.

**Official API documentation consulted:** Same as previous entries (AbuseIPDB check endpoint, VirusTotal IP info). The fix is based on semantics: `abuseConfidenceScore` of 0 means "unrated" not "clean"; `totalReports` is a count, not a confidence signal.

**Problems and solutions:**
- `NameError: _both_warn` -- fixed typo to `_both_warns`.
- Test assertion `"no"` in summary falsely matched "No warning signs" -- changed to `assertNotIn("reports", ...)` to check the specific incorrect claim.

**Tests and actual results:**
- 105 tests ran and all passed.
- New tests: `test_score_0_with_reports_not_a_warning`, `test_score_above_0_is_a_warning`, `test_too_many_redirects` (AbuseIPDB), `test_too_many_redirects` (VirusTotal), `test_score_0_with_reports_returned` (AbuseIPDB).
- No live API calls made.

**Next step:** None specified by user.
