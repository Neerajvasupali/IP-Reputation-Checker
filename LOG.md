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
