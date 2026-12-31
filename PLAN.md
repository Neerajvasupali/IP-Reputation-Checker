# IP Reputation Checker - Development Plan

## Overview

A small web application where a user enters a public IPv4 address and sees what AbuseIPDB and VirusTotal report about it.

It is a cybersecurity portfolio project that shows Python programming, REST API integration, input validation, error handling and clear data presentation.

Technology: Python, Flask, Requests, HTML, CSS and minimal JavaScript. The first version has no database and no background workers. Use Python 3.13 or later, which fixed some address classification errors in `ipaddress`.

The application is meant to run on your own computer. It has no login or request limit of its own, so do not put it on a public server, where anyone could use up your API quota.

## Proposed Folder Structure

```text
IP-Reputation-Checker/
├── app.py              # Flask app and routes
├── validator.py        # Defanged input and IPv4 validation
├── providers.py        # AbuseIPDB and VirusTotal requests
├── report.py           # Result comparison and CSV text
├── templates/
│   └── index.html      # Dashboard page
├── static/
│   ├── style.css
│   └── script.js       # Small page behavior only
├── tests/
│   ├── __init__.py     # Empty; lets unittest find the tests
│   ├── test_validator.py
│   ├── test_providers.py
│   ├── test_report.py
│   └── test_app.py
├── requirements.txt    # Flask and Requests
├── .env.example
├── .gitignore
├── AGENTS.md
├── PLAN.md
├── LOG.md
└── README.md
```

Create each file only in the phase that needs it.

## Provider Reference

Checked against the official documentation on 2026-12-30. Read it again before writing each integration, and record the links in `LOG.md`.

| Item | AbuseIPDB | VirusTotal |
|---|---|---|
| Request | `GET https://api.abuseipdb.com/api/v2/check` | `GET https://www.virustotal.com/api/v3/ip_addresses/{ip}` |
| API key header | `Key` | `x-apikey` |
| Environment variable (our choice) | `ABUSEIPDB_API_KEY` | `VIRUSTOTAL_API_KEY` |
| Free limits | 1,000 checks per day | 4 requests per minute, 500 per day |
| Error body | `errors[].detail` | `error.code`, `error.message` |

Documentation:

- AbuseIPDB: https://docs.abuseipdb.com/
- VirusTotal IP report: https://docs.virustotal.com/reference/ip-info
- VirusTotal IP object: https://docs.virustotal.com/reference/ip-object
- VirusTotal errors: https://docs.virustotal.com/reference/errors
- VirusTotal public API limits: https://docs.virustotal.com/reference/public-vs-premium-api

Things to keep in mind:

- The VirusTotal public API must not be used in commercial products or services.
- VirusTotal adds queried indicators to its dataset, which its community can access. The dashboard and README should say that checked IPs are sent to third parties.

## Phase 1 - Project Setup, Flask Application and IP Validation

### Objective

Run a basic web page that accepts an IP address and says whether it can be checked.

### Features

- Basic Flask application with one page and one input form.
- Support for defanged input, such as `8[.]8[.]8[.]8`.
- Public IPv4 validation.
- Clear error messages for invalid input.

### Files

- Create: `app.py`, `validator.py`, `templates/index.html`, `static/style.css`
- Create: `tests/__init__.py`, `tests/test_validator.py`, `tests/test_app.py`
- Create: `requirements.txt` (Flask only)
- Modify: `README.md`, `PLAN.md`, `LOG.md`
- Already present: `.gitignore`, `.env.example`

### Approach

1. Remove extra spaces and replace `[.]`, `(.)`, `{.}` and `[dot]` with a normal dot.
2. Parse the text with `ipaddress.IPv4Address` from the standard library.
3. Accept the address only if `is_global` is true and `is_multicast` is false. The second check is needed because Python can treat multicast addresses as global.
4. Show the cleaned IP or an error message on the same page.
5. Keep Flask debug mode off by default.
6. Add install, run and test steps to `README.md` after checking that they work.

### Testing

Use `unittest` from the standard library. Run all tests with `python -m unittest`.

- Accept normal and defanged public addresses.
- Reject empty text, random text, IPv6, incomplete addresses and numbers above 255.
- Reject private, loopback, link-local, multicast, reserved and documentation addresses.
- Check that the page loads and shows the correct message after submitting the form.

### Completion Checklist

- [x] Flask application starts
- [x] Input form works
- [x] Defanged addresses are supported
- [x] Only public IPv4 addresses are accepted
- [x] `.env` files are ignored by Git
- [x] Tests pass
- [x] `README.md`, `PLAN.md` and `LOG.md` are updated

## Phase 2 - AbuseIPDB Integration

### Objective

Show the AbuseIPDB result for a valid IP address.

### Features

- Abuse confidence score.
- Total abuse reports.
- Country and ISP when available.
- Friendly message when AbuseIPDB is unavailable.
- Notice on the page that checked IPs are sent to third-party providers.

### Files

- Create: `providers.py`, `tests/test_providers.py`
- Modify: `app.py`, `templates/index.html`, `static/style.css`, `tests/test_app.py`, `requirements.txt` (add Requests)
- Modify: `README.md`, `PLAN.md`, `LOG.md`

### Approach

1. Read the API key from the environment. The application does not load `.env` files itself (see `.env.example`).
2. Send `ipAddress` and `maxAgeInDays=30` with the `Key` and `Accept: application/json` headers. Use a 10 second timeout. The single-IP `check` endpoint supports maxAgeInDays from 1 to 365 days (no plan-specific limit). The `check-block` endpoint (CIDR networks) has plan-specific limits: free=30, basic=60, premium=365.
3. Read `abuseConfidenceScore`, `totalReports`, `countryCode` and `isp` from `data`. Show "Not available" for empty country or ISP.
4. Return a plain dictionary with a `status` of `ok` or `unavailable`, plus the values or a short message.
5. Handle a missing key, timeout, connection error, 401, 422, 429, other error codes and invalid JSON.
6. Label the report count as covering the last 30 days. If there are no reports, say "No reports found. This does not mean the IP is safe."

### Testing

- Test response reading with sample data based on the documented response.
- Test each error case listed above. Replace only the network call with `unittest.mock`, because timeouts and rate limits cannot be triggered reliably.
- Check that the API key never appears on the page or in error messages.
- Run one live check with a real key. If no key is available, record that it was not verified.

### Completion Checklist

- [x] Official documentation read and recorded in `LOG.md`
- [x] API key is loaded from the environment
- [x] Score, report count, country and ISP are displayed
- [x] Errors, timeouts and rate limits are handled
- [x] Zero reports are not described as safe
- [x] Page says that checked IPs are sent to third parties
- [x] Tests pass
- [ ] Live check completed
- [x] `README.md`, `PLAN.md` and `LOG.md` are updated

## Phase 3 - VirusTotal Integration and Result Comparison

### Objective

Add VirusTotal and explain the two results side by side.

### Features

- Malicious and suspicious detection counts.
- A separate result card for each provider.
- Plain explanation when providers agree or disagree.
- One provider still works when the other is unavailable.

### Files

- Modify: `providers.py` (added `check_ip_with_virustotal`)
- Create: `tests/test_providers.py` (added VirusTotal tests)
- Modify: `app.py` (call both providers, add comparison logic)
- Modify: `templates/index.html` (side-by-side display)
- Modify: `static/style.css` (side-by-side layout)
- Modify: `tests/test_app.py` (updated for both providers, added comparison tests)
- Modify: `README.md`, `PLAN.md`, `LOG.md`

### Approach

1. Send the request with the `x-apikey` header and a 10 second timeout.
2. From `data.attributes`, read `last_analysis_stats` (`malicious`, `suspicious`, `harmless`, `undetected`, `timeout`), `country` and `as_owner`.
3. Label `as_owner` as "Network owner", since it is not the same field as the AbuseIPDB ISP.
4. Use the same `status` values as AbuseIPDB, and add `no_data` for a 404, or when analysis results are missing or all counts are zero.
5. Compare the results with simple `if`/`else` rules. There is no combined score.

A provider has a warning sign when:

- AbuseIPDB: the abuse confidence **score** is above 0. Reports alone do NOT trigger a warning; a score of 0 means no confident determination has been made.
- VirusTotal: the malicious or suspicious count is above 0.

| Situation | Message shown |
|---|---|
| Both have warning signs | Both providers report warning signs. |
| Only one has warning signs | The providers disagree. Name each result and its numbers. |
| Neither has warning signs | No warning signs were found. This does not mean the IP is safe. |
| Only one returned data | The results cannot be compared. Show the available one. If it has no warning signs, say this does not mean the IP is safe. |
| Neither returned data | No reputation result is available. Try again later. |

For disagreements, explain that AbuseIPDB scores are based on user reports, while VirusTotal counts results from several security scanners. They can use different sources and update at different times.

### Testing

- Test response reading with sample data based on the documented response.
- Test missing key, timeout, connection error, 401, 404, 429, server errors and invalid JSON.
- Test every row in the comparison table.
- Check that one failed provider does not hide the other result.
- Run one live check with real keys. If no key is available, record that it was not verified.

### Completion Checklist

- [x] Official documentation read and recorded in `LOG.md`
- [x] Malicious and suspicious counts are displayed
- [x] Individual provider results are displayed
- [x] Agreement and disagreement are explained clearly
- [x] Unavailable providers are handled
- [x] Tests pass
- [ ] Live check completed
- [x] `README.md`, `PLAN.md` and `LOG.md` are updated

## Phase 4 - CSV Report Export

### Objective

Let the user download the result shown on the page.

### Features

- Download button on the result page.
- One CSV file with the IP, check time (UTC), both provider results, their status and the comparison message.

### Files

- Modify: `app.py` (added CSV generation, session storage, download route)
- Modify: `templates/index.html` (added download button)
- Modify: `static/style.css` (added download button styles)
- Modify: `tests/test_app.py` (added CSV download tests)
- Modify: `README.md`, `PLAN.md`, `LOG.md`

### Approach

1. Build the CSV text with the standard `csv` module after the check.
2. Put it in a download link on the result page as a `data:` URL, encoded with `urllib.parse.quote`. This needs no database and no second API request.
3. Name the file using the checked IP and date.
4. Protect against spreadsheet formula injection: add `'` before any text value that starts with `=`, `+`, `-`, `@` (including their full-width forms), a tab, a carriage return or a line feed. See [OWASP CSV Injection](https://owasp.org/www-community/attacks/CSV_Injection).

### Testing

- Check column names and values.
- Check missing values and unavailable providers.
- Check commas, quotes and formula characters in ISP or owner names.
- Download a file in a browser and open it in a spreadsheet program.

### Completion Checklist

- [x] CSV download works
- [x] File matches the result on the page
- [x] Unavailable providers are clearly marked
- [x] Formula injection is prevented
- [x] Tests pass
- [x] `README.md`, `PLAN.md` and `LOG.md` are updated

## Phase 5 - Dashboard Refinement, Testing and Documentation

### Objective

Make the project clean, reliable and ready to show in a portfolio.

### Features

- Clean layout that works on desktop and mobile.
- Clear labels for each provider and its status.
- "Checking..." state on the button while waiting.
- Complete README.

### Files

- Create: `static/script.js`, `static/favicon.svg`, `static/inter.woff2` (with its license), `docs/screenshots/`
- Modify: `templates/index.html`, `static/style.css`, test files
- Modify: `README.md`, `PLAN.md`, `LOG.md`

### Approach

1. Show provider results in two cards that stack on small screens.
2. Use text as well as color to show status.
3. Add a few lines of JavaScript to disable the button after submitting.
4. Complete the README: setup, environment variables, how to run and test, screenshots and limitations.

### Testing

- Run all tests.
- Check the page at desktop and mobile widths.
- Try the full flow: valid IP, defanged IP, invalid IP, missing keys and CSV download.
- Follow the README from a fresh environment.
- Confirm that no API keys are in the repository.

### Completion Checklist

- [x] Dashboard is clean and responsive
- [x] Loading state works
- [x] All tests pass
- [x] Full flow is checked in a browser
- [x] README setup steps are verified
- [x] No secrets are committed
- [x] `PLAN.md` and `LOG.md` are updated

## Future Improvements

These are not part of the first version.

- Bulk IP checking.
- Spamhaus integration.
- Caching results to save API requests.
- History of previous checks.
