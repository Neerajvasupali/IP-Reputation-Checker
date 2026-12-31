# IP Reputation Checker

A personal cybersecurity project: a small Python web application for checking the reputation of public IPv4 addresses using threat intelligence providers.

![Dashboard showing results from both providers](docs/screenshots/dashboard-results.png)

The screenshots use made-up data and a documentation-only IP address. They are not real provider results.

| Start page | Small screen |
|---|---|
| ![Empty dashboard](docs/screenshots/dashboard-empty.png) | <img src="docs/screenshots/dashboard-mobile.png" alt="Dashboard on a narrow screen" width="240"> |

## Setup

The application runs locally on your computer.

1. Make sure Python 3.13 or later is installed.
2. Install the dependencies:

```bash
pip install -r requirements.txt
```

3. Add your API keys to the environment:

```bash
export ABUSEIPDB_API_KEY="your_key_here"
export VIRUSTOTAL_API_KEY="your_key_here"
```

To get an AbuseIPDB key, go to your [AbuseIPDB account API page](https://www.abuseipdb.com/account/api/keys).

To get a VirusTotal key, go to your [VirusTotal account API page](https://www.virustotal.com/gui/user/apikey).

You can also copy `.env.example` to `.env` and add your key there, then run:
```bash
set -a && . .env && set +a
```

## Run

```bash
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

## Test

```bash
python -m unittest
```

## The Problem

When an unfamiliar IP address appears in a log or an alert, checking it often means visiting several services and comparing their results by hand. The results can differ, and a lack of reports is easy to mistake for proof that an address is safe.

This project aims to show the results from more than one provider on a single page, explain disagreements in plain language and be clear about what is not known.

## Features

- Public IPv4 address validation, including defanged input such as `8[.]8[.]8[.]8`
- IP overview with country, ISP or network owner, lookup time and a copy button
- A short summary that separates warnings, disagreement, missing data and unavailable providers
- AbuseIPDB card: abuse confidence score, total reports, distinct reporters, country, ISP, domain, usage type and last reported date
- VirusTotal card: malicious, suspicious, harmless and undetected counts, network, owner, country and last analysis date
- One provider still works when the other is unavailable
- CSV report download with spreadsheet formula injection protection
- Responsive dark layout with a loading state and keyboard support

## Using the Dashboard

Enter an address and press Enter or select **Check IP**. The two provider results are shown side by side and are never merged into one score. To save them, select **Download CSV**.

## Technology Stack

- Python and Flask for the web application
- Requests for calling the provider APIs
- HTML, CSS and a small script for the dashboard, with no frontend framework or build step
- The [Inter](https://github.com/rsms/inter) font, served from the app under the [SIL Open Font License](static/inter-license.txt)

## How It Works

Each Python module has one job. Reading them in this order gives the full picture:

| File | Role |
|---|---|
| `validator.py` | Cleans defanged input and checks that an address is a public IPv4. |
| `providers.py` | Calls AbuseIPDB and VirusTotal, parses their JSON responses, handles errors. |
| `comparison.py` | Compares both providers' results and produces a plain-language summary. |
| `report.py` | Builds the CSV file with column names written once and formula-injection protection. |
| `app.py` | Web entry point: Flask routes, session storage, and template rendering. |

## Threat Intelligence Providers

| Provider | What it is used for |
|---|---|
| [AbuseIPDB](https://docs.abuseipdb.com/) | Abuse confidence score and report count based on user reports, plus country and ISP |
| [VirusTotal](https://docs.virustotal.com/reference/ip-info) | Malicious and suspicious counts from multiple security scanners |

Things to know about using these services:

- Checked IP addresses are sent to both providers. VirusTotal adds queried addresses to its dataset, which its community can access.
- The free VirusTotal API [must not be used in commercial products or services](https://docs.virustotal.com/reference/public-vs-premium-api).
- Both providers limit how many requests can be made.

## Limitations

- Live requests to AbuseIPDB and VirusTotal have not been tested with real API keys. Tests use mocked responses.
- The app has no login or request limit. Run it only on your own computer.
- AbuseIPDB results cover reports from the last 30 days.
- A lookup calls one provider after the other, so it can take up to about 20 seconds if both are slow.
- The CSV download holds the most recent lookup in your browser. Other tabs share it, and it is lost when the app restarts.
- The Copy IP button needs JavaScript and a `localhost` or HTTPS address.

## Roadmap

| Phase | Work | Status |
|---|---|---|
| 1 | Project setup, basic Flask application and IP validation | **Done** |
| 2 | AbuseIPDB integration | **Done**, live check pending |
| 3 | VirusTotal integration and result comparison | **Done**, live check pending |
| 4 | CSV report export | **Done** |
| 5 | Dashboard refinement, testing and documentation | **Done** |

See [PLAN.md](PLAN.md) for the details of each phase.

## API Key Security

The application needs your own API key from each provider, read from the environment variables `ABUSEIPDB_API_KEY` and `VIRUSTOTAL_API_KEY`.

- Never write API keys in the source code or documentation.
- [.env.example](.env.example) lists both variables. Git tracks it, so never put real keys in it.
- `.gitignore` excludes `.env` files, but still check your changes before committing.
- Do not share keys in screenshots, logs or issue reports.
- Keep keys on the server. They must not appear in HTML or JavaScript.
- If a key is exposed, revoke it and create a new one.

## Future Improvements

These are ideas for after the first version:

- Bulk IP checking
- Spamhaus integration
- Caching results to save API requests
- History of previous checks