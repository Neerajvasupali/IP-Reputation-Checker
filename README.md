# IP Reputation Checker

A personal cybersecurity project: a small Python web application for checking the reputation of public IPv4 addresses using threat intelligence providers.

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

## Current Features (Phase 4)

These features are implemented and working:

- Public IPv4 address validation
- Support for defanged addresses, such as `8[.]8[.]8[.]8`
- Clear error messages for invalid input
- Simple dashboard page with input form
- AbuseIPDB integration with abuse confidence score, total reports, distinct reporters, country, ISP and last reported date
- VirusTotal integration with malicious, suspicious, harmless and undetected counts, country, network owner and network
- Side-by-side comparison of both providers
- Plain English explanation when providers agree or disagree
- Friendly error messages when either provider is unavailable
- One provider continues to work when the other is unavailable
- CSV report download with OWASP formula injection protection

## Planned Features

Additional features coming in later phases:

- CSV report download

## Technology Stack

These are the planned technologies:

- Python and Flask for the web application
- Requests for calling the provider APIs
- HTML, CSS and a small amount of JavaScript for the dashboard

## Threat Intelligence Providers

| Provider | What it will be used for |
|---|---|
| [AbuseIPDB](https://docs.abuseipdb.com/) | Abuse confidence score and report count based on user reports, plus country and ISP |
| [VirusTotal](https://docs.virustotal.com/reference/ip-info) | Malicious and suspicious counts from multiple security scanners |

Things to know about using these services:

- Checked IP addresses will be sent to both providers. VirusTotal adds queried addresses to its dataset, which its community can access.
- The free VirusTotal API [must not be used in commercial products or services](https://docs.virustotal.com/reference/public-vs-premium-api).
- Both providers limit how many requests can be made.

## Current Development Status

| Item | Status |
|---|---|
| Project rules ([AGENTS.md](AGENTS.md)) | Done |
| Development plan ([PLAN.md](PLAN.md)) | Done |
| Development log ([LOG.md](LOG.md)) | Started |
| Phase 1: Flask application and IP validation | Done |

## Roadmap

| Phase | Work | Status |
|---|---|---|
| 1 | Project setup, basic Flask application and IP validation | **Done** |
| 2 | AbuseIPDB integration | **Done** |
| 3 | VirusTotal integration and result comparison | **Done** |
| 4 | CSV report export | **Done** |
| 5 | Dashboard refinement, testing and documentation | Not started |

See [PLAN.md](PLAN.md) for the details of each phase.

## API Key Security

The application will need your own API key from each provider, read from the environment variables `ABUSEIPDB_API_KEY` and `VIRUSTOTAL_API_KEY`.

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