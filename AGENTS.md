# AGENTS.md

IP Reputation Checker is a Python cybersecurity project that checks public IPv4 addresses using threat intelligence APIs such as AbuseIPDB and VirusTotal. These are permanent rules for every AI coding agent working on this repository. Follow them unless the user explicitly asks otherwise.

The main goal is clean, understandable Python that a beginner or intermediate developer can follow, and that the user can read, maintain and explain in an interview.

## Workflow

Before every task:

1. Read `AGENTS.md`, `PLAN.md` and the latest `LOG.md` entries.
2. Sync with GitHub (see below).
3. Check the existing implementation and understand the requested scope.

While working:

- Work incrementally and preserve existing functionality.
- Avoid unrelated changes.

After every task:

1. Test what you changed.
2. Review the changed files and remove unnecessary code and imports.
3. Tick `PLAN.md` checkboxes only for verified work.
4. Add a `LOG.md` entry: what changed, how it works, why, and test results.
5. Update `README.md` when relevant.
6. Commit, push and verify.
7. Send the completion report.

If the user limits which files may change, follow that limit and say what still needs updating.

## Git and GitHub

- Before starting, check the Git status, current branch and remote, then fetch. Synchronize when it is safe to do so (`git pull --ff-only`).
- After each completed file, feature, bug fix or task, commit and push to the current branch.
- Commit only relevant files, with their documentation updates in the same commit.
- Use a short commit message that describes the actual change.
- Never force push, discard the user's changes or overwrite remote work.
- After pushing, verify that the local and remote commit hashes match. Never claim something was pushed without checking.
- If syncing or pushing fails, stop and explain why.

## Scope

- Implement only what the user requests or the current phase requires. Do not build for possible future needs or add features to look more advanced.
- Do not add unnecessary files, folders or dependencies, or split simple logic across files.
- Do not create generic frameworks, provider registries, service layers, factories or elaborate helper systems.
- Do not add caching, scheduling, background workers, async processing, databases, Docker or authentication unless requested or genuinely required.
- Do not rewrite working code without a clear reason.
- Keep the project structure small and organized. Do not overengineer or optimize prematurely.

## Code

Use Python, Flask, Requests, HTML, CSS and minimal JavaScript.

- Write straightforward procedural code. Prefer simple functions, dictionaries, lists, loops, conditions and early returns.
- Give each function one job. Use clear, natural names for files, functions, variables and UI labels.
- Avoid deep nesting, complicated expressions, clever one-liners and shortcuts.
- Avoid unnecessary classes, inheritance, dataclasses, enums, custom decorators and abstractions. Standard Flask decorators and `unittest` classes are fine.
- Follow basic PEP 8 conventions.
- Before adding complexity, ask whether simpler Python would work correctly. If it would, use it. Never give up correctness, security or error handling for simplicity.

## Comments and Documentation

Every Python file in this project, including tests, must be documented so a beginner can understand it without external references. Do not skip comments because the code "speaks for itself" -- beginners need guidance.

### File-level comment
At the top of every file, a docstring explaining:
- What the file does in one sentence.
- How it connects to the other modules (who calls it, what it calls).

### Function docstrings
Every function gets a short docstring saying:
- What it takes as input.
- What it returns.
- Why it exists (not just "does X" but "so that callers don't need to...").

### Inline comments
Inside each function, a comment above each logical step explaining in plain English:
- What happens at this step and why.
- Any non-obvious design decision, workaround or trade-off.

Comments are especially important for:
- Public IPv4 validation, defanged IPs and multicast checks.
- HTTP status codes (401, 422, 429, 500 etc.).
- Request timeouts and the requests library exceptions.
- Flask routes, the session secret key and session storage.
- CSV formula injection and the OWASP protection pattern.
- Mocking in tests (what is being replaced and why).

Do not repeat the code line by line. Explain the why.

## API Documentation First

This applies to every current and future provider, for new integrations and changes.

- First read the provider's latest official documentation. Never rely on memory or assumptions.
- Verify the API version, endpoints, HTTP methods, authentication, parameters, response structure, field data types and error responses.
- Check free-tier restrictions, usage limits and rate limits.
- Never invent an endpoint, response field or behavior.
- If the official documentation is unavailable, ask the user for the link before implementing. If it is unclear, ask for clarification.
- Record the documentation links and important findings in `LOG.md`.

## Security

- Never hardcode API keys or credentials. Load them from environment variables.
- Never commit or expose sensitive information in code, logs, documentation, error messages or web pages.
- Validate user input before any API request. Only public IPv4 addresses may be sent to providers.
- Never call an IP safe just because it has no reports. No data does not mean no risk.

## Testing and Reliability

- Write simple, meaningful tests with the built-in `unittest` framework.
- Mock external API responses in automated tests. Do not use up real API quota unnecessarily.
- Handle missing API keys, timeouts, invalid responses, rate limits and provider failures.
- Show unavailable information differently from a real zero.
- Never claim a test passed or a feature works without running it.

## Writing

- Use simple, professional English and explain necessary security terms plainly.
- Avoid marketing or corporate language, decorative comments and emojis.
- Keep documentation practical. Do not document the obvious.

## Completion Report

After every development task, give a short summary of:

- What was implemented and how it works.
- Files created or modified.
- Tests performed and their results.
- Documentation updated.
- Commit message and hash.
- GitHub push and synchronization status.
- Recommended next step.
