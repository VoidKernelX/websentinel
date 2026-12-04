# WebSentinel

**See Beyond the Surface.**

**Developer:** [VoidKernelX](https://github.com/VoidKernelX)  
**Version:** WebSentinel CLI v2.0.0

WebSentinel is an open-source website diagnostics and analysis tool focused on security, performance, SEO, privacy, and accessibility.

> Use WebSentinel only on websites you own or have explicit permission to test.

## What is WebSentinel?

WebSentinel is a Python CLI for passive, non-destructive web diagnostics. It runs authorized checks, collects observable signals, scores categories, and generates reports in JSON, HTML, and CSV formats.

## Key Features

- **15 analysis modules**: scan, intelligence, headers, SSL/TLS, DNS, tech, performance, SEO, cookies, privacy, accessibility, links, sitemap, robots, and API inspector.
- **Scoring system**: Security, Performance, SEO, Privacy, Accessibility, and Overall scores (0-100).
- **Reports**: JSON, HTML, and CSV report generation and export.
- **Management**: history, report comparison, batch scan, watchlist, plugin manager, settings, and export center.
- **Safety controls**: URL validation, SSRF/private/metadata destination blocking, redirect revalidation, timeouts, request budgets, response size limits, and concurrency limits.

## Technologies

- Python 3.11+
- Rich (terminal UI)
- Requests (HTTP client)
- BeautifulSoup4 (HTML parsing)
- dnspython (DNS queries)
- Pytest (automated tests)

## Requirements

- Python 3.11 or newer
- Windows, Linux, or macOS
- Internet access for targets you are authorized to test

## Installation

### Windows (recommended)

1. Extract the ZIP.
2. Run `INSTALL.bat`.
3. Run `START.bat`.

### Manual installation

```bash
python -m venv .venv
# Windows
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r requirements.txt
# Linux/macOS
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
```

## How to Run

```bat
START.bat
```

Or directly:

```bash
.venv\Scripts\python.exe main.py
.venv\Scripts\python.exe main.py scan https://example.com
.venv\Scripts\python.exe main.py full https://example.com --json --html --csv
```

## Command Examples

```bash
websentinel scan https://example.com
websentinel ssl https://example.com
websentinel dns example.com
websentinel full https://example.com
websentinel history
websentinel batch targets.txt
websentinel compare report-a.json report-b.json
websentinel watch --list
websentinel plugins --list
websentinel export report.json --format html
```

If running from source without installing the package script, use:

```bash
python main.py <command> [options]
```

## Scoring System

WebSentinel produces category scores from 0 to 100:

| Category | Focus |
|---|---|
| Security | Headers, TLS, exposure signals, and security-related checks |
| Performance | Response timing and performance-related observations |
| SEO | Metadata, indexability signals, and SEO basics |
| Privacy | Cookies, trackers, and third-party/privacy signals |
| Accessibility | Basic accessibility checks |
| Overall | Aggregated view of category results |

Scores are diagnostic indicators, not proof of security or compliance.

## Reports

WebSentinel can generate:

- **JSON**: machine-readable structured report.
- **HTML**: human-readable report for review and sharing.
- **CSV**: tabular export for spreadsheets and tracking.

Reports can be saved automatically during supported scans or exported through the export center/CLI options.

## Security and Limitations

- WebSentinel is designed for **authorized, passive, non-destructive** diagnostics only.
- It does **not** perform exploitation, brute force, denial-of-service, authentication bypass, or evasion.
- SSRF protections block private/local/metadata destinations and revalidate redirects.
- Results depend on what the target exposes publicly and may include false positives or incomplete findings.
- A good score does not guarantee that a website is secure, compliant, or free of vulnerabilities.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Keep changes passive, safe, tested, and documented.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
