# WebSentinel
### See Beyond the Surface.

**An open-source website diagnostics and analysis toolkit built for developers.**

WebSentinel is a Python-based command-line tool designed to analyze websites across multiple dimensions, including security, performance, SEO, privacy, and accessibility.

It combines multiple diagnostic tools into a single interface, providing detailed reports, scores, detected issues, and actionable recommendations.

---

## Features

WebSentinel includes 15 analysis modules:

| Module | Description |
|---|---|
| Website Scanner | General website diagnostics |
| Website Intelligence | Domain and website information |
| Security Headers | HTTP security header analysis |
| SSL/TLS Analyzer | Certificate and TLS configuration checks |
| DNS Analyzer | DNS record inspection |
| Technology Detection | Passive technology fingerprinting |
| Performance Analyzer | Basic performance diagnostics |
| SEO Analyzer | Search engine optimization checks |
| Cookie Analyzer | Cookie configuration inspection |
| Privacy Analyzer | Privacy-related diagnostics |
| Accessibility Analyzer | Basic accessibility checks |
| Broken Links | Link availability verification |
| Sitemap Analyzer | Sitemap inspection |
| Robots Analyzer | robots.txt analysis |
| API Inspector | Inspection of user-provided public API endpoints |

### Scoring System

WebSentinel evaluates websites using a scoring system from 0 to 100.

Available categories:

- Security
- Performance
- SEO
- Privacy
- Accessibility
- Overall Score

Each analysis provides findings, priorities, explanations, and recommendations.

Scores are diagnostic indicators, not guarantees of security or quality.

## Additional Features

- JSON, HTML, and CSV reports.
- Scan history.
- Report comparison.
- Batch scanning.
- Watchlist monitoring while the application is running.
- Configurable settings.
- Plugin management.
- Interactive command-line interface.
- Direct command execution.

## Requirements

- Windows, Linux, or macOS.
- Python 3.11 or newer.
- Internet connection for online website analysis.

## Installation

### Windows

1. Download or clone this repository.
2. Extract the project.
3. Open the project folder.
4. Run:

```bat
INSTALL.bat
```

After installation, start WebSentinel using:

```bat
START.bat
```

### Manual Installation

Clone the repository:

```bash
git clone https://github.com/VoidKernelX/WebSentinel.git
cd WebSentinel
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it on Windows:

```powershell
.venv\Scripts\activate
```

Activate it on Linux/macOS:

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Start the interactive interface:

```bash
python main.py
```

You can also execute commands directly.

### Examples

General website scan:

```bash
python main.py scan https://example.com
```

SSL/TLS analysis:

```bash
python main.py ssl https://example.com
```

DNS analysis:

```bash
python main.py dns example.com
```

Security headers:

```bash
python main.py headers https://example.com
```

Complete analysis:

```bash
python main.py full https://example.com
```

View scan history:

```bash
python main.py history
```

View available commands:

```bash
python main.py --help
```

Replace example.com with a domain you own or have permission to analyze.

## Reports

WebSentinel supports multiple export formats:

- **JSON:** Structured data for automation and integrations.
- **HTML:** Readable reports for documentation and sharing.
- **CSV:** Data suitable for spreadsheets and further analysis.

## Security & Responsible Use

WebSentinel is designed for passive diagnostics and controlled website analysis.

Its safety mechanisms include:

- URL validation.
- SSRF protection.
- Private and internal network restrictions.
- DNS validation.
- Redirect revalidation.
- Request timeouts.
- Response and concurrency limits.

WebSentinel does not aim to exploit vulnerabilities, bypass authentication, perform brute-force attacks, or conduct denial-of-service testing.

Only analyze websites and endpoints you own or have explicit permission to assess.

## Limitations

Some results depend on external services and network availability.

Performance, SEO, privacy, and accessibility checks are based primarily on accessible HTML and HTTP responses. They do not replace full browser-based testing or professional security audits.

Technology detection is passive and may not identify every component.

## Project Structure

```text
WebSentinel/
├── main.py
├── requirements.txt
├── pyproject.toml
├── INSTALL.bat
├── START.bat
├── UPDATE.bat
├── UNINSTALL.bat
├── websentinel/
├── tests/
├── docs/
├── README.md
├── README.pt-BR.md
├── LICENSE
└── CHANGELOG.md
```

## Contributing

Contributions, bug reports, suggestions, and improvements are welcome.

Before submitting changes:

1. Keep the existing architecture consistent.
2. Preserve security protections.
3. Add or update tests when necessary.
4. Document new functionality.
5. Avoid introducing unnecessary dependencies.

See [CONTRIBUTING.md](CONTRIBUTING.md) for more information.

## License

This project is distributed under the license included in the repository. See [LICENSE](LICENSE) for details.

---

<p align="center">
  <strong>WebSentinel</strong><br>
  See Beyond the Surface.
</p>
