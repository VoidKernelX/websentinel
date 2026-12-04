# Examples

These examples show safe, authorized usage of WebSentinel CLI. Replace the
example target with a system you own or have explicit written permission to test.

| File | Purpose |
| --- | --- |
| `usage.sh` | Linux/macOS walkthrough that runs each module with a confirmation prompt. |
| `usage.ps1` | Windows PowerShell walkthrough with the same workflow. |
| `settings.example.json` | The full configuration shape and default values. |

## Manual examples

```bash
# Full diagnostic, automatic JSON + HTML reports
python main.py full https://example.com

# Availability and redirects only
python main.py scan https://example.com --no-probe-schemes

# TLS certificate review
python main.py ssl example.com

# Security header score and recommendations
python main.py headers https://example.com

# DNS records (accepts a bare domain or URL)
python main.py dns example.com

# Passive technology fingerprints
python main.py tech https://example.com

# Bounded link check
python main.py links https://example.com --max-pages 2 --max-links 20

# Explicit report paths
python main.py full https://example.com --report-dir ./reports
python main.py ssl example.com --json ./reports/tls.json --html ./reports/tls.html

# Report catalogue
python main.py report --list
python main.py report --open websentinel_example.com_20261202_120000.html
python main.py report --delete websentinel_example.com_20261202_120000.json --yes
```

## Configuration example

`settings.example.json` documents every supported key. Do not copy it blindly
over an existing file; the real file also contains the authorization state. The
supported way to change values is:

```bash
python main.py settings --show
python main.py settings --set timeout=15 --set max_links=30
```

The default configuration directory is:

| Platform | Location |
| --- | --- |
| Windows | `%APPDATA%\WebSentinel` |
| macOS | `~/Library/Application Support/WebSentinel` |
| Linux | `${XDG_CONFIG_HOME:-~/.config}/websentinel` |

Set `WEBSENTINEL_HOME` to use a different directory for configuration, logs and
default reports.

## Automation

`--yes` confirms authorization for non-interactive runs. Only use it after the
operator has confirmed permission for the target. Combine it with `--no-color`
for clean logs:

```bash
python main.py full https://example.com --yes --no-color --max-requests 120
```

The process exits with:

- `0` — success;
- `1` — a module failed or the report could not be produced;
- `2` — invalid input, missing confirmation or conflicting options;
- `130` — cancelled with Ctrl+C.
