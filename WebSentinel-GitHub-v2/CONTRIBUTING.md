# Contributing to WebSentinel

Thank you for your interest in contributing.

## Guidelines

- Keep all checks **passive, non-destructive, and authorized**.
- Do not add exploitation, brute force, denial-of-service, authentication bypass, or evasion features.
- Preserve SSRF protections, URL validation, and safety limits.
- Add or update automated tests for behavior changes.
- Update documentation when commands, modules, or outputs change.
- Avoid adding secrets, credentials, personal data, or environment-specific paths.

## Development

```bash
python -m venv .venv
# Windows
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
# Linux/macOS
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt
```

Run tests:

```bash
python -m pytest -q
```

## Pull Requests

- Describe the problem and the change clearly.
- Include test results.
- Keep changes focused and reviewable.
