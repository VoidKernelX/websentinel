# Installation

## Requirements

- Python 3.11 or newer
- pip
- Internet access only for authorized targets

## Windows

1. Extract the ZIP.
2. Run `INSTALL.bat`.
3. Run `START.bat`.

## Manual

```bash
python -m venv .venv
# Windows
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r requirements.txt
# Linux/macOS
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
```

Run:

```bash
python main.py
```
