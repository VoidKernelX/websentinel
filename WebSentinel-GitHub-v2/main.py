#!/usr/bin/env python3
"""WebSentinel CLI launcher.

Examples:
    python main.py
    python main.py scan https://example.com
"""

from __future__ import annotations

from websentinel.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
