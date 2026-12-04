"""WebSentinel - authorized, read-only web security diagnostics.

The package exposes a CLI for scanning public web properties that the operator
owns or is explicitly allowed to test. It deliberately avoids exploitation,
brute force, port scanning and denial-of-service behaviour.
"""

from __future__ import annotations

__all__ = ["__version__", "__app_name__", "__url__", "__developer__"]

__version__ = "2.0.0"
__app_name__ = "WebSentinel CLI"
__developer__ = "VoidKernelX"
__url__ = "https://github.com/VoidKernelX"
