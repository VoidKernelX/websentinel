"""Allow ``python -m websentinel``."""

from websentinel.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
