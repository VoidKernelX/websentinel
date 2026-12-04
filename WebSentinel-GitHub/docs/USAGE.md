# Usage

## Interactive menu

```bash
python main.py
```

On Windows, you can also run `START.bat`.

## Common commands

```bash
python main.py scan https://example.com
python main.py ssl https://example.com
python main.py dns example.com
python main.py full https://example.com --json --html --csv
python main.py history
python main.py batch targets.txt
python main.py compare report-a.json report-b.json
python main.py watch --list
python main.py plugins --list
python main.py export report.json --format html
```

## Notes

- Use only authorized targets.
- WebSentinel performs passive, non-destructive checks.
- Reports can be generated as JSON, HTML, and CSV.
