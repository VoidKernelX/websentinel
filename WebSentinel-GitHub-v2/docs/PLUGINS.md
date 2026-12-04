# Plugins

WebSentinel supports a local plugin system for extending behavior.

## Commands

```bash
python main.py plugins --list
python main.py plugins --install path/to/plugin.py
python main.py plugins --enable PLUGIN_ID
python main.py plugins --disable PLUGIN_ID
```

## Safety

- Install only plugins you trust.
- Review plugin code before enabling it.
- Plugins should follow the same passive, non-destructive, and authorized-use principles as WebSentinel.
