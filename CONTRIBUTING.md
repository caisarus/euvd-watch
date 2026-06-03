# Contributing

Thanks for your interest — `euvd-watch` is early and contributions are welcome.

## Dev setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check .
```

## Guidelines

- Keep modules within their milestone boundary (see ARCHITECTURE.md).
- Prefer wrapping existing FOSS over reimplementing it.
- Security-sensitive logic (VEX suppression, CRA triggers) must be conservative and auditable.
- Open an issue/discussion before large changes.
