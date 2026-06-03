---
name: lint
description: Use this skill to lint and type-check euvd-watch — runs ruff (matches CI) and mypy. Run before marking any task complete; CI fails on ruff errors.
---

Lint and type-check the euvd-watch project and report results.

## Working Directory

`/mnt/c/Users/cezar/Desktop/workspace/euvd-watch`

## Steps

1. Run ruff (this is exactly what CI runs):

```bash
cd /mnt/c/Users/cezar/Desktop/workspace/euvd-watch && ruff check .
```

2. Run mypy on the package source:

```bash
cd /mnt/c/Users/cezar/Desktop/workspace/euvd-watch && mypy src
```

3. Report:
   - ruff: clean, or each error with file:line and rule code
   - mypy: clean, or each type error with file:line
   - A one-line verdict: "lint clean" only if BOTH pass

## Rules

- CI runs `ruff check .` and fails the build on any error — do NOT mark work done while ruff reports errors
- To auto-fix safe lint issues, run `ruff check --fix .`; to format, run `ruff format .`
- mypy errors are blocking for code under `src/` — fix them, don't add blanket `# type: ignore`
- Show the full output on failure; never suppress it
