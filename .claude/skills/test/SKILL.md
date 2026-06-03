---
name: test
description: Use this skill to run the euvd-watch pytest suite (with coverage). Shows pass/fail results and coverage percentage. Do not mark any task done until all tests pass.
---

Run pytest for the euvd-watch project and report results.

## Working Directory

`/mnt/c/Users/cezar/Desktop/workspace/euvd-watch`

## Steps

1. Run pytest with coverage (falls back to plain `pytest -q` — matching CI — if pytest-cov is not installed):

```bash
cd /mnt/c/Users/cezar/Desktop/workspace/euvd-watch && \
  pytest --cov=euvd_watch --cov-report=term-missing 2>/dev/null || pytest -q
```

2. Report:
   - Total tests run
   - Pass / fail / error counts
   - Overall coverage percentage (if available)
   - Names of any failing tests and their error messages
   - Any modules with notably low coverage

## Rules

- Do NOT mark a task done until all tests pass
- If tests fail, show the full failure output — test name, assertion error, and traceback
- Never suppress or skip test failures
- Fix failing tests before declaring work complete
- CI runs `pytest -q`; a green CI run requires this skill to pass first
- Coverage is informational — a passing suite with low coverage is still a pass, but flag low coverage to the user
