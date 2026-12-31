## What and why

<!-- One paragraph: the problem, and why this change is the fix. -->

## Verification

- [ ] `ruff check . && ruff format --check . && python -m pytest -q` passes (count: ___)
- [ ] New or changed behaviour has a test that failed before the change
- [ ] Manual checks for paths the suite cannot reach (menu bar app, router, real network switch), described below
- [ ] Test counts in `docs/SCRIPTS.md` / `docs/TESTING.md` regenerated if tests were added
- [ ] App Store sandbox table re-checked if a subprocess or file path changed
- [ ] Static paths, totals and mirrored guides pass `python scripts/check_docs.py --collect-tests`
- [ ] DevSearch and storefront changes pass their separate suites in `docs/TESTING.md`

## Risk and rollback

<!-- Which users or editions are affected? How can a maintainer reverse the change?
     Identify live checks that are still outstanding. Keep local data out of the PR. -->

## CLAUDE.md non-negotiables touched

<!-- Name any: None-vs-False, repair honesty, injected side effects, secrets, timer safety, redaction, shared deadline, anti-flap, service order guard, IP_BOUND_IF. -->
