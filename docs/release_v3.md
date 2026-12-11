# PHISHIELD v3.0 — restored application with refreshed UI

The original v3 backend and 94 original tests are restored. The v4-era visual styling, grouped navigation, analysis form, mailbox layout and score cards are retained; v4-only menus and controls are removed. The application uses the five original tables. Leave any later-version tables intact for future upgrades.

## Safe installation on an existing checkout

Stop Flask and verify the working tree is clean. Preserve the V4 branch. Create a separate branch from the existing v3.0.0 Git tag and extract the restored source ZIP into the checkout. Retain your untracked .env and .venv and private local Gmail credentials. Do not run schema setup or downgrade migrations on an existing database. If you imported Gmail mail using a later multi-provider ledger, verify the old gmail_imports ledger before resuming V3 scanning.

Run `python -m pytest -q` (94 tests expected) and verify the existing dashboard, investigation detail, and mailbox screen. Do not push or merge until local verification succeeds.

## Verification

64 original service tests passed in the packaging environment (MySQL Connector import stub, no live database); 30 original tests were not run due to unavailable Flask/MySQL dependencies. Fifteen template scenarios rendered, and browser checks verified input switching, evidence expansion and mobile menu behavior. No actual Gmail or MySQL integration was exercised during packaging.

The existing documentation screenshots reflect prior V3 demonstrations, not the exact refreshed UI. Scores saved while running V4 retain their original values. The synthetic benchmark is not proof of production detection accuracy.
