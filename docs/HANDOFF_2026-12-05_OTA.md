# Sentinel_BS OTA handoff — 2026-12-05

## Scope

Continuation of the production branch after Windows release `19d406c2b04e342df75c9d85104cd488c38cc27d`.
Working branch: `feat/ota-rollback-guard`.

Do not deploy or fast-forward `main` until the remaining real-Windows gate below passes.

## Implemented

- Linux verified lifecycle update with a durable exact-release trial, independent systemd rollback guard, authenticated post-cutover confirmation and automatic rollback to the verified previous release.
- Linux confirmation and rollback share a root-owned lock, preventing a deadline race from rolling back after a successful reconnect.
- Windows LocalSystem OTA downloads and verifies the catalog package, exact raw ZIP and target release, then uses an independent SYSTEM scheduled worker for upgrade, reconnect confirmation and automatic installer rollback.
- Hub local verification evidence is combined with fresh exact-release telemetry; installer success alone is not accepted as fleet success.
- Owner-only group rollout is sequential and fail-closed: the next host is untouched until the previous host is verified.
- Windows SentinelBS self-restart is no longer STOP/START inline from a child of the service. It queues an independent one-shot SYSTEM task so stopping the service cannot kill the executor before START.
- CI dependency installation is constrained by the repository release constraints to avoid unvalidated FastAPI/OpenTelemetry drift.

## Verified gates

- Python 3.12 isolated Linux full regression: **1306 passed, 3 skipped, 0 failed**.
- Python 3.13 isolated Linux full regression: **1306 passed, 3 skipped, 0 failed**.
- Python 3.12 Windows logical/workflow-equivalent suite: **221 passed, 31 skipped, 0 failed**.
- Python 3.13 Windows logical/workflow-equivalent suite: **221 passed, 31 skipped, 0 failed**.
- Targeted rollback/fleet/update verification gates previously passed 135/135.
- Fleet panel owner/CSRF/candidate/ticket/dispatch gate passed 21/21.
- Linux release build using pinned portable Python 3.12.14 succeeded.
- Offline relocated Linux release smoke passed with networking disabled.
- `git diff --check` and Python compile checks passed.

Both Linux interpreter gates and both cross-platform Windows logic gates are green. The remaining skipped Windows tests require native Windows SCM/PowerShell and are part of the DELL acceptance gate below.

## External CI issue

GitHub Actions currently fails every matrix job before a runner is allocated:
`runner_id=0`, empty runner name and `steps=[]`. The same workflow previously passed on commit `8a6fada`.
This is not evidence of a code-test failure. Keep local independent gates until GitHub runner allocation is restored, then rerun the exact release SHA.

## DELL / real Windows gate

DELL Sentinel_BS host: production release `19d406c2b04e342df75c9d85104cd488c38cc27d`; previous verified release `dbf7153c719e325ec069466a8e71eeec119c6311`.

Before it went offline, integrity verification passed for both installed releases (2028 + 2024 files).

At 2026-12-05 00:59:49 UTC the old inline `restart sentinelbs` operation ended as
`agent_disconnected_outcome_unknown`, at exactly the loss of connectivity. This is the failure mode addressed by the detached self-restart fix.

DELL is currently offline in Sentinel_BS. SentinelX access to DELL is intentionally disabled and must not be bypassed.

Remaining acceptance when DELL returns:
1. Start/reboot the old SentinelBS service if needed and verify release remains `19d406c`.
2. Build the exact current Windows release on Windows x64.
3. Run Windows regression + real SCM installer smoke.
4. Upgrade DELL through the exact OTA flow and verify fresh target telemetry.
5. Exercise the fixed self-restart and verify reconnect.
6. Exercise controlled automatic rollback with a disposable/non-current target or an isolated test installation; do not corrupt the production release.
7. Only after PASS, publish matching catalog/artifacts, rerun GitHub CI if available, and proceed with controlled rollout/merge.

## Production

Production has not been upgraded by this work. Do not claim PROJECT_DONE until the real Windows gate and controlled production deployment pass.
