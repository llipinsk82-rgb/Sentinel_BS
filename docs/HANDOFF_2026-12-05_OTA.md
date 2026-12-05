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

DELL returned online after the owner restarted the existing SentinelBS service. Fresh telemetry confirms production release `19d406c2b04e342df75c9d85104cd488c38cc27d`.

Fresh real-Windows evidence on DELL:
- Targeted Windows OTA/package tests: **16 passed, 0 failed**.
- Workflow-equivalent Windows regression: **206 passed, 3 skipped, 0 failed**.
- Latest dependency resolution selected FastAPI **0.165.2** and OpenTelemetry API **1.46.1**; the broken FastAPI 0.165.1 release is excluded in `pyproject.toml`.
- The disposable SCM smoke script is intentionally guarded against execution on a production Windows host; do not bypass that guard because it removes/recreates the real SentinelBS installation.
- Exact Windows release build still requires a Python 3.13 x64 interpreter; the currently discovered Codex runtime is Python 3.12.14.

GitHub Actions remains an environment blocker: fresh runs finish within seconds with `steps=[]`/no runner execution, so they are not evidence of a code regression.

Remaining acceptance:
1. Build the exact current Windows release with Python 3.13 x64.
2. Run the real SCM installer smoke on a disposable Windows runner when runner allocation is restored (or another isolated disposable Windows VM).
3. Upgrade DELL through the exact OTA flow and verify fresh target telemetry.
4. Exercise the fixed self-restart and verify reconnect.
5. Exercise controlled automatic rollback only with a disposable/non-current target or isolated installation; do not corrupt the production release.
6. Publish matching catalog/artifacts, rerun exact-SHA CI when GitHub runner allocation is restored, then proceed with controlled rollout/merge.

## Fresh exact Windows RC evidence — 2026-12-05

- Clean branch release candidate built on real Windows x64 with portable CPython 3.13.16: `8a5bdd39bbcfe7636c7f453300dfdf7f78483f74`.
- Artifact: `sentinel-bs-8a5bdd39bbcf-windows-x86_64.zip`, 29,158,626 bytes, SHA-256 `d5cab72240782942f4daa4257b85a7cca5384be934f7deadba0880c4fe9346c5`.
- Embedded manifest matches exact release ID/platform and contains 2034 tracked payload files.
- Portable build interpreter was independently hash-verified: CPython 3.13.16 python-build-standalone SHA-256 `c402eb9a35aba90de319bbc87d23e6d887eca1551a05cfa80775f92dcf3ebc08`.
- Real DELL preflight: SentinelBS Running as LocalSystem; active `19d406c...` and previous `dbf7153...` reverified file-by-file (2028 + 2024 files); exact RC bundle hash verified.
- Verified backup of `identity.json`, `config.yaml` and `install-state.json`: `D:\\Sentinel_BS_OTA_Backups\\20261205T221128Z`.
- Isolated atomic installer-state regression on DELL: PASS.
- The first transition from old production cannot use lifecycle OTA because `19d406c` does not advertise `lifecycle_update`; bootstrap must use the verified installer from an independent SYSTEM task. The bootstrap has not yet changed production.
- This handoff-only commit intentionally creates a distinct follow-up release ID with unchanged runtime code, suitable for the subsequent real OTA acceptance after bootstrap.

## Production

Production has not been upgraded by this work. Do not claim PROJECT_DONE until the real Windows gate and controlled production deployment pass.
