## 2026-09-29 CTO continuation — pre-dispatch failure P1 closed in 1854851; final RC ready

- Fresh Codex retry of the prior `f768bb3...` checkpoint succeeded after the earlier transient Git-ref visibility error and found one current P1: after an idempotent job was durably created as `QUEUED`, a transient SQLite/OSError during the pre-send `QUEUED -> DISPATCHED` transaction could escape before any socket frame was sent, leaving retries bound to a stranded `QUEUED` row; lifecycle jobs could additionally leave the host reserved `RECONNECTING`. Exact thread `PRRT_kwDOUYQbj86nLjVb` is replied-to with evidence and resolved.
- Exact pushed source fix is `18548513e40a586c394a416585efc252c075f517` (`fix(jobs): recover pre-dispatch failures`). The pre-send transition is now guarded. A failure before any socket send is durably terminalized as internal `FAILED/dispatch_not_sent` while callers retain public `dispatch_failed`; lifecycle may safely restore ONLINE only for this proven-not-sent case. Real socket-send failures retain the existing ambiguous `dispatch_failed` semantics and are not newly classified safe.
- TDD RED reproduced the exact gap on Python 3.12 and 3.13. Exact-source verification: focused new regression `2/2 PASS` x2; nearby dispatch/disconnect `8/8 PASS` x2; affected broker/authenticated-WebSocket/MCP/Operations/storage/lifecycle `200/200 PASS` x2; full source `995/995 PASS` on Python 3.12 and `995/995 PASS` on Python 3.13; `pip check` x2, external-cache compileall x2, real deploy/systemd verify and `git diff --check` PASS.
- Final clean-clone deterministic A/B RC: `/opt/bs-sandbox/sentinel-bs-18548513e40a-linux-x86_64.tar.gz`; byte-identical PASS; size `49,507,301` bytes; SHA-256 `1779eb27c3f78af0d5d50f3a873f3a2f64f359f51a95d9fe52ccbaed0cb142dd`; manifest SHA-256 `659d9dc9963261a614fc8ce7fe6ea6cab03e7ba0acfe93b6cde678de8b9ccad4`; 4,775 manifest entries; bundled bytecode 0. Fresh canonical archive safe extraction (`4,777` tar members), strict manifest, offline Hub install, installed-manifest allowing runtime `venv`, packaged Hub/Agent CLI smoke, Policy Manager default OFF, post-smoke manifest and non-venv bytecode=0 all PASS.
- RC `538686e96932...` and every earlier candidate RC are SUPERSEDED and MUST NOT be deployed. Before the new P1 arrived, exact `538686e...` was only pre-staged `0600 root:root` on Proxmox/CT103/os1/os2/Franek and fresh `/etc/sentinel-bs` backups were made at `20260929T155759Z`; there was **no cutover and no restart**. Remove/replace those superseded staged archives only after the new `1854851...` archive is staged and verified.
- Production remains accepted live `a819254cbd6ab8e1b9e5833127a33e790d6ad363` on CT103 Hub + Proxmox + os1 + os2 + Franek; immediate strict-verified rollback remains `c82802ccfefd84acc4d6d4934286895525c2b707`. Policy Manager remains ENABLED. Genuine owner-browser os1 `120 -> 119` pilot and fresh-review `119 -> 120` rollback are already PASS and must not be repeated. SentinelX remains ON.
- `RELEASE_READY=NOT_VERIFIED` pending exactly one fresh whole-branch independent review of the final docs/source HEAD. If clean: fresh pre-cutover live/concurrency guard -> stage exact `1854851...` RC 5/5 and retire superseded staged `538686e...` -> controlled `os1 -> os2 -> Franek -> Proxmox -> Hub` rollout -> current/rollback break-glass + 4/4 reconnect acceptance -> recalculate exact config diffs/digests -> genuine owner-browser one-host-at-a-time config migrations -> remaining reversible Operations/browser matrix -> Task 9 SentinelX-OFF.

## 2026-09-29 CTO continuation — queued-send disconnect P1 closed in 538686e; deterministic RC ready

- Fresh whole-branch Codex review of the prior exact checkpoint found one current P1 in `JobBroker.submit()`: an idempotent mutation could remain `QUEUED` while `sessions.send()` was awaiting the old WebSocket. If that exact session was removed but its in-flight `send_text()` later returned successfully, disconnect finalization skipped the queued row and submit promoted it to `DISPATCHED` only after the session was gone, leaving an uncertain mutation active until Hub restart. Exact thread `PRRT_kwDOUYQbj86nJe-i` / top comment `4134541082` is now replied-to with evidence and resolved.
- Exact pushed source fix is `538686e969327a75bbb97747dda6e7faafcf5fd5` (`fix(jobs): fence queued dispatch disconnects`). A new job is atomically moved `QUEUED -> DISPATCHED` under `BEGIN IMMEDIATE` before the first socket await, so exact-session removal can fence/finalize it. After a successful send, submit returns the fresh durable row rather than blindly transitioning; on `SessionUnavailable`, an already-terminal disconnect outcome is preserved. Ordinary send exceptions keep the existing bounded `dispatch_failed` path. Generic `AgentSessionRegistry.send()` semantics remain intentionally unchanged.
- TDD RED reproduced the exact replacement-session queued-send window on Python 3.12 and 3.13. Verification on exact source: focused regression/session `6/6 PASS` x2; affected broker/authenticated-WS/MCP/Operations/storage/lifecycle `132/132 PASS` x2; full source `993/993 PASS` on Python 3.12 and `993/993 PASS` on Python 3.13; `pip check` x2, forced compileall x2, real systemd unit verify and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecation warnings remain.
- Final clean-clone deterministic A/B RC: `/opt/bs-sandbox/sentinel-bs-538686e96932-linux-x86_64.tar.gz`; byte-identical PASS; size `49,507,425` bytes; SHA-256 `c045a6e7bda3ffb25eaee51426e04da4328bed6058b9e0d24393f9aec41d4a35`; manifest SHA-256 `2f014a2a28a99a4c43dbe8b2b6ca2d7f93f10ee549f0e0324cb0bce8d60b9099`; 4,775 entries; 1,048 safe runtime symlinks; bundled bytecode 0; archive mode `0600 root:root`. Fresh canonical-archive safe extraction, strict source manifest, offline Hub install, installed-manifest with only runtime `venv` allowed, packaged Hub/Agent CLI smoke, Policy Manager default OFF, post-smoke strict manifest, and unchanged final archive hash all PASS.
- RC `4a039eb03403...` and every earlier candidate RC are SUPERSEDED and MUST NOT be deployed.
- Production was NOT changed by this source/RC slice. CT103 Hub + Proxmox + os1 + os2 + Franek remain on accepted live `a819254cbd6ab8e1b9e5833127a33e790d6ad363`; strict-verified rollback remains `c82802ccfefd84acc4d6d4934286895525c2b707`. Policy Manager remains ENABLED. Genuine Cloudflare-Access owner os1 `120 -> 119` pilot and fresh-review rollback `119 -> 120` are already PASS and must not be repeated. SentinelX remains ON.
- The four preserved legacy Agent configs remain intentionally unchanged. Prior live->source semantic analysis (5 changes per host, `high_risk`) is planning evidence only; exact digests/diffs MUST be recalculated after the fixed binary release is live before any genuine owner-browser Apply. No direct config overwrite or auth bypass is allowed.
- `RELEASE_READY=NOT_VERIFIED`. The only next release gate is exactly one fresh whole-branch review of the final docs/source HEAD against `origin/main=8165195f4e6fe072238a8fb27ff5a328ad2a2650`. If clean: fresh pre-cutover backup/current+rollback guard -> stage exact `538686e...` RC -> controlled Agent fleet + Hub rollout -> break-glass current/rollback and 4/4 reconnect acceptance -> recalculate exact config diffs/digests -> one-host-at-a-time genuine owner-browser migrations with fresh attestation -> remaining reversible Operations/browser matrix -> Task 9 SentinelX-OFF.

## 2026-09-29 CTO continuation — a819254 directory-read TOCTOU fix live 5/5; browser pilot + rollback PASS

- Exact source/live release is now `a819254cbd6ab8e1b9e5833127a33e790d6ad363` (`fix(files): pin privileged directory reads`), pushed on `feature/m5b-policy-manager`. Immediate strict-verified rollback is `c82802ccfefd84acc4d6d4934286895525c2b707` on Hub + all four Agents.
- Fresh Codex review of the prior `6ac42c3...`/`c82802c...` checkpoint exposed one current P1: delegated privileged `list`, `search` and `project_snapshot` authorized a directory pathname and later reopened/scanned it by path as root, leaving a directory→symlink TOCTOU window outside the policy root. TDD RED reproduced all three modes on Python 3.12 and 3.13. `a819254...` pins privileged directory reads to descriptor-opened `O_DIRECTORY|O_NOFOLLOW` roots and performs recursive traversal relative to pinned descriptors; privileged project snapshot remains bounded and does not invoke Git as root. Real Unix privileged-helper regressions cover the same three swap cases.
- Exact-source gates for `a819254...`: affected executor/helper stack PASS; full source `991/991 PASS` on Python 3.12 and `991/991 PASS` on Python 3.13; `pip check` x2, external-cache compileall x2, systemd verify and `git diff --check` PASS. The P1 thread is replied-to/resolved.
- Deterministic RC `/opt/bs-sandbox/sentinel-bs-a819254cbd6a-linux-x86_64.tar.gz`: size `49,507,143` bytes; SHA-256 `ec3f22dfd2fa6e0162f4a6114daf543491c409b382d9cdab470cf4c64acef494`; manifest SHA-256 `f6483a6392b7108600e5e8f49acc1311c544871cec1677c985fde948d10a9133`; 4,775 entries; bundled bytecode 0; deterministic A/B byte-identical PASS; fresh final-archive manifest/offline install/installed-manifest/Hub+Agent CLI/default-PM-OFF package gate PASS.
- Fresh pre-cutover backup set is `/var/backups/sentinel-bs-pre-a819-20260929T130302Z` on Proxmox, CT103 and VM100/101/102. It captures `/etc/sentinel-bs`, current-link and release inventory everywhere; CT103 additionally has an online SQLite backup with `PRAGMA integrity_check=ok`. Artifacts are root-only; source recovery `.bak.*` / `.sentinel-edit-backups/` were untouched.
- During the first os1 upgrade attempt, the installer correctly failed closed because current `c82802c...` had runtime-generated non-manifest Python bytecode. A 5-host audit proved Proxmox/os2/Franek current releases were clean; CT103 had exactly 71 and os1 exactly 57 extras, all `runtime/lib/python3.12/**/__pycache__/*.pyc`, with no other extra class. Inventories were saved as `/var/backups/sentinel-bs-pycache-cleanup-20260929T131107Z.txt`; only those enumerated `.pyc` files/empty cache dirs were removed. Strict current-manifest verification then PASS. Operational rule: do not execute interpreters from immutable releases without `PYTHONDONTWRITEBYTECODE=1`; prefer an external/system client for live probes.
- Controlled rollout then completed `os1 -> os2 -> Franek -> Proxmox -> CT103 Hub`. Agents used the hardened staged-update path and explicit systemd restart; Hub used verified extraction + supported `upgrade --role hub --no-systemctl` and restart. Agent config/identity/env bytes were preserved 1:1. Hub `hub.env`, owner-subjects, CSRF and signing material were preserved 1:1; Policy Manager remains ENABLED.
- Final release acceptance PASS: CT103 Hub + Proxmox + os1 + os2 + Franek all exact `a819254...`; Hub active, `NRestarts=0`, local `/healthz=200`; 4/4 Agents online exact release with Agent + privileged socket active and `NRestarts=0`; only terminal jobs remain. Standalone break-glass `check` and `verify-release` PASS for current `a819254...` and rollback `c82802c...` on Hub + all four Agents. Exact staged RC copies and this rollout's temporary transfer listeners were removed after acceptance.
- Genuine Cloudflare-Access owner Policy Manager pilot is now fully PASS and must not be repeated: os1 `max_timeout_seconds 120 -> 119` applied through the real browser, fresh root attestation/hot publication matched desired digest `b5deed51ace2d54854e48245adb0c7e98d528e2a943781a56c2da255022eacff`; genuine fresh-review rollback `119 -> 120` then applied with `uncertainty_reason=None` and restored digest `387b1eb88e48b2e45a2a53f4035f86d41631c78dda076ed92c67fefb1eec036d`. Current os1 live timeout is 120. DB now contains 3 policy reviews / 3 applies from this controlled drill.
- Post-acceptance disk cleanup on constrained hosts retained only current `a819254...` + strict-verified rollback `c82802c...` and removed only positively enumerated unreferenced release directories. Post-cleanup: CT103 ~4.6 GiB free / 39% used; os1 ~1.8 GiB free / 80%; Proxmox ~1.9 GiB / 90%; os2 ~41 GiB / 56%; Franek ~27 GiB / 65%. Current + rollback break-glass remained PASS after cleanup.
- **NEXT TASK-8 GATE:** binary release and pilot/rollback are closed. Installer intentionally preserved the legacy production configs. Fresh live→source profile reviews must now migrate Proxmox/os1/os2/Franek deliberately through the genuine owner browser Policy Manager. Prior semantic analysis classified each full profile migration as `high_risk`: it removes `python3`, sets `script_run=true -> false`, but also adds privileged read-only `sentinel-agent is-enabled`, so browser high-risk confirmation must not be bypassed. Recalculate exact current digests/diffs on `a819254...`, then migrate one host at a time with fresh attestation after each. After 4/4 config alignment, complete remaining reversible Operations/browser matrix evidence; only then Task 9 SentinelX-OFF.

## 2026-09-29 CTO continuation — c82802c security RC live 5/5; browser policy pilot remains open

- Exact source/live release is now `c82802ccfefd84acc4d6d4934286895525c2b707` (`fix(security): harden exec and delegated reads`), pushed on `feature/m5b-policy-manager`. Previous live release `ab7d9491b2eb159af05b8a9c84090d2ab1252bc7` remains installed and strict-verified as the immediate rollback target on Hub + all four Agents.
- Fresh source gate on exact `c82802c`: Python 3.12 `985/985 PASS`; Python 3.13 `985/985 PASS`; `pip check` x2, external-cache compileall x2, systemd verify and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecation warnings and unrelated Veeam `/var/run` warning remain.
- Deterministic RC `/opt/bs-sandbox/sentinel-bs-c82802ccfefd-linux-x86_64.tar.gz`: size `49,506,101` bytes; SHA-256 `094a926ddfd3d394053dd228966a5e38b16db8e4bbd4b94bdb8b0a227696b30e`; manifest SHA-256 `3dbab81410b88a927a91ab0905ba00a4e70c110c0b622f1c7758fa8fd296f248`; schema v1; `4,775` manifest entries; `1,048` safe runtime symlinks; bundled bytecode `0`. Clean exact-source rebuild produced the identical archive SHA and byte-for-byte `cmp` PASS. Fresh final-archive offline Hub install, Hub/Agent CLI smoke and Policy Manager default-OFF package gate PASS.
- Fresh pre-cutover backup set: `sntl-pre-c828-20260929T112801Z`. Proxmox, CT103 and VM100/101/102 have root-only `/etc/sentinel-bs` backups and current-link evidence; CT103 additionally has SQLite online backup with `PRAGMA integrity_check=ok`. No recovery `.bak.*` / `.sentinel-edit-backups/` content was touched.
- Staging used the already documented operator pattern without widening Agent policy: exact archive mode `0600 root:root`; CT103 via local `pct push`; VM100/101/102 via short-lived Proxmox HTTP listeners bound only to their respective bridge source IPs. The transfer listeners used by this rollout were terminated; staged RC copies were removed from Proxmox, CT103 and all three VMs after acceptance. A separate pre-existing `192.168.1.254:18080` HTTP listener belongs to the OpenWrt Archer dashboard and was positively identified and deliberately left untouched.
- Controlled binary rollout completed `os1 -> os2 -> Franek -> Proxmox -> CT103 Hub`. Agents used the hardened `apply_staged_agent_update()` path (safe archive/hash/layout/manifest validation plus supported installer `upgrade --no-systemctl`) followed by explicit systemd restart. Hub used the same verified extractor and supported Hub `upgrade --no-systemctl`, then restart. Persistent Agent config/identity/env bytes were preserved on every Agent. Hub `hub.env`, owner-subjects, CSRF and signing material were preserved 1:1; owner/CSRF/signing remain `root:sentinel-bs-hub` mode `0640`; Policy Manager remains ENABLED.
- Final live acceptance: CT103 Hub + Proxmox + os1 + os2 + Franek all exact `c82802c`; Hub active, `NRestarts=0`, local `/healthz=200`; all four Agents online with fresh exact-release telemetry, Agent + privileged socket active and `NRestarts=0`; `nonfinal_jobs=0`; `policy_reviews=0`; `policy_applies=0`. Standalone break-glass `check` and `verify-release` PASS for current `c82802c` and rollback `ab7d949` on Hub and all four Agents.
- Current headroom after rollout: Proxmox ~2.2 GiB free / 89%; CT103 ~513 MiB / 94%; os1 ~739 MiB / 92%; os2 ~41 GiB / 56%; Franek ~28 GiB / 65%. CT103/os1 are constrained but accepted; do not accumulate additional RCs/releases there without a fresh verified cleanup plan.
- Two rollout harness issues were non-product failures and are documented to prevent false rollback: os2 QEMU Guest Agent returned a PID after its restart wrapper exceeded the guest-exec wait; subsequent independent read-back proved current release/service/socket/config/Hub telemetry all PASS. Hub reconnect checker exited on the first transient all-offline sample because `grep` was under `set -e`; independent post-restart guard proved all 4 reconnects within seconds. No rollback was required.
- **CURRENT REAL_BLOCKER / HUMAN-AUTH GATE:** the genuine Cloudflare-Access owner browser Policy Manager pilot still has not occurred (`policy_reviews=0`, `policy_applies=0`). Execute only os1 Limits `max_timeout_seconds 120 -> 119` through Review -> Apply in the real owner browser session. Do not fabricate JWT/cookie/proxy headers or bypass Origin/subject/CSRF. After genuine Apply: verify root attestation + hot publication -> fresh-review rollback to 120 -> deliberately migrate remaining restrictive production configs -> complete browser/Operations matrix -> then Task 9 SentinelX-OFF.

## 2026-09-24 CTO continuation — ab7d949 exact fleet acceptance; browser pilot remains the only human gate

- Canonical branch/source is now `ab7d9491b2eb159af05b8a9c84090d2ab1252bc7` (`fix(files): delegate policy-scoped reads safely`). It follows `a1d8a6f...`; all earlier release candidates are superseded for current acceptance.
- Fresh clean-clone exact-source gate: Python 3.12 `983/983 PASS`; Python 3.13 `983/983 PASS`. Known Starlette/httpx + AnyIO deprecation warnings only.
- Exact deterministic RC `/opt/bs-sandbox/sentinel-bs-ab7d9491b2eb-linux-x86_64.tar.gz`: size `49,505,911` bytes; SHA-256 `2143dc5a664f45427442e98cd5d246669ad1869e8584683ba25277e26a9071e3`; manifest schema v1, exact release id, `4775` files. One clean exact-source rebuild in `/tmp` produced the identical SHA and `cmp` byte-for-byte PASS. Fresh final-archive package gate: source manifest verify PASS, bundled bytecode 0, offline Hub install PASS, installed manifest PASS with only runtime-created `venv` excluded from strict manifest verification, Hub/Agent CLI smoke PASS, Policy Manager default OFF PASS.
- Live alignment is complete on exact `ab7d949...`: CT103 Hub + Proxmox + os1 + os2 + Franek all report/run this release. Hub `sentinel-bs-hub` active, `NRestarts=0`, local `/healthz=200`, Policy Manager remains ENABLED. Hub DB: 4/4 hosts online on exact release, nonfinal jobs=0, policy applies=0. Strict installed break-glass check PASS on Hub and all four Agent hosts.
- The temporary mixed-release state observed during concurrent rollout is resolved; do not redeploy older `20fac85`/`a1d8`/`bb92107` artifacts. Current rollout actions must always re-read live release before mutation because another CTO loop may be active.
- Policy Manager owner bootstrap remains intact after upgrades: exact public origin `https://hub.blackserv.eu`, canonical owner-subject/CSRF/signing material present with previously verified secure ownership/modes. Owner subject value is intentionally not stored in docs.
- Policy pilot still has NOT occurred: `policy_reviews=0`, `policy_applies=0`. Prepared os1 change remains `max_timeout_seconds 120 -> 119`, one semantic diff, `risk=no_expansion`; previous verified base digest `387b1eb88e48b2e45a2a53f4035f86d41631c78dda076ed92c67fefb1eec036d`, desired `b5deed51ace2d54854e48245adb0c7e98d528e2a943781a56c2da255022eacff` until re-reviewed in the real browser.
- **CURRENT REAL_BLOCKER / HUMAN-AUTH GATE:** execute the os1 `120 -> 119` Review -> Apply through a genuinely Cloudflare-Access-authenticated owner browser session. Do not fabricate JWT/cookie/proxy headers and do not bypass Origin/subject/CSRF checks. After genuine Apply: verify root attestation + hot publication -> fresh-review rollback to 120 -> deliberately migrate remaining restrictive production configs -> finish Task 8 browser/Operations matrix -> only then Task 9 SentinelX-OFF.

## 2026-09-24 CTO continuation — lifecycle archive symlink P1 fixed; a1d8 fleet aligned

- Live rollout discovery exposed a current P1 in the lifecycle updater: deterministic release archives intentionally contain safe relative symlinks from the bundled Python runtime (1048 in the current RC), while `_extract_verified_layout()` rejected every symlink as `archive_layout_invalid`. This made the hardened lifecycle-update path unable to consume Sentinel_BS own deterministic release format. The failure reproduced on os2 before any release mutation; os2 remained on the old release and healthy.
- TDD RED/GREEN now allows only relative symlink members whose normalized lexical target remains under the exact top-level release root. Absolute/escaping symlinks, hardlinks, devices and FIFOs remain fail-closed; `tarfile` data filtering remains a second extraction boundary. Real-RC dry extraction passes with all 1048 runtime symlinks preserved.
- Exact pushed source fix: `a1d8a6f57651619377989bfb6537b31dda560e6d` (`fix(lifecycle): allow safe release symlinks`). Verification was isolated from unrelated dirty worktree experiments using a clean clone of exact prior HEAD plus only the 2-file lifecycle patch: affected `289/289 PASS` on Python 3.12 and 3.13; full `980/980 PASS` on Python 3.12 and 3.13; pip check x2, external-cache compileall x2, systemd verify and `git diff --check` PASS.
- New deterministic clean-clone A/B RC: `/opt/bs-sandbox/sentinel-bs-a1d8a6f57651-linux-x86_64.tar.gz`; byte-identical PASS; size `49,505,933` bytes; SHA-256 `790b953ecd9f13bd3f873609c82058e3e031702ca670f4b5c8e3955f6487005a`; manifest SHA-256 `299083a3bed76f3b9b552ecb9bbc3ff6a875be4100d08e4d946d32d67f0f3e11`; 4775 manifest files; 1048 safe runtime symlinks; bytecode 0. Final archive passed fixed lifecycle safe extraction, offline Hub install, installed-manifest verify, Hub/Agent CLI smoke and PM default OFF package gate. `20fac85` and earlier RCs are superseded for further rollout.
- Controlled production alignment completed using exact-hash staged artifacts and the committed fixed extractor, without widening live Agent policy. os1 -> os2 -> Franek -> Proxmox Agents and finally CT103 Hub now all run exact `a1d8a6f...`. Each Agent is active with privileged socket active, `NRestarts=0`, `ProtectHome=read-only`, strict break-glass check PASS. Hub is active, `NRestarts=0`, strict break-glass PASS and local `/healthz=200`. Hub DB reports 4/4 online with fresh telemetry on exact `a1d8a6f...`, service health active, nonfinal jobs=0.
- PM security survived Hub upgrade unchanged in semantics: Policy Manager remains ENABLED, public origin remains `https://hub.blackserv.eu`, owner-subjects/CSRF/signing files retain root:`sentinel-bs-hub` mode 0640. No owner subject value is stored in project docs. Policy reviews=0 and applies=0 after rollout, so the prepared browser pilot has NOT yet occurred.
- Fresh pre-Hub-upgrade backup: `/var/backups/sentinel-bs-pre-a1d8-20260924T002133Z`; SQLite integrity `ok`. Transfer/staging files were removed after successful fleet acceptance. Current headroom after cleanup: Proxmox ~2.3 GiB free, os1 ~1.2 GiB, CT103 ~966 MiB, os2/franek ample. Installed current + verified rollback releases were not removed.
- **CURRENT HUMAN-AUTH GATE:** through a genuinely Cloudflare-Access-authenticated owner browser session, execute only the prepared os1 Limits change `max_timeout_seconds 120 -> 119` via Review -> Apply. Expected base digest `387b1eb88e48b2e45a2a53f4035f86d41631c78dda076ed92c67fefb1eec036d`; desired digest `b5deed51ace2d54854e48245adb0c7e98d528e2a943781a56c2da255022eacff`; risk `no_expansion`, one semantic diff. Do not fabricate Cloudflare/JWT/proxy headers. After browser Apply: root-attestation/hot-publication verification -> fresh-review rollback to 120 -> remaining restrictive config migrations -> finish Task 8 -> only then Task 9 SentinelX-OFF.
- Worktree safety: unrelated tracked dirty experiment remains in `agent/sentinel_bs_agent/executor.py`, `tests/test_executor.py`, `tests/test_privileged_helper.py`; it was excluded from `a1d8` source verification/build/rollout and MUST NOT be staged with release/docs commits. Recovery `.bak.*` and `.sentinel-edit-backups/` remain untouched.

## 2026-09-23 CTO continuation — PM enabled + live Operations read gate

- Verified Cloudflare Access owner subject was supplied by the owner and provisioned through the supported installer path. The subject value is intentionally not copied into HANDOFF/Asana. Immediate pre-enable backup: `/var/backups/hub.env.pre-pm-enable-20260923T230346Z`.
- Supported first enable completed on CT103: Policy Manager mode `enabled`, public origin `https://hub.blackserv.eu`, canonical owner-subjects file + random CSRF + existing signing seed all root-owned/group `sentinel-bs-hub`, mode `0640`; owner JSON 66 bytes, CSRF/signing 32 bytes. Hub active, `NRestarts=0`, local `/healthz=200`.
- Post-enable guard PASS: all four Agents remain `online` with fresh heartbeats, nonfinal jobs=0, policy applies=0, no fresh Hub warnings. No policy/config mutation has yet been applied.
- Live trusted-internal MCP/Operations read acceptance was exercised through the real `MCPToolService -> JobBroker -> Agent -> audit` path. Fresh read-only `host_service(action=is-active, service=sentinel-agent)` completed `success` with `stdout=active` on Franek, Proxmox, os1 and os2, each with unique job/correlation IDs. This closes the 4-host harmless Operations read + job/correlation/audit gate without browser-owner mutation.
- A separate `/etc/hostname` read was intentionally not treated as the common 4-host gate because Proxmox correctly returned `policy_denied` for that path while the other three succeeded; policy was not broadened.
- Current pilot remains os1 `max_timeout_seconds 120 -> 119`, risk `no_expansion`, base digest `387b1eb88e48b2e45a2a53f4035f86d41631c78dda076ed92c67fefb1eec036d`, desired digest `b5deed51ace2d54854e48245adb0c7e98d528e2a943781a56c2da255022eacff`; restore `119 -> 120` is `expands_access` and returns exact base digest.
- **CURRENT HUMAN-AUTH GATE:** the remaining pilot mutation must be executed through an actually authenticated Cloudflare Access owner browser/session so Origin + subject + CSRF are genuinely exercised. Do not fabricate proxy/JWT headers and do not bypass the reviewed mutation routes. After browser apply: verify root attestation/hot publication -> fresh-review rollback -> remaining restrictive config migrations -> complete daily matrix/Operations UI -> Task 9 SentinelX-OFF.

## 2026-09-23 CTO continuation — current-head MCP daily read + break-glass PASS

- Owner-gated PM mutation remains open, but non-owner Task-8 work continued. Real local trusted MCP acceptance ran through the live CT103 Hub (`/mcp`) -> broker -> all four exact-current Agents -> privileged helper using only read-only `host_service(service=sentinel-agent, action=is-active)` plus `job_get` and `audit_recent`. MCP discovery returned exactly the expected 10 tools. All four hosts (`franek`, `os1`, `os2`, `proxmox`) returned terminal `success`, exit code 0, stdout `active`; each job had a durable `service/success` audit row and a non-empty unique correlation ID. This closes the current-head **Harmless Operations read on every host** gate via the real product path, not SentinelX.
- Live job/correlation evidence from that run: franek job `57af8486-ced0-4d3e-ae9a-6bd22cb6c194`, correlation `91bb30cb-932e-49bc-a847-2d94a6f636b9`; os1 job `081cfdbd-7dd5-40e5-855f-778d515375ce`, correlation `bd062470-b145-419c-89e9-45053dd38b90`; os2 job `593e73b8-8624-4b8b-8fcb-45a8b09aec0e`, correlation `bcd0c407-e08e-4edf-bfb1-9a52ebee8181`; proxmox job `dea7da24-6ea8-4dfb-8b8f-fba545fdb6b0`, correlation `aab56ee3-c3ce-4441-8929-e0eafd54a356`.
- The first live MCP test client was mistakenly executed with `/opt/sentinel-bs/current/venv/bin/python`. That interpreter uses the bundled runtime and generated non-manifest stdlib bytecode inside the immutable CT103 release. Standalone break-glass correctly caught this as `current release verification failed`. Direct verifier then proved every manifest-listed file hash/size/mode was intact and the first/only class of failure was an unlisted `runtime/lib/python3.12/__pycache__` extra. A path inventory was saved as `/var/backups/sentinel-bs-pycache-cleanup-20260923T224850Z.txt`; exactly 20 non-venv `__pycache__` directories were removed, with no manifest file deleted or modified. Post-cleanup direct manifest verify PASS, standalone Hub break-glass `check/status` PASS, `/healthz` PASS and 4/4 hosts remained online. Future live validation clients must not execute from the immutable release interpreter; use an external/system client with bytecode disabled.
- Independent installed break-glass acceptance is now GREEN on the actual cutover release everywhere: CT103 Hub `status/check` PASS exact `bb92107...`; Proxmox + VM100/os1 + VM101/os2 + VM102/Franek Agent `status/check` PASS exact `bb92107...`; Agent service + privileged socket are active. Verified pre-cutover backups already exist. This closes the matrix **Independent break-glass** gate for the current live release while SentinelX remains ON.
- Remaining owner-independent gaps are now mainly browser/Work UI evidence; live mutation gates cannot be executed legitimately because mutating Operations and Policy Manager both require the verified owner allowlist. Do not synthesize/fake Cloudflare identity headers or bypass Access. Current human gate remains the real Cloudflare Access owner `user_uuid/sub`.

## 2026-09-23 CTO continuation — PM disabled-mode prereqs/pilot ready

- Supported live step completed with Policy Manager still OFF: `configure-hub --policy-manager-mode off --panel-public-origin https://hub.blackserv.eu`. Immediate pre-change backup: `/var/backups/hub.env.pre-origin-20260923T222945Z`. Post-restart guard PASS: Hub active, `NRestarts=0`, local `/healthz=200`, 4/4 Agents online on exact `bb92107...`, nonfinal jobs=0, policy applies=0, no fresh Hub warnings.
- Live PM disabled-mode route introspection from the exact installed release/environment: policy GET routes = 2 (`/policy`, `/policy/{host_id}/{domain}`); policy POST mutation routes = 0. This proves the current `PM=off` state remains read-only/fail-closed after provisioning the public origin.
- Current PM prerequisites now: exact public origin READY, signing seed READY; owner-subjects file MISSING and CSRF file MISSING by design. Supported installer creates canonical owner subjects + random CSRF only on explicit first `--policy-manager-mode enabled`; do not manually bypass this path.
- Fresh current-source pilot calculation from the real os1 live config using exact current models: `max_timeout_seconds 120 -> 119` gives base digest `387b1eb88e48b2e45a2a53f4035f86d41631c78dda076ed92c67fefb1eec036d`, desired digest `b5deed51ace2d54854e48245adb0c7e98d528e2a943781a56c2da255022eacff`, risk `no_expansion`, semantic diff count 1. Fresh restore `119 -> 120` returns digest `387b1eb88e48b2e45a2a53f4035f86d41631c78dda076ed92c67fefb1eec036d`, risk `expands_access`, semantic diff count 1. Historical pilot digests are superseded.
- Exact first-enable command shape is fixed and waiting only for the verified Cloudflare Access owner subject: `python3 /opt/sentinel-bs/current/install.py configure-hub --policy-manager-mode enabled --panel-public-origin https://hub.blackserv.eu --panel-owner-subject <VERIFIED_USER_UUID_SUB>`. Run only after the owner supplies the real `user_uuid/sub`; never paste JWT/cookie/CF_Authorization and never invent/derive the subject from hidden auth material.
- **REAL_BLOCKER remains human authorization input only:** verified Cloudflare Access owner `user_uuid/sub`. Everything before the owner-authenticated PM enable + os1 `120 -> 119` apply/attestation/fresh-review rollback drill is prepared and verified.

## 2026-09-23 CTO continuation — bb92107 live runtime rollout discovered + owner-gated config migration

- Permanent CTO rule from owner: **Codex availability/review can never stop project work.** Use Codex when available, but continue autonomous audit/TDD/tests/docs/rollout preparation without it. A missing Codex response is not a project-wide blocker.
- Exact branch/docs HEAD before this checkpoint: `d548b22859135c25c7fed7d5a6ee5af6bd81e0ab`; exact release source remains `bb92107d9e6ef58a92a313254f59751a368bcdaf`; deterministic RC remains `/opt/bs-sandbox/sentinel-bs-bb92107d9e6e-linux-x86_64.tar.gz`, SHA-256 `b749afacacf2e393edcc92fac4425ec89e93cdafdd8b8587b2ca1156a58f34be`. No source change was made in this continuation.
- Fresh self-review of the privileged-exec/systemd-PATH/helper/installer-cutover boundary found no new reproducible BLOCKER/IMPORTANT. Critical focused release-security gate rerun read-only as root because `tools/sentinel_bs_breakglass.py` is intentionally root-only: `134/134 PASS` on Python 3.12 and `134/134 PASS` on Python 3.13. PATH dirs `/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin` are root-owned 0755; live `pct/qm/pvesh/pvesm` resolve to root-owned binaries.
- Fresh pre-cutover backups were created and independently verified at timestamp `20260923T192406Z`: CT103 `/var/backups/sentinel-bs-m7-precutover-20260923T192406Z` (`etc-sentinel-bs.tgz` SHA-256 `e9dc718892f8af9fe87fda2db8c6a6544d681f29107e40178e8fe47fc7e45bcd`, SQLite backup SHA-256 `d955adec2b58d1c9f4b139a40f0f391f9ca8fea9b655ce06c8f4bedb5d028c4d`, SQLite integrity `ok`), CT104 Nginx backup SHA-256 `83ac0ebfc06e2d7130cb1eaed83429b5ebbe5f04e9482398750b4160af84dfbc`, and verified local `/etc/sentinel-bs` backups on Proxmox + VM100/os1 + VM101/os2 + VM102/Franek. All verified backup artifacts are root-owned mode 0600.
- During the subsequent **dry-run only** release-reference inventory, production was found already changed by a concurrent/overlapping process: CT103 Hub, Proxmox, os1, os2 and Franek all already had `current -> releases/bb92107d9e6ef58a92a313254f59751a368bcdaf`. This interactive continuation did **not** perform that deploy or delete releases before discovering it. Current-link mtimes show staggered rollout around 19:37-20:03 UTC. Do not redeploy blindly; always re-read live state first.
- Fresh current-head acceptance after detecting that concurrent rollout: CT103 Hub active, `NRestarts=0`, local `/healthz=200`, Policy Manager `off`; all four Agents active with privileged sockets active and `NRestarts=0`; Hub DB reports `4/4 online`, fresh heartbeats, `nonfinal_jobs=0`, `policy_applies=0`. Every host telemetry record reports exact release `bb92107...`, bounded CPU/memory/storage metadata, config digest, and `sentinel-agent=active`. Headroom after the already-performed cleanup/rollout: os1 ~1.7 GiB free / 80%, Proxmox ~764 MiB free / 96%; os2/franek have ample headroom; CT103 ~1.5 GiB free / 81%.
- Verified rollback targets remain clean and present: CT103 + os1 `156d77eb7458cc9296dcc5f658ba15f5323dbdcc`; Proxmox/os2/Franek `e387456d4760f9b5d7a16d7c205771dfc1db358b`. CT103 current `e151...` historical runtime had 73 pre-existing `__pycache__` files before the concurrent rollout; rollback target verification itself is clean.
- Binary rollout deliberately preserved persistent configs. Live config hashes therefore remain old (`proxmox 23779e...`, `os1 6da523...`, `os2 84a871...`, `franek 3f9a814...`) and do not equal current source profiles. Semantic diff for every host is restrictive: remove `python3`, set `script_run: true -> false`, add read-only `is-enabled` service check, add playbook/security metadata; limits and file-path authority do not expand. Do **not** overwrite config directly or bypass the reviewed Policy Manager path.
- Current Policy Manager prerequisites on CT103: `SENTINEL_BS_POLICY_MANAGER_MODE=off`, panel auth `cloudflare-access`, `panel_public_origin` unset, `panel-owner-subjects.json` missing, `panel-csrf.secret` missing, existing `policy-signing.seed` mode 0640 root:sentinel-bs-hub size 32. The next live config-migration/drill requires the real verified Cloudflare Access owner `user_uuid/sub`; no JWT/cookie/token should ever be pasted into chat and no owner-auth bypass is allowed.
- Fresh Codex review requested for exact `d548b228...` still had no returned Codex submission at this checkpoint. Work continued by owner rule; no duplicate request was sent.
- **CURRENT / REAL_BLOCKER:** runtime rollout + telemetry are live on exact `bb92107...`; remaining controlled acceptance is owner-authenticated Policy Manager config migration + fresh-review rollback drill, then complete daily matrix/Operations UI and only afterward Task 9 SentinelX-OFF. The only external input required now is the verified Cloudflare Access owner `user_uuid/sub`.

## 2026-09-23 CTO continuation — privileged executable-path fence + bb92107 deterministic RC

- Fresh independent Codex review of exact docs HEAD `df95a878b09f5035ffba4426642dbfc2590ccb11` found one new current P1 in the root privileged-exec boundary: `LocalPolicy.resolve_exec_rule()` authorized by `Path(argv[0]).name`, while `OperationExecutor._exec()` executed the original caller-supplied `argv[0]`. Because the privileged helper intentionally uses `ProtectHome=no` for policy-authorized home file operations, a direct/compromised helper client could submit e.g. `/home/debian/pct list`; it matched the privileged `pct` rule and could execute a user-planted binary as root.
- TDD RED reproduced the exact basename/path bypass on Python 3.12 and 3.13 (`DID NOT RAISE`). GREEN keeps the existing non-privileged absolute-path compatibility but requires every matched `privileged: true` command to use exactly the configured basename as `argv[0]`; `/home/debian/pct` and `./pct` now fail with `PolicyDenied("privileged command path denied")`, while bare `pct` remains valid and resolves through the root/systemd trusted PATH. The same policy check runs in the Agent before delegation and again inside the root helper after reloading the root-owned policy.
- Exact pushed source fix: `bb92107d9e6ef58a92a313254f59751a368bcdaf` (`fix(privileged): reject caller executable paths`). Verification on the exact stable tree: focused regression `1/1 PASS` x2; focused privileged/policy/profile stack `36/36 PASS` x2; affected executor/helper/runtime/MCP/panel stack `154/154 PASS` x2; full source `978/978 PASS` on Python 3.12 and `978/978 PASS` on Python 3.13; `pip check` x2, forced external-cache `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecation warnings and unrelated Veeam `/var/run` warning remain.
- New clean-clone deterministic A/B RC: `/opt/bs-sandbox/sentinel-bs-bb92107d9e6e-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,505,776` bytes; SHA-256 `b749afacacf2e393edcc92fac4425ec89e93cdafdd8b8587b2ca1156a58f34be`; manifest SHA-256 `95970bca22fcf5f646d050cca794e07374e3cedd14e802af2ff84535145ae1d4`; `4,775` entries; bundled bytecode `0`; fresh extraction of the final archive passed exact manifest verify, offline Hub install, installed-manifest verify allowing only runtime `venv`, Hub + Agent CLI smoke, and Policy Manager default OFF.
- RC `435d4b0...` and every earlier artifact are SUPERSEDED and MUST NOT be deployed. Production remains unchanged on old releases; Policy Manager OFF; SentinelX ON. No production backup, cleanup, deploy, restart, release deletion, or PM enablement occurred. Latest build-host root headroom after storing this RC is about `471 MiB` free / `98%`; do not build another RC unless source changes.
- `RELEASE_READY=NOT_VERIFIED`. Reply to and resolve the exact `df95a878...` P1 with the evidence above, then request exactly ONE fresh whole-branch independent review against the resulting exact docs HEAD. Only a clean current-head review with no new BLOCKER/IMPORTANT opens backup -> verified cleanup -> Hub-private-first rollout.

## 2026-09-23 CTO continuation — terminal-intent insert durability + 435d4b0 deterministic RC

- Fresh independent Codex review of exact docs HEAD `586702e4496fe9bcf24d9fbad315504cf87e5039` found one new current P1 in `hub/sentinel_bs_hub/broker.py`: `_persist_terminal_intent()` ran outside the guarded retry path, so a transient SQLite/OSError after receipt of `JOB_RESULT` could escape the WebSocket handler and drop the only Hub-side copy of that terminal payload. For lifecycle jobs, disconnect finalization could then replace a successful result with synthetic unknown; ordinary jobs could remain stranded until restart.
- TDD RED reproduced the exact exception on Python 3.12 and 3.13. GREEN moves the initial intent insert inside the same guarded path and makes the terminal retry re-persist the exact captured first result before applying terminal transition+audit. `INSERT OR IGNORE` preserves first-terminal-result-wins and the existing per-job retry task remains the disconnect fence. Self-audit found a second shutdown race: graceful shutdown immediately after the failed first insert could cancel the retry before any durable handoff and restart as `hub_restart_outcome_unknown`. A second RED reproduced that on both runtimes. `cancel_terminal_retries()` now cancels lifecycle ONLINE-restore retries immediately but does not cancel a terminal-result retry until it has either completed or its `job_terminal_intents` row is durably present. A strengthened regression survives three consecutive transient intent-insert failures during immediate shutdown.
- Exact pushed source fix: `435d4b0c2f515d2cb460374696e806836242a67c` (`fix(results): retain terminal intent retries`). Verification on the exact stable tree: focused terminal/disconnect/shutdown invariants `6/6 PASS` on Python 3.12 and 3.13; full JobBroker `38/38 PASS` x2; affected JobBroker/authenticated-WebSocket/lifecycle/MCP/panel/storage gate `137/137 PASS` x2; full source `977/977 PASS` on Python 3.12 and `977/977 PASS` on Python 3.13; `pip check` x2, forced external-cache `compileall` x2 as root for the intentionally root-only break-glass tool, `systemd-analyze verify`, and `git diff --check` PASS. Only the known Starlette/httpx + AnyIO deprecations and unrelated Veeam `/var/run` warning remain.
- New clean-clone deterministic A/B RC: `/opt/bs-sandbox/sentinel-bs-435d4b0c2f51-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,505,807` bytes; SHA-256 `27d4dd4518c44c87d40ee18796b4b0a7fc59a31c629d321efcc7a9c2fd20e78c`; manifest SHA-256 `1a5bb79939d0dbc173fd924737e44c8cd8be2a7e0d57063a3a913a2b8f9476b2`; `4,775` entries; bundled bytecode `0`. Fresh extraction of the final archive passed exact manifest verify, offline Hub install, installed-manifest verify allowing only runtime `venv`, Hub + Agent CLI smoke, and Policy Manager default OFF. A temporary `out-a` directory was contaminated only after build by a local `--help` command creating `__pycache__`; that workspace was discarded from package evidence and the immutable final archive retained its exact A/B hash and passed the fresh-extraction gate.
- RC `c465527...` and every earlier artifact are SUPERSEDED and MUST NOT be deployed. Production remains unchanged on the old releases; Policy Manager OFF; SentinelX ON. No production backup, cleanup, deploy, restart, release deletion, or PM enablement occurred. Build-host root headroom after storing this RC is about `533 MiB` free / `98%`; do not build another RC unless source changes.
- `RELEASE_READY=NOT_VERIFIED`. Reply to and resolve the exact `586702e...` P1 with the evidence above, then request exactly ONE fresh whole-branch independent review against the resulting exact docs HEAD. Only a clean current-head review with no new BLOCKER/IMPORTANT opens the documented backup -> verified cleanup -> Hub-private-first rollout.

## 2026-09-23 CTO continuation — final lifecycle/release hardening + c465527 deterministic RC

- Fresh independent review of exact docs HEAD `1da1d23a57695e432944b9f814eb217be8053396` found two current P1s: transient storage failure while restoring ONLINE after a definitive lifecycle failure could leave a connected host stuck `RECONNECTING`; and a terminal result waiting only in an in-memory retry task could be lost on Hub shutdown, allowing generic restart recovery to replace the first terminal result with `unknown`. The same release-hardening slice also closes three still-current prior review findings: Agent upgrade now holds `.policy-control.lock` through validation/cutover; ambiguous lifecycle failures remain reconnect-fenced instead of restoring ONLINE; privileged copy strips setuid/setgid/special permission bits when owner preservation is not requested.
- TDD/self-audit found and fixed an additional race before commit: a stale ONLINE-restore retry from an older failed lifecycle job could wake after a newer lifecycle job had reserved `RECONNECTING` and incorrectly clear that newer reservation. `SQLiteStorage.restore_host_online_after_lifecycle_failure()` now performs the restore atomically only when no other nonfinal lifecycle job owns the host. The dedicated regression reproduced `BEFORE=reconnecting -> AFTER=online` before the fence and is GREEN after it.
- Terminal result durability is now DB-backed: terminal intent is persisted before the terminal transition/audit; startup recovers terminal intents before generic nonfinal-job recovery, so shutdown/cancelled retry tasks do not discard the first accepted terminal result. Definitive lifecycle ONLINE restoration has bounded asynchronous retry on transient persistence failure; ambiguous/unknown failure classes remain fail-closed in `RECONNECTING`.
- Exact pushed source: `c46552719a821bba3eada300e1aa9653ec61c4e6` (`fix(release): harden lifecycle and upgrade durability`). Fresh stable-tree verification after the final edit: affected storage/broker/executor/installer suite `227/227 PASS` on Python 3.12 and Python 3.13; full source `975/975 PASS` on Python 3.12 and `975/975 PASS` on Python 3.13; `pip check` x2, forced external-cache `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecation warnings and unrelated Veeam `/var/run` warning remain.
- New clean-clone deterministic A/B RC: `/opt/bs-sandbox/sentinel-bs-c46552719a82-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,505,575` bytes; SHA-256 `8466b72e7694cf324cdba018b263d9d4be669a53311f2180ab5c7b986f2cc43a`; manifest SHA-256 `c1b7e9e8d4eadc6295216db8345012724777b6b94291fbddf5bd96f6c26b3f33`; `4,775` entries; bundled bytecode `0`; fresh manifest verify PASS; offline Hub install PASS; installed-manifest PASS allowing only runtime `venv`; packaged Hub + Agent CLI smoke PASS; Policy Manager default OFF PASS. RC `05b4717...` and every earlier artifact are SUPERSEDED and MUST NOT be deployed.
- Production remains unchanged on old releases; Policy Manager OFF; SentinelX ON. Fleet rollback strict-verify is GREEN: CT103/os1 `156d77eb7458cc9296dcc5f658ba15f5323dbdcc`; Proxmox/os2/Franek `e387456d4760f9b5d7a16d7c205771dfc1db358b`. Latest headroom remains constrained on os1 (~456 MiB / 95%) and Proxmox (~612 MiB / 97% after this RC). No production backup, release cleanup, deploy, restart or PM enablement occurred.
- `RELEASE_READY=NOT_VERIFIED`. After this docs checkpoint is committed/pushed, close the five reproduced review threads with exact evidence and request exactly ONE fresh whole-branch review against the resulting exact HEAD. Only a clean current-head review with no new BLOCKER/IMPORTANT opens backup -> verified cleanup -> Hub-private-first rollout.

## 2026-09-23 CTO continuation — lifecycle reservation-failure durability + 05b4717 deterministic RC

- While the independent whole-branch review for stale docs HEAD `95df3225faccc5611420854686949b807f41cf38` was pending, read-only fault-injection self-audit found a further current Hub lifecycle durability hole. If reserving a host as `RECONNECTING` failed with a transient SQLite/storage error after the lifecycle job row had already been created, `JobBroker.submit()` leaked the raw storage exception, left the lifecycle job durably `QUEUED`, kept the host `ONLINE`, and sent no dispatch. That could strand/reuse the queued lifecycle idempotency record while bypassing the controlled dispatch-failure/audit path. The `95df322...` review is therefore stale for release-gate purposes regardless of its eventual result.
- TDD RED reproduced the exact fault (`OperationalError`, one durable `QUEUED` lifecycle job, host still `ONLINE`, zero messages sent). GREEN keeps one failure mechanism: the existing dispatch-failure terminal path was factored into `_finalize_dispatch_failure()`. Both reservation failure and actual session-send failure now use the same atomic `FAILED + audit` transition, including the existing terminal-retry fallback on transient persistence failure, and return controlled `JobDispatchError("dispatch_failed")`. Existing lifecycle reconnect semantics remain unchanged: explicit `FAILED` can restore `ONLINE` only with the same live session; `SUCCESS`/`TIMED_OUT` remain reconnect-fenced.
- Exact pushed source fix: `05b47173f775440b121796da806b5f5dbd84df13` (`fix(lifecycle): finalize reservation failures`). Fresh stable-tree verification after the final source edit: focused reservation/dispatch regressions `2/2 PASS` on Python 3.12 and Python 3.13; full JobBroker `28/28 PASS` on both; full source `963/963 PASS` on Python 3.12 and `963/963 PASS` on Python 3.13; `pip check` x2, forced external-cache `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam `/var/run` warning remain.
- New deterministic clean-clone A/B RC for exact source `05b4717...`: `/opt/bs-sandbox/sentinel-bs-05b47173f775-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,504,244` bytes; SHA-256 `d5e116c81ff93844c6feb732e7df2f9a740261071d4f0c45f72e73816631df99`; manifest SHA-256 `01847481cf96c31b13e1fedb5a47bcb9280b7fc731846f0b67024a937b7d6015`; `4,775` manifest entries; bundled bytecode `0`; offline Hub install PASS; installed-manifest PASS allowing only runtime-created `venv`; packaged Hub + Agent CLI smoke PASS; Policy Manager default OFF PASS.
- RC `1910af1...` and every earlier artifact are SUPERSEDED and MUST NOT be deployed. Build host remains critically constrained at roughly `658 MiB` free / `97%`; do not build another RC unless source changes. Fresh rollout guard remains production-safe/read-only: CT103 Hub active with local `/healthz=200`, Policy Manager OFF, active jobs `0`, ~2.0 GiB free; os1 current `e1513975...` with ~456 MiB free and verified rollback `156d77eb7458cc9296dcc5f658ba15f5323dbdcc`; Proxmox current `54f6ae02...` with verified rollback `e387456d4760f9b5d7a16d7c205771dfc1db358b`; os2/Franek remain on `54f6ae02...`; CT104 nginx/UFW active. No backup, cleanup, deploy, restart, release deletion, or PM enablement occurred.
- `RELEASE_READY=NOT_VERIFIED`. After this docs checkpoint is committed/pushed, request exactly one fresh whole-branch independent review against the new exact feature HEAD. Only a clean current-head review with no new BLOCKER/IMPORTANT may open the documented backup -> verified cleanup -> Hub-private-first rollout sequence. Codex remains a release gate only, never a project-wide STOP.

## 2026-09-22 CTO continuation — Hub lifecycle dispatch admission fence + 1910af1 deterministic RC

- Fresh verification around exact docs HEAD `037d9b214ab86e92afab4a24893f12da11b8e957` exposed a race at the Hub/Agent lifecycle boundary. The Agent-side exclusive FIFO admission from `590a636...` prevented concurrent execution once the lifecycle job reached the Agent, but the Hub could still accept and dispatch a later ordinary job while the lifecycle `sessions.send()` itself was blocked/in flight because the host remained `ONLINE` until reconnect handling. A moving-tree full-suite run initially made this look Python-version-specific; that run was discarded as invalid evidence after proving the worktree changed between the 3.12 and 3.13 suites. Focused reproduction then confirmed the actual Hub admission gap.
- The completed TDD fix reserves the host as `RECONNECTING` immediately before lifecycle dispatch. Later submissions fail fast with retryable `host_reconnecting`. Explicit lifecycle `FAILED` restores `ONLINE` only when the same host session is still connected; dispatch failure with an intact session follows the same recovery. Successful lifecycle remains `RECONNECTING` until the replacement Agent session reconnects, and `TIMED_OUT` remains fail-closed as `RECONNECTING` because the remote lifecycle outcome is unknown. New regressions cover queued-dispatch exclusion, explicit failure recovery, successful reconnect fencing, dispatch-failure recovery, and timed-out fail-closed behavior.
- Exact pushed source fix: `1910af16903e46ca3d257d6e8174c9aed4b85788` (`fix(lifecycle): fence hub dispatch admission`). Fresh stable-tree verification after the final source edit: JobBroker `27/27 PASS` on Python 3.12 and `27/27 PASS` on Python 3.13; full source `962/962 PASS` on Python 3.12 and `962/962 PASS` on Python 3.13; `pip check` x2, forced external-cache `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam `/var/run` warning remain.
- New deterministic clean-clone A/B RC for exact source `1910af1...`: `/opt/bs-sandbox/sentinel-bs-1910af16903e-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,504,162` bytes; SHA-256 `a95c2d64fc5139cfc6869d149587fb55344a8c538d830c01f4dab15eee63727d`; manifest SHA-256 `06fc9a55d852e6c9fc648beb94320e3353345f84ff92ec61c8345301f19409cf`; `4,775` manifest entries; bundled bytecode `0`; offline Hub install PASS; installed-manifest PASS allowing only runtime-created `venv`; packaged Hub + Agent CLI smoke PASS; Policy Manager default OFF PASS.
- The clean Codex review of exact `037d9b2...` is now stale because source changed to `1910af1...`. RC `590a636...` and every earlier artifact are SUPERSEDED and MUST NOT be deployed. Build host is constrained at about `707 MiB` free / `97%`; do not build another RC unless source changes. Production remains unchanged on old releases; Policy Manager OFF; SentinelX ON. No production backup, cleanup, deploy, restart, release deletion, or PM enablement occurred.
- `RELEASE_READY=NOT_VERIFIED`. After this docs checkpoint is committed/pushed, request exactly one fresh whole-branch independent review against the new exact feature HEAD. Only a clean current-head review with no new BLOCKER/IMPORTANT may open the documented backup -> verified cleanup -> Hub-private-first rollout sequence.

## 2026-09-22 CTO continuation — exclusive lifecycle admission + 590a636 deterministic RC

- A later stale Codex review exposed one still-current Agent lifecycle P1 in `agent/sentinel_bs_agent/job_runner.py`: when `max_parallel_jobs > 1`, a successful `lifecycle_update` could complete and immediately invoke the restart callback while another ordinary Agent job was still active. The default callback replaces the Agent process with `execv`, so the concurrent task/subprocess could survive or lose supervision while its Hub record remained non-final.
- TDD RED reproduced the exact condition with `max_parallel=2`: a blocked ordinary job remained active and the lifecycle restart callback observed `active_regular=1`. GREEN makes lifecycle updates exclusive at the existing resizable admission gate. FIFO admission now supports an exclusive waiter: lifecycle waits until all earlier admitted jobs drain, blocks later jobs from starting, runs its ACK/execute/result/restart callback exclusively, then releases admission. Ordinary jobs retain the configured parallel limit. A second regression proves a normal job arriving after a queued lifecycle update cannot leapfrog it; observed ordering is first job -> lifecycle -> restart callback -> later job.
- Exact pushed source fix: `590a636ea1c3d6f96ca292899f14cc7c21f8131e` (`fix(lifecycle): serialize agent restart updates`). Fresh verification: focused lifecycle exclusivity/callback/parallel behavior `5/5 PASS` on Python 3.12 and 3.13; affected Agent jobs/runtime/host-lifecycle/lifecycle-update/panel-lifecycle/JobBroker/authenticated-WebSocket gate `93/93 PASS` on Python 3.12 and `93/93 PASS` on Python 3.13; full source `957/957 PASS` on Python 3.12 and `957/957 PASS` on Python 3.13; `pip check` x2, forced external-cache `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. The first non-root full-suite attempt stopped during collection only because the intentionally root-only `tools/sentinel_bs_breakglass.py` is mode-restricted; the complete suites were then rerun read-only under root and passed. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam `/var/run` warning remain.
- New deterministic clean-clone A/B RC for exact source `590a636...`: `/opt/bs-sandbox/sentinel-bs-590a636ea1c3-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,503,988` bytes; SHA-256 `a4fb81f1f79ff608d08995dd24eea4e9d23faf228710136b40111a5db05fed40`; manifest SHA-256 `9c9a9658d14c001db53907d8fd0245a10d2ac8e89a8ea77d38ae762197feccb3`; `4,775` manifest entries; bundled bytecode `0`; offline Hub install PASS; installed-manifest PASS allowing only runtime-created `venv`; packaged Hub + Agent CLI smoke PASS; Policy Manager default OFF PASS.
- The P1 thread `PRRT_kwDOUYQbj86k9L_F` was replied to with exact fix evidence and resolved. RC `d0b1700...` and every earlier artifact are SUPERSEDED and MUST NOT be deployed. Build host now has about `756 MiB` free / `97%`; do not build another RC unless source changes. Production remains unchanged on old releases; Policy Manager OFF; SentinelX ON. No production backup, cleanup, deploy, restart, release deletion, or PM enablement occurred.
- Fresh review request `5285046110` for docs HEAD `f0d8d4ead68023603286966d19ff0887a843ac09` became stale when `590a636...` changed source. `RELEASE_READY=NOT_VERIFIED`. After this docs checkpoint is committed/pushed, request exactly one fresh whole-branch independent review against the new exact feature HEAD. Only a clean current-head review with no new BLOCKER/IMPORTANT may open backup -> verified cleanup -> Hub-private-first rollout.

## 2026-09-22 CTO continuation — pending lifecycle result vs disconnect fence + d0b1700 deterministic RC

- A stale whole-branch Codex review of exact docs HEAD `626ee71dbadc3843728a81456c2557ee85d83721` exposed one still-current lifecycle ordering P1. If a lifecycle `JOB_RESULT` reached Hub but its atomic terminal transition + audit hit a transient SQLite/audit error, the exact terminal payload was kept in the live retry task. The Agent's normal post-update restart could then trigger disconnect finalization before that retry ran, allowing synthetic `FAILED/agent_disconnected_outcome_unknown` to commit first; the terminal retry subsequently saw an already-final job and discarded the first accepted result.
- TDD RED reproduced the exact no-yield interleaving: first SUCCESS result schedules the terminal retry after simulated audit failure, then synchronous lifecycle disconnect finalization immediately commits synthetic failure. GREEN is intentionally minimal and preserves existing semantics: `fail_lifecycle_jobs_for_disconnect()` skips only exact lifecycle job rows that currently have an active terminal retry task. The already accepted first terminal payload remains authoritative and its retry commits atomically; ordinary lifecycle disconnects without a pending terminal result still become `agent_disconnected_outcome_unknown`, and conflicting duplicate terminal messages remain fenced by the existing first-result rule.
- Exact pushed source fix: `d0b1700c91afb925022885cc58b8966717aaa807` (`fix(lifecycle): preserve pending terminal result`). Fresh verification: focused result/disconnect/duplicate behavior `3/3 PASS` on Python 3.12 and 3.13; affected broker/authenticated-WebSocket/host-lifecycle/lifecycle-update/panel/MCP gate `81/81 PASS` on Python 3.12 and `81/81 PASS` on Python 3.13; full source `955/955 PASS` on Python 3.12 and `955/955 PASS` on Python 3.13; `pip check` x2, forced external-cache `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam `/var/run` warning remain.
- New deterministic clean-clone A/B RC for exact source `d0b1700...`: `/opt/bs-sandbox/sentinel-bs-d0b1700c91af-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,503,784` bytes; SHA-256 `1b83a62319929118585cc421c5479b57deacb5d8f94f0b42c3287190ce07da66`; manifest SHA-256 `a925473ddbf33307ca36f3a628ae6f987258500c89f0bb66dd23459134d00214`; `4,775` manifest entries; bundled bytecode `0`; offline Hub install PASS; installed-manifest PASS allowing only runtime-created `venv`; packaged Hub + Agent CLI smoke PASS; Policy Manager default OFF PASS.
- The exact stale-review P1 thread `PRRT_kwDOUYQbj86k8v-m` was replied to with fix evidence and resolved. RC `d5e3bf0...` and every earlier artifact are SUPERSEDED and MUST NOT be deployed. Build host now has about `805 MiB` free / `96%`; do not build another RC unless source changes. Production remains unchanged on old releases; Policy Manager OFF; SentinelX ON. No production backup, cleanup, deploy, restart, release deletion, or PM enablement occurred.
- The fresh review request `5284954680` for docs HEAD `099a27423e8c7911fd8aa8ffdc0cbc855db4fc7b` became stale when `d0b1700...` changed source. `RELEASE_READY=NOT_VERIFIED`. After this docs checkpoint is committed/pushed, request exactly one fresh whole-branch independent review against the new exact feature HEAD. Only a clean current-head review with no new BLOCKER/IMPORTANT may open backup -> verified cleanup -> Hub-private-first rollout.

## 2026-09-22 CTO continuation — installer process-group timeout fencing + d5e3bf0 deterministic RC

- After closing the stale-review P1 on unselected partial releases in `ecfc5cf...`, autonomous self-audit found and reproduced a follow-on race in the same lifecycle timeout boundary. `subprocess.run(timeout=...)` killed only the `install.py` parent; installer children such as `pip` could survive, keep the inherited process group/pipes alive, and continue writing into the release directory while the outer lifecycle handler performed exact-release cleanup. TDD RED proved this with a real child process that survived the parent timeout and wrote a delayed marker.
- GREEN is deliberately narrow: the Agent lifecycle installer now runs in a new session/process group; timeout sends `SIGKILL` to that exact installer process group and reaps it before the existing manifest-fenced unselected-release cleanup runs. If the requested release is already selected by `current`, cleanup still does not remove it. The first two timeout cleanup tests were updated to mock the new `_run_installer` seam; the new process-group regression remains a real subprocess test.
- Exact pushed source fix: `d5e3bf0da38bbd37d45bf83418b7a27c1348753a` (`fix(lifecycle): terminate timed-out installer tree`). Fresh verification: lifecycle update file `9/9 PASS` on Python 3.12 and 3.13; full source `954/954 PASS` on Python 3.12 and `954/954 PASS` on Python 3.13; `pip check` x2, external-cache forced `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam `/var/run` warning remain.
- New deterministic clean-clone A/B RC for exact source `d5e3bf0...`: `/opt/bs-sandbox/sentinel-bs-d5e3bf0da38b-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,503,807` bytes; SHA-256 `fb7b6881c9b383e99c9526333d118bb88a41fc50e6a06948f6c95198c83b31cb`; manifest SHA-256 `a77b33db6c8c8d20b8c6126ee5fa7e1275b2ed8df638ac2a7c90d48ae8c1b076`; `4,775` manifest entries; bundled bytecode `0`; offline Hub install PASS; installed-manifest PASS allowing only runtime-created `venv`; packaged Hub + Agent CLI smoke PASS; Policy Manager default OFF PASS. The first verifier attempt created `__pycache__` inside a disposable extraction and correctly failed strict manifest verification; canonical tar remained unchanged. A second fresh extraction using `-B/PYTHONDONTWRITEBYTECODE=1` passed.
- RC `ecfc5cf...` and every earlier artifact are SUPERSEDED and MUST NOT be deployed. Build host currently has about `826 MiB` free / `96%`; do not build another RC unless source changes. Production remains unchanged on old releases; Policy Manager OFF; SentinelX ON. No production backup, cleanup, deploy, restart, release deletion, or PM enablement occurred.
- The fresh review request for exact docs HEAD `98e93fee9551973d4e881bc0fc2eb8f17e4ff1cc` became stale when `d5e3bf0...` changed source. `RELEASE_READY=NOT_VERIFIED`. After this docs checkpoint is committed/pushed, request exactly one fresh whole-branch independent review against the new exact feature HEAD. Only a clean current-head review with no new BLOCKER/IMPORTANT may open the documented backup -> verified cleanup -> Hub-private-first rollout sequence.

## 2026-09-22 CTO continuation — installer-timeout partial-release recovery + ecfc5cf deterministic RC

- The Codex whole-branch review of stale docs HEAD `bf5976c822ad70d5fbec82c59ad0b5e7aac794f2` later produced one new current P1/IMPORTANT finding: if the Agent lifecycle installer exceeded its 300s subprocess timeout after `install.py` had promoted `/opt/sentinel-bs/releases/<release_id>` but before `current` cutover, the outer `TimeoutExpired` killed the installer before its internal cleanup handler could run. The unselected release directory remained and exact lifecycle retry then failed with `release already installed`, requiring manual root cleanup.
- TDD RED reproduced the missing timeout-cleanup path. GREEN is fail-closed and narrowly scoped: lifecycle update derives the exact requested 40-SHA from the already verified source manifest; on `TimeoutExpired` it checks whether that release is already selected by `current`; if not, it removes only `/opt/sentinel-bs/releases/<exact-release-id>` when the candidate is a real directory (not a symlink) and its own manifest contains the same exact release ID. If cutover already selected the requested release, no cleanup occurs. The normal installer interface and non-timeout failure behavior remain unchanged.
- Exact pushed source fix: `ecfc5cf75db30f581e0ee39ae15074c311dc3e20` (`fix(lifecycle): clean timed-out partial releases`). Fresh verification: timeout regression `2/2 PASS`; affected lifecycle/installer/helper/executor/job/broker gate `217/217 PASS` on Python 3.12 and `217/217 PASS` on Python 3.13; full source `953/953 PASS` on Python 3.12 and `953/953 PASS` on Python 3.13; `pip check` x2, external-cache `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam `/var/run` warning remain.
- New deterministic clean-clone A/B RC for exact source `ecfc5cf...`: `/opt/bs-sandbox/sentinel-bs-ecfc5cf75db3-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,503,609` bytes; SHA-256 `0c0ac2c1beec4dbca45a82c431cdabc85092c880ccffe75b96706b86ddabce64`; manifest SHA-256 `3a13d506cf1bbc90ba8d601c6170df38ea7c1773fd1ae1e9ee0ec114954c47aa`; `4,775` manifest entries; bundled bytecode `0`; offline Hub install PASS; installed-manifest PASS; packaged Hub + Agent CLI smoke PASS; Policy Manager default OFF PASS.
- RC `be1433f...` and every earlier artifact are SUPERSEDED and MUST NOT be deployed. Build host is constrained at roughly `876 MiB` free / `96%`; do not build another RC unless source changes. Production remains unchanged on old releases; Policy Manager OFF; SentinelX ON. No production backup, cleanup, deploy, restart, release deletion, or PM enablement occurred.
- The earlier fresh review request for exact docs HEAD `626ee71dbadc3843728a81456c2557ee85d83721` became stale as soon as this source fix changed HEAD; do not use any later result from it as release approval. `RELEASE_READY=NOT_VERIFIED`. After this HANDOFF checkpoint is committed/pushed, request exactly one fresh whole-branch independent review against the new exact feature HEAD. Codex remains a release gate only, never a project-wide STOP.

## 2026-09-22 CTO continuation — first-terminal-result fence + be1433f deterministic RC

- While the fresh whole-branch Codex review for exact docs HEAD `bf5976c822ad70d5fbec82c59ad0b5e7aac794f2` was accepted/in queue, autonomous self-audit continued and found a further reproducible race in the terminal-persistence retry path. After the first `JOB_RESULT` had failed atomic persistence and been queued for background retry, a conflicting second `JOB_RESULT` arriving before the retry task ran could persist a different terminal status/payload first. This violated the established idempotent terminal-result behavior where the first accepted terminal outcome must win. The `bf5976c...` review is therefore stale for release-gate purposes even if it later completes.
- TDD RED reproduced the exact race: first `SUCCESS` hit a simulated audit failure and scheduled retry, then an immediate conflicting `FAILED` result committed before the retry and became durable. GREEN is intentionally small: after validating the result and loading the job, `JobBroker.handle_result()` now checks whether that exact job already has an active terminal retry; while it does, further `JOB_RESULT` messages are treated as retransmissions and return the current non-final record without attempting a competing terminal transition. The original exact terminal retry then persists the first result + audit atomically.
- Exact pushed source fix: `be1433f093afa6c2d1098e8eeeeb72435254fe55` (`fix(audit): preserve first terminal result`). Fresh verification: focused terminal retry/first-result gate `5/5 PASS`; affected JobBroker/authenticated-WebSocket/MCP/panel/lifecycle gate `106/106 PASS` on Python 3.12 and `106/106 PASS` on Python 3.13; full source `951/951 PASS` on Python 3.12 and `951/951 PASS` on Python 3.13; `pip check` x2, external-cache `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam `/var/run` warning remain.
- New deterministic clean-clone A/B RC for exact source `be1433f...`: `/opt/bs-sandbox/sentinel-bs-be1433f093af-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,503,307` bytes; SHA-256 `3fdde5b3119996dd42c8c48682351edc6d3924d96f1b64deb7a5f0f27e78834a`; manifest SHA-256 `ccb530cecd86e89d41980ee9f4d5d4882ecebd3bbfe49e3e4306cc7d49bd0bb9`; `4,775` manifest entries; bundled bytecode `0`; offline Hub install PASS; installed-manifest PASS; packaged Hub + Agent CLI smoke PASS; Policy Manager default OFF PASS.
- RC `160f07a...` and every earlier artifact are SUPERSEDED and MUST NOT be deployed. Production remains unchanged on the old releases; Policy Manager OFF; SentinelX ON. Verified rollback/headroom and pre-backup inventories remain current. No production backup, cleanup, deploy, restart, release deletion, or PM enablement has occurred.
- `RELEASE_READY=NOT_VERIFIED`. After this docs checkpoint is pushed, request exactly one fresh whole-branch independent review against the then-current exact feature HEAD. Only a clean review with no new current BLOCKER/IMPORTANT can open the backup -> verified cleanup -> Hub-private-first rollout sequence. Codex remains a release gate only, never a project-wide STOP.

## 2026-09-22 CTO continuation — terminal-retry read hardening + 160f07a deterministic RC

- While the fresh Codex review request for exact docs HEAD `2fc7e59ea46bcf324fb704cce9081880b9324d11` was in queue, autonomous self-audit continued by policy and found two additional reproducible transient-I/O holes in the new JobBroker live-retry path. First, after scheduling terminal persistence retry, `handle_result()` performed a second `store.get()` outside the transient-error guard; a short SQLite read failure could still escape the WebSocket handler after retry scheduling and drop the Agent. Second, `_retry_terminal_transition_with_audit()` performed its preflight `store.get()` outside the retry `try`, so one transient read failure could terminate the background task silently and leave the non-final job stranded until Hub restart. The pending `2fc7e59...` review therefore became stale for release-gate purposes before completion; do not use it as release approval even if it later posts a result.
- TDD RED reproduced both exact windows (`2/2 FAIL`): one `OperationalError` from the post-schedule read escaped `handle_result()`, and one `OperationalError` from retry preflight left dispatch failure `QUEUED`. GREEN is intentionally minimal: terminal retry now guards both the preflight read and atomic transition inside the same transient `sqlite3.Error`/`OSError` retry loop; after a retry task is successfully scheduled, `handle_result()` returns the already-loaded non-final `job` record instead of performing another DB read. This preserves healthy WebSocket continuity and keeps the exact background retry alive through transient read/write failures.
- Exact pushed source fix: `160f07a8fd53ecc378fecd62502d0b1d9fcc6306` (`fix(audit): harden terminal retry reads`). Fresh verification: focused terminal persistence/read regressions `4/4 PASS`; affected JobBroker/authenticated-WebSocket/MCP/panel/lifecycle gate `105/105 PASS` on Python 3.12 and `105/105 PASS` on Python 3.13; full source `950/950 PASS` on Python 3.12 and `950/950 PASS` on Python 3.13; `pip check` x2, external-cache `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam `/var/run` warning remain.
- New deterministic clean-clone A/B RC for exact source `160f07a...`: `/opt/bs-sandbox/sentinel-bs-160f07a8fd53-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,503,376` bytes; SHA-256 `1ef920fb854ea77afd2306ad98522e07a28a4667cd2b8401c6866b22e8e653de`; manifest SHA-256 `467d62054a6a9134a4c6862b05ecb8ba3b4030f3465f01ce467d9ac5fa97a405`; `4,775` manifest entries; bundled bytecode `0`; offline Hub install PASS; installed-manifest PASS; packaged Hub + Agent CLI smoke PASS; Policy Manager default OFF PASS.
- RC `c7ffff3...` and every earlier artifact are SUPERSEDED and MUST NOT be deployed. Production remains unchanged on the old releases; Policy Manager OFF; SentinelX ON. Verified rollback/headroom and pre-backup inventories remain current: CT103/os1 rollback `156d77eb...`; Proxmox/os2/Franek rollback `e387456d...`; os1 ~456 MiB free, Proxmox ~1.1 GiB free, CT103 ~2.0 GiB free. No production backup, cleanup, deploy, restart, release deletion, or PM enablement has occurred.
- `RELEASE_READY=NOT_VERIFIED`. After this docs checkpoint is pushed, request exactly one fresh whole-branch independent review against the then-current exact feature HEAD. Only a clean review with no new current BLOCKER/IMPORTANT can open the backup -> verified cleanup -> Hub-private-first rollout sequence. Codex remains a release gate only, never a project-wide STOP.

## 2026-09-22 CTO continuation — exact-69d Codex P1 closure + c7ffff3 deterministic RC

- Fresh FINAL whole-branch Codex review of exact PR HEAD `69d913c501d56d1d76e19545e45eaea8e7de56fd` against base `8165195f4e6fe072238a8fb27ff5a328ad2a2650` completed after quota recovery and produced exactly two new current P1/IMPORTANT findings in the generic JobBroker terminal-persistence path. Finding 1: a transient audit write failure during `JOB_RESULT` rolled the atomic terminal transaction back but escaped the WebSocket handler, disconnecting an otherwise healthy Agent and leaving the Hub job non-final until redispatch/restart. Finding 2: the same audit failure after a dispatch-send failure rolled the job back to `QUEUED`; idempotency then reused the queued row and could prevent a fresh dispatch until Hub restart.
- TDD RED reproduced both exact failures (`2/2 FAIL` before the fix). GREEN keeps terminal state + audit atomic, but adds Hub-owned live retry of the exact job and exact terminal payload on transient `sqlite3.Error`/`OSError`, with bounded exponential backoff, at most one retry task per job, and clean shutdown cancellation. `JOB_RESULT` no longer drops the Agent WebSocket when the first atomic persistence attempt fails; an end-to-end regression verifies PING/PONG remains live while the background retry commits `SUCCESS + exactly one audit`. Dispatch-failure recovery likewise returns `JobDispatchError("dispatch_failed")` to the caller while retrying the exact FAILED+audit persistence in the background. Hub startup recovery remains the fallback if the process exits before retry completion.
- Exact pushed source fix: `c7ffff3ee206790cbdbd64107d0c8f84217777b9` (`fix(audit): retry job terminal persistence`). Fresh verification: focused review regressions `3/3 PASS`; affected JobBroker/authenticated-WebSocket/MCP/panel/lifecycle gate `103/103 PASS` on Python 3.12 and `103/103 PASS` on Python 3.13; full source `948/948 PASS` on Python 3.12 and `948/948 PASS` on Python 3.13; `pip check` x2, external-cache `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam `/var/run` warning remain.
- New deterministic clean-clone A/B RC for exact source `c7ffff3...`: `/opt/bs-sandbox/sentinel-bs-c7ffff3ee206-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,503,074` bytes; SHA-256 `8b77cc527ab527795d2e1151c072b04a7c75e4f2d61cd31916421bc27ae53330`; manifest SHA-256 `d500c4367f0802b6595aa655ce5950ab3206f01e311095e8353a60655fae118c`; `4,775` manifest entries; bundled bytecode `0`; offline Hub install PASS; installed-manifest PASS; packaged Hub + Agent CLI smoke PASS; Policy Manager default OFF PASS. The first offline-check wrapper self-created `__pycache__` only inside a disposable extraction by invoking packaged Python before verification; canonical RC SHA stayed unchanged and a fresh extraction using system Python passed all package gates.
- RC `e4957e1...` and every earlier artifact are SUPERSEDED and MUST NOT be deployed. Production remains unchanged on the old releases; Policy Manager OFF; SentinelX ON. Fresh read-only rollback/headroom inventory is already verified: CT103/os1 rollback `156d77eb...`; Proxmox/os2/Franek rollback `e387456d...`; os1 remains constrained at ~456 MiB free, Proxmox ~1.1 GiB free, CT103 ~2.0 GiB free. No backup, cleanup, deploy, restart, release deletion, or Policy Manager enablement has occurred.
- `RELEASE_READY=NOT_VERIFIED`. The two exact-69d Codex P1 threads (`PRRT_kwDOUYQbj86k74a6`, `PRRT_kwDOUYQbj86k74bA`) have been replied to with exact fix evidence and are resolved. Exactly one fresh whole-branch review must now run against the final docs/source HEAD. Only if that review has no new current BLOCKER/IMPORTANT may rollout proceed: documented backups -> conservative verified cleanup on constrained hosts -> Hub-private-first rollout -> gate-by-gate `docs/M7_DAILY_MATRIX.md`. Codex availability remains a review-gate condition only and never a project-wide STOP.

## 2026-09-22 CTO continuation — final pre-review live guard for e4957e1

- Exact release source remains `e4957e1b4be7b77be4f9339331ad5b1164b2f63b`; deterministic RC remains `/opt/bs-sandbox/sentinel-bs-e4957e1b4be7-linux-x86_64.tar.gz`, SHA-256 `fc23a5db8be0eee3264c966af0be7ff4679cd072faebb93434bb215a89a8df49`, size `49,502,781` bytes. No new RC was built after this source stabilized.
- Fresh source verification before the independent-review gate: full `947/947 PASS` on Python 3.12 and `947/947 PASS` on Python 3.13; `pip check` x2, external-cache `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. Known Starlette/httpx + AnyIO deprecations and unrelated Veeam `/var/run` warning only.
- Fresh read-only production guard: CT103 is running; `sentinel-bs-hub` active; local `/healthz` HTTP 200; live Hub release remains `e1513975c3657707d6e998835d7eba01b90201a8`; Policy Manager remains `off`; Hub DB reports `4/4` hosts online with fresh heartbeats, `policy_applies_total=0`, and `active jobs=0`; CT103 `/` has about `2.0 GiB` free / `74%` used. Proxmox remains on `54f6ae02860a1bc6170fb9b37da2ca5f6de4105c`, has 5 release directories, and about `1.1 GiB` free / `95%` used.
- `docs/M7_DAILY_MATRIX.md` was refreshed only with those verified read-only facts and the current `e4957e1...` RC metadata. No production backup, cleanup, deploy, restart, Policy Manager enablement, or release deletion was performed.
- Codex quota is no longer treated as a project-wide blocker. Work continues without Codex; however, production rollout still requires exactly one fresh independent whole-branch review against the final exact feature HEAD with no new current BLOCKER/IMPORTANT.
- `RELEASE_READY=NOT_VERIFIED`; rollout remains frozen until that review clears. Policy Manager remains OFF and SentinelX remains ON.

## 2026-09-22 CTO continuation — deterministic RC for source e4957e1

- Autonomous source audit reached a stable checkpoint after the reconnect-status lifecycle fix. No additional proven current BLOCKER/IMPORTANT was found in the remaining durable-state/audit boundary scan; speculative cancellation-only paths were not changed without concrete failing evidence.
- Current exact release source remains `e4957e1b4be7b77be4f9339331ad5b1164b2f63b`; fresh source gates remain focused `4/4 PASS`, affected `50/50 PASS` on Python 3.12 + `50/50 PASS` on Python 3.13, full `947/947 PASS` on Python 3.12 + `947/947 PASS` on Python 3.13, plus `pip check` x2, external-cache `compileall` x2, systemd verify and diff-check PASS.
- New deterministic clean-clone A/B RC: `/opt/bs-sandbox/sentinel-bs-e4957e1b4be7-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,502,781` bytes; SHA-256 `fc23a5db8be0eee3264c966af0be7ff4679cd072faebb93434bb215a89a8df49`; manifest SHA-256 `4c649a53aed34c37eeea7fb7f157b2a26f33f348dd2a75849c9b1658c1edc428`; `4,775` manifest entries; bundled bytecode `0`; offline Hub install PASS; exact installed-manifest PASS; packaged Hub and Agent CLI smoke PASS; Policy Manager default `OFF` PASS. Scratch was under `/tmp` and removed after verification.
- All earlier RCs, including `1f1a894...`, `d5b9fee...` and `58ce773...`, are SUPERSEDED and MUST NOT be deployed. No old artifact or backup was deleted in this checkpoint. Build host remains constrained at about `1.1 GiB` free / `95%`; avoid any further RC build unless source changes after independent review.
- Production remains unchanged. Policy Manager OFF. SentinelX ON. `RELEASE_READY=NOT_VERIFIED`; rollout frozen until fresh independent whole-branch review of the exact current feature HEAD has no new current BLOCKER/IMPORTANT.

## 2026-09-22 CTO continuation — reconnect-status failure lifecycle recovery (source e4957e1)

- Continued autonomous audit without Codex. Found another exact session-removal failure window in the disconnect callback: `registry.mark_reconnecting(host_id)` executed before the protected lifecycle snapshot/finalization path. A transient SQLite failure while marking the host reconnecting propagated after the session had already been deleted, so lifecycle finalization never started and an active lifecycle job could remain stranded until Hub restart.
- TDD RED reproduced the exact failure: forced `sqlite3.OperationalError` from `mark_reconnecting()` escaped `sessions.disconnect()` after session removal. GREEN makes host-status recovery and lifecycle-job finalization independent retry concerns: failure of one never prevents attempting the other. The bounded retry retries reconnect status only while no replacement session is connected, while lifecycle finalization still uses exact job IDs when available or the disconnect-time cutoff fallback when the snapshot itself failed. A dedicated regression proves an old status retry cannot downgrade a newly connected replacement session back to `RECONNECTING`.
- Exact pushed source fix: `e4957e1b4be7b77be4f9339331ad5b1164b2f63b` (`fix(lifecycle): retry reconnect status finalization`). Fresh verification: focused disconnect/status recovery `4/4 PASS`; affected authenticated-WebSocket/JobBroker/host-lifecycle/panel-lifecycle `50/50 PASS` on Python 3.12 and `50/50 PASS` on Python 3.13; full source `947/947 PASS` on Python 3.12 and `947/947 PASS` on Python 3.13; `pip check` x2, external-cache `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. Only known deprecation + unrelated Veeam `/var/run` warning remain.
- The prior deterministic RC for source `1f1a894...` is now SUPERSEDED and MUST NOT be deployed. No RC has yet been built for `e4957e1...` intentionally: build-host headroom is limited and autonomous audit is still in progress, so defer the next A/B RC until the source stabilizes or the independent review gate becomes available.
- Production remains unchanged; Policy Manager OFF; SentinelX ON; `RELEASE_READY=NOT_VERIFIED`; rollout frozen. Codex quota remains a release-gate condition only, never a project-wide STOP.

## 2026-09-22 CTO continuation — atomic broker job outcome audit + 1f1a894 deterministic RC

- Continued autonomous self-audit while Codex review quota was unavailable, per the permanent CTO rule that Codex cannot stop project work.
- Found a current audit-atomicity P1 in the generic JobBroker terminal paths. `handle_result()` persisted `SUCCESS`/`FAILED`/`TIMED_OUT` first and appended the required audit event in a separate transaction; dispatch-send failure did the same for `dispatch_failed`. A transient audit INSERT failure therefore left a terminal job durably committed without its audit event. For `JOB_RESULT`, an exact retransmission then hit the already-final status and returned without reconstructing the missing audit.
- TDD RED reproduced both exact windows: forced `sqlite3.OperationalError` during audit left a result job `SUCCESS` instead of rolling back to `RUNNING`, and a dispatch-failure job `FAILED` instead of rolling back to `QUEUED`; both had zero audit events.
- Exact pushed source fix: `1f1a894d8d6c9cab04b39c098fe3214e833e85a3` (`fix(audit): commit job outcomes atomically`). `JobStore.transition_in_transaction()` now performs and returns a fenced transition on the caller's SQLite connection. `JobBroker._transition_with_audit()` wraps `BEGIN IMMEDIATE`, the job transition and `AuditLog.append_in_transaction()` in one transaction. On audit failure the terminal transition rolls back, leaving the exact job retryable; on retry the terminal state and one audit event commit together. A changed/no-change return prevents duplicate audit insertion if a same-state transition is observed after serialization.
- Fresh verification on exact source `1f1a894...`: focused audit-atomicity/result gate `4/4 PASS`; affected JobBroker/authenticated-WebSocket/MCP integration/MCP tools/panel operations/host-lifecycle/panel-lifecycle gate `86/86 PASS` on Python 3.12 and `86/86 PASS` on Python 3.13; full source `945/945 PASS` on Python 3.12 and `945/945 PASS` on Python 3.13. `pip check` x2, external-cache `compileall` x2, `systemd-analyze verify`, and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam legacy `/var/run` warning remain.
- New deterministic clean-clone A/B RC for exact source `1f1a894d8d6c9cab04b39c098fe3214e833e85a3`: `/opt/bs-sandbox/sentinel-bs-1f1a894d8d6c-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,502,690` bytes; SHA-256 `63089c33a999c44298d29ffb1676f69fd377345405330580eb60adf2214a9a8f`; manifest SHA-256 `52981c6c7301f5dc89e0bbf690c220190e8a231a16a12ba060832a5b7f589780`; `4,775` manifest entries; bundled bytecode `0`; offline Hub install PASS; exact installed-manifest PASS; packaged Hub + Agent CLI smoke PASS; Policy Manager default `OFF` PASS. Scratch lived under `/tmp` and was removed after verification.
- RC `d5b9fee...` / SHA-256 `14329e1b...aab9134`, `58ce773...`, and all earlier artifacts are SUPERSEDED and MUST NOT be deployed. They were not deleted in this cycle. Build host `/` is now about `1.2 GiB` free / `95%`; do not accumulate unnecessary additional RC builds.
- Production remains unchanged; Policy Manager OFF; SentinelX ON; `RELEASE_READY=NOT_VERIFIED`; rollout remains frozen pending the independent exact-head review gate.
- **NEXT:** commit/push this docs-only checkpoint, keep self-auditing while Codex is unavailable, and when code-review capacity has actually returned request exactly ONE fresh whole-branch review against the then-current exact feature HEAD. Clean independent review is required before any production backup/cleanup/deploy sequence.

## 2026-09-22 CTO continuation — snapshot-failure lifecycle recovery + d5b9fee deterministic RC

- Permanent CTO rule confirmed by user and pinned in Asana M7.7: Codex availability is never a STOP for project work. If Codex review quota is unavailable, autonomous audit/TDD/implementation/tests/docs continue; only the specific independent-review release gate remains blocked. Do not spam duplicate `@codex review` requests while quota is exhausted.
- Independent self-audit after the previous `58ce773...` fix found one further current lifecycle failure path before rollout: if `active_lifecycle_job_ids()` itself raised after the Agent session had already been removed, `_on_agent_session_removed()` returned immediately. The host was left `reconnecting`, but the lifecycle job remained durably `running`/`dispatched` until Hub restart. This is the same stranded-idempotent-attempt failure class as the prior disconnect finalization P1.
- TDD RED reproduced the exact defect with a transient `sqlite3.OperationalError` during the disconnect snapshot: session removal succeeded, host became `reconnecting`, snapshot was called once, and the lifecycle job remained `RUNNING` with no error code. No production mutation was involved.
- Exact pushed source fix: `d5b9feef7fada7d505550d2bec32ba104acb41be` (`fix(lifecycle): recover disconnect snapshot failures`). The disconnect callback now records a disconnect-time cutoff. When the exact active-job snapshot succeeds, finalization still uses exact job IDs as before. If the snapshot itself fails, a bounded-backoff retry finalizes only active lifecycle jobs with `created_at <= disconnect_cutoff`; a regression proves a later lifecycle job is not touched. Existing retry-task shutdown cancellation and Hub startup recovery remain intact.
- Fresh source evidence on exact `d5b9fee...`: focused disconnect regression + cutoff safety PASS; affected authenticated-WebSocket/broker/host-lifecycle/panel-lifecycle gate `46/46 PASS` on Python 3.12 and `46/46 PASS` on Python 3.13; full source `943/943 PASS` on Python 3.12 and `943/943 PASS` on Python 3.13. `pip check` x2 PASS; external-cache `compileall` x2 PASS; `systemd-analyze verify` PASS; `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecation warnings and unrelated Veeam legacy `/var/run` warning remain.
- New deterministic clean-clone A/B RC for exact source `d5b9feef7fada7d505550d2bec32ba104acb41be`: `/opt/bs-sandbox/sentinel-bs-d5b9feef7fad-linux-x86_64.tar.gz`; A/B byte-identical PASS; size `49,502,431` bytes; SHA-256 `14329e1b3b2770a63730d19081438bba22af750421c6edca5aaaa1000aab9134`; manifest SHA-256 `c28583804e785219cbb659218848d161514e86df4aa63503b632c5b29bc71b11`; `4,775` manifest entries; bundled bytecode count `0`. Offline Hub install PASS, exact installed-manifest PASS, packaged Hub CLI smoke PASS, packaged Agent CLI smoke PASS, and Policy Manager default `OFF` PASS. Scratch A/B/offline roots were placed under `/tmp` and removed after verification.
- Previous RC `58ce773...` / SHA-256 `18ce9df1...b142c` and all earlier RCs are now SUPERSEDED and MUST NOT be deployed. They were not deleted in this cycle. Build host remains about `1.2 GiB` free / `94%` on `/`; `/tmp` had ~`12 GiB` free and was used for build scratch. No `.bak.*` or `.sentinel-edit-backups/` content was deleted, staged or modified intentionally.
- Git state before this HANDOFF edit: source commit `d5b9feef7fada7d505550d2bec32ba104acb41be` is pushed to `refs/heads/feature/m5b-policy-manager`; GitHub PR #1 HEAD independently confirmed exact `d5b9fee...`. PR remains draft/open. The PR body is stale historical text; canonical state is this HANDOFF.
- Production remains unchanged: no current RC deployed, Policy Manager remains OFF, SentinelX remains ON. Last verified production guard from the prior checkpoint remains CT103 Hub healthy, 4/4 hosts online, `policy_applies=0`, no active jobs, with live releases still old. `RELEASE_READY=NOT_VERIFIED`; rollout remains frozen until the independent exact-head review gate clears.
- Codex code-review quota was still unavailable during this checkpoint. User Usage UI showed the 5-hour bucket expected to reset around `21:54 UK` on 2026-09-22; at `21:17 UK` it had not reset yet. Do not treat this as a project-wide blocker. Continue read-only/current-head audit until review capacity returns.
- **NEXT RELEASE GATE:** after committing/pushing this docs-only HANDOFF checkpoint, when Codex review capacity is actually available, request exactly ONE fresh whole-branch review against the then-current exact feature HEAD. Only if that independent review has no new current BLOCKER/IMPORTANT proceed with documented production backups -> fresh rollback/headroom verification -> conservative verified release cleanup where required -> Hub-private-first controlled rollout strictly from `docs/M7_DAILY_MATRIX.md`. Policy Manager stays OFF until its explicit matrix step.

## 2026-09-22 SESSION END — chat limit / continuation checkpoint

- User ended this chat because of conversation-length limit and requested an exact continuation handoff. This section is HANDOFF-only; no source or production mutation is authorized by it.
- Repo: `llipinsk82-rgb/Sentinel_BS`; worktree: `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-policy-manager`; branch: `feature/m5b-policy-manager`.
- Exact branch state immediately before this final HANDOFF-only edit: local HEAD = remote feature HEAD = `383f1714e79aa2221117005a64504c8d9be9ce26` (`docs: record review quota blocker`). Tracked tree was clean; the only status entries were intentionally preserved untracked `.bak.*` files and `.sentinel-edit-backups/`. NEVER clean/delete/stage those backups.
- Exact release/source commit remains `58ce773a4fcc957ae56342f56f8e30ec89177712` (`fix(lifecycle): retry disconnect finalization`). The current P1 from review of `b6aaa787...` is fixed and its review thread is resolved.
- TDD evidence for that fix: RED reproduced `sqlite3.OperationalError` escaping the Agent session-removal callback after the session had already been deleted, leaving the lifecycle update active. GREEN uses an exact active-job-ID snapshot at disconnect, retries only those IDs with bounded backoff while Hub is alive, keeps session removal non-throwing, cancels retry tasks on shutdown, and retains Hub startup recovery as fallback. This exact-ID fence prevents an old disconnect retry from failing a later lifecycle job.
- Fresh verification for source `58ce773...`: focused `5/5 PASS` x2; affected session/broker/lifecycle/WebSocket stack `66/66 PASS` x2; full source `941/941 PASS` on Python 3.12 and `941/941 PASS` on Python 3.13; `pip check` x2 PASS; external-pycache compileall x2 PASS; `systemd-analyze verify` PASS; `git diff --check` PASS. Usual Starlette/httpx + AnyIO deprecation warnings only.
- Deterministic RC for exact source `58ce773...`: `/opt/bs-sandbox/sentinel-bs-58ce773a4fcc-linux-x86_64.tar.gz`; A/B byte-identical; size `49,502,376` bytes; SHA-256 `18ce9df101a04e6727156df8ef1d588ba0f2aa4c3b8240658c218c9e364b142c`; manifest SHA-256 `bc874c8faf33d1296b93fe6cd6bc107a5701c5cc71258036d8a44b8ed86d4f2c`; 4,775 manifest entries; bytecode count 0; offline install PASS; installed-manifest PASS; packaged Hub + Agent CLI smoke PASS; offline Hub Policy Manager mode OFF PASS. Scratch A/B/offline roots were removed after verification; canonical artifact remains.
- Build-host disk guard at the end of RC work: Proxmox `/` approximately 20 GiB total, 18 GiB used, ~1.2 GiB free, 94%. Do not run unnecessary duplicate builds or accumulate more RC artifacts without checking space first.
- Production was NOT deployed or modified. Latest recorded read-only production guard: CT103 Hub active and `/healthz` 200; Policy Manager OFF; 4/4 hosts online; `policy_applies=0`; no active jobs. Live releases remain older: `e1513975...` on CT103/os1 and `54f6ae02...` on Proxmox/os2/Franek. SentinelX remains ON.
- Rollout prerequisites remain constrained by disk headroom: os1 about 456 MiB free / 95% used; Proxmox about 665 MiB free / 97% used in the last verified production guard. Verified release inventories exist, but no cleanup, backups, deploy, restart or rollout was performed while the independent review gate is blocked.
- Draft PR #1 whole-branch final review: exactly one fresh request was sent for exact docs checkpoint `4d513c2851b3049f6d0602782d1e39638a3d1db2`. Codex did NOT perform it and returned `You have reached your Codex usage limits for code reviews`. No duplicate request was sent. This is an external gate blocker, not a source/test failure. Do NOT treat local/self review as independent approval.
- `RELEASE_READY=NOT_VERIFIED`. Production rollout remains FROZEN.
- **REAL_BLOCKER / FIRST UNEXECUTED STEP FOR NEXT CHAT:** load/verify SentinelX + GitHub + Asana, read this HANDOFF, verify local HEAD == remote `feature/m5b-policy-manager`, inspect PR #1 only for a genuinely fresh Codex review/reaction after the quota blocker. If independent review capacity is available, request exactly ONE fresh whole-branch review against the then-current exact HEAD. If quota is still exhausted, do not spam review requests and do not deploy; report the external blocker and preserve the branch/RC.
- **After independent review clears with no new current BLOCKER/IMPORTANT:** take/document production backups -> re-check disk/headroom and rollback inventory -> conservative cleanup only of positively verified unreferenced releases on os1 and Proxmox -> execute Hub-private-first controlled rollout strictly from `docs/M7_DAILY_MATRIX.md` -> verify each gate before proceeding. Policy Manager stays OFF until its matrix step explicitly enables it.
- Git warning: this worktree's configured upstream may misleadingly point at `origin/main`; never infer feature sync from ordinary `git status`. Verify/push explicitly with `refs/heads/feature/m5b-policy-manager` / `git push origin HEAD:feature/m5b-policy-manager`.
- Do not chown Git/worktree metadata. Do not `git clean`, destructive reset, blanket checkout or stash the recovery backups. No real production rollout merely to advance the board.

## 2026-09-22 CTO continuation — exact-4d513 review blocked by Codex quota

- Canonical branch checkpoint after the disconnect-finalization P1 closure is exact docs HEAD `4d513c2851b3049f6d0602782d1e39638a3d1db2`; release source remains exact `58ce773a4fcc957ae56342f56f8e30ec89177712`. Local and remote feature branch were freshly verified equal and the tracked worktree was clean before this HANDOFF-only update.
- Exactly one fresh FINAL whole-branch Codex review was requested for exact `4d513c2...`. GitHub/Codex did not perform that review: it returned `You have reached your Codex usage limits for code reviews`. This is an external release-gate blocker, not a source/test failure. No second review request was sent and no self-review is being substituted for the required independent exact-head gate.
- Current source/package evidence remains valid for source `58ce773...`: focused disconnect/session `5/5 PASS` x2, affected `66/66 PASS` x2, full source `941/941 PASS` on Python 3.12 and `941/941 PASS` on Python 3.13; pip/compileall/systemd/diff hygiene PASS. Deterministic A/B RC `sentinel-bs-58ce773a4fcc-linux-x86_64.tar.gz` is byte-identical, size `49,502,376` bytes, SHA-256 `18ce9df101a04e6727156df8ef1d588ba0f2aa4c3b8240658c218c9e364b142c`; strict manifest exact release + 4775 entries + zero bytecode, offline Hub PM OFF, installed-manifest and packaged Hub/Agent CLI smoke all PASS.
- Latest read-only production guard remains unchanged: CT103 Hub active/health 200, Policy Manager OFF, 4/4 hosts online, `policy_applies=0`, no active jobs. Live releases remain old (`e1513975...` on CT103/os1; `54f6ae02...` on Proxmox/os2/Franek). Rollout disk prerequisites remain os1 ~456 MiB free / 95% and Proxmox ~665 MiB / 97%; verified release inventories exist, but no cleanup/backups/deploy were performed while the independent review gate is unavailable. SentinelX remains ON. `RELEASE_READY=NOT_VERIFIED`.
- **REAL_BLOCKER / FIRST UNEXECUTED STEP:** wait until independent Codex code review capacity is available, then request exactly one fresh whole-branch review against the then-current docs/source HEAD. Only after zero new current BLOCKER/IMPORTANT: documented backups -> verify rollback/headroom -> conservative cleanup of positively verified unreferenced releases on os1 and Proxmox -> Hub-private-first controlled rollout from `docs/M7_DAILY_MATRIX.md`. Production remains frozen until that gate clears.

# M7 HANDOFF — Product Finish Line / M7.2 SESSION HANDOFF — 2026-09-20


## 2026-09-22 CTO continuation — disconnect-finalization audit retry P1 closure + 58ce773 deterministic RC

- Fresh FINAL whole-branch Codex review of exact docs HEAD `b6aaa787825e8135a9c4402a1f3183a6efe654f4` found exactly one new actionable current P1: if the transactional audit insert failed while finalizing lifecycle updates after Agent-session removal, the callback propagated after the session had already been deleted, the lifecycle transaction rolled back to `dispatched`/`running`, and no later disconnect could retry it. The deterministic lifecycle idempotency key then reused the stranded active job until Hub restart.
- Exact pushed source fix: `58ce773a4fcc957ae56342f56f8e30ec89177712` (`fix(lifecycle): retry disconnect finalization`). TDD RED reproduced the exact `sqlite3.OperationalError` propagation after session deletion. GREEN makes session removal non-throwing, snapshots the exact lifecycle job IDs active at disconnect, retries finalization/audit only for those IDs with bounded exponential backoff while Hub is alive, and cancels retry tasks cleanly on Hub shutdown; existing startup recovery remains the second fallback. The exact-ID fence prevents a stale retry from failing a later lifecycle job for the same host. The current review thread was replied to and resolved.
- Fresh source verification for exact `58ce773...`: focused disconnect/session regression `5/5 PASS` x2; affected session/broker/lifecycle/WebSocket/Agent layer `66/66 PASS` x2; full source `941/941 PASS` on Python 3.12 and `941/941 PASS` on Python 3.13. `pip check` x2, external-cache compileall x2, `systemd-analyze verify`, `git diff --check` and cached diff-check PASS. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam legacy `/var/run` warning remain.
- RC `4866329...` / SHA-256 `75a213fa...25ce5d` and every earlier RC are SUPERSEDED and MUST NOT be deployed. Current deterministic clean-clone A/B RC is exact source `58ce773a4fcc957ae56342f56f8e30ec89177712`: `sentinel-bs-58ce773a4fcc-linux-x86_64.tar.gz`, size `49,502,376` bytes, SHA-256 `18ce9df101a04e6727156df8ef1d588ba0f2aa4c3b8240658c218c9e364b142c`; A/B archives are byte-for-byte identical. Strict clean extraction verifies exact release id, `4775` manifest entries, zero bundled bytecode, manifest SHA-256 `bc874c8faf33d1296b93fe6cd6bc107a5701c5cc71258036d8a44b8ed86d4f2c`. Offline packaged Hub install PASS with `current=releases/58ce773...`, Policy Manager OFF, installed-manifest verify PASS and packaged Hub/Agent CLI smoke PASS. Canonical artifact preserved as `/opt/bs-sandbox/sentinel-bs-58ce773a4fcc-linux-x86_64.tar.gz`, mode `0600`. The first A/B wrapper completed valid Build A but then deleted its current temp clone before changing cwd, so Build B did not start (`getcwd`/checkout harness error); Build B was then run from `/` using a fresh clean clone and matched A byte-for-byte. This was an environment harness error, not a product/build failure.
- Production remains unchanged. Last fresh read-only guard: CT103 Hub active with `/healthz=200`, Policy Manager OFF, `4/4` hosts online, `policy_applies=0`, and no active jobs. Live releases remain `e1513975...` on CT103/os1 and `54f6ae02...` on Proxmox/os2/Franek. Rollout disk prerequisites remain os1 (`~456 MiB`, 95%) and Proxmox (`~665 MiB` before build scratch cleanup); verified release inventories exist. No live release cleanup/deploy was performed. SentinelX remains ON. `RELEASE_READY=NOT_VERIFIED`.
- **FIRST UNEXECUTED STEP:** commit/push this exact `58ce773...` RC/HANDOFF checkpoint and request exactly one fresh whole-branch Codex review against the resulting exact docs/source HEAD. Keep production frozen while that review is open. If and only if it reports no new current BLOCKER/IMPORTANT, take documented live backups, re-verify rollback manifests/headroom, conservatively clean only positively verified unreferenced releases on os1 and Proxmox, then begin Hub-private-first controlled rollout from `docs/M7_DAILY_MATRIX.md`.


## 2026-09-22 CTO continuation — initial trust-migration audit P1 closure + 4866329 deterministic RC

- Fresh FINAL whole-branch Codex review of exact docs HEAD `deb39e014a491cb4c934e60424cee070a74c52ed` found exactly one new actionable current P1 before rollout: `/api/trust/migrate` consumed the root-issued migration token and permanently bound both host attestation trust and Hub authority trust without a durable audit event. The exact idempotent retry also returned success without reconstructing that first trust-anchor transition.
- Exact pushed source fix: `48663297a3c9705141d158e383eb8e9592f39f41` (`fix(trust): audit initial migration atomically`). Corrected TDD RED on Python 3.12 and 3.13 reproduced the current-head defect as HTTP `200` while the forced audit writer was never called. GREEN threads a redacted audit callback through app -> `EnrollmentService` -> `SQLiteStorage`; `trust_migrate` is inserted with `AuditLog.append_in_transaction()` on the same `BEGIN IMMEDIATE` connection after host/token updates and before COMMIT. Audit failure now returns HTTP `500`, leaves host trust unbound and the migration token unconsumed; a later retry succeeds, and the exact consumed-token retry emits no duplicate transition audit. Audit stores host/key identifiers only, never the migration token or public/private key material. The exact-deb39 review thread was replied to and resolved. One earlier RED attempt was invalid test-harness evidence because it restarted the same MCP session manager twice; the corrected single-lifespan test is the counted RED/GREEN evidence.
- Fresh source verification for exact `4866329...`: focused trust-migration gate `8/8 PASS` x2; affected enrollment/storage/Hub-CLI/authenticated-WebSocket/host-lifecycle layer `88/88 PASS` x2; full source `940/940 PASS` on Python 3.12 and `940/940 PASS` on Python 3.13. `pip check` x2, external-cache compileall x2, `systemd-analyze verify`, `git diff --check` and cached diff-check PASS. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam legacy `/var/run` warning remain.
- RC `d17ee5c...` / SHA-256 `dbf3c80f...4b06a` and every earlier RC are SUPERSEDED and MUST NOT be deployed. Current deterministic clean-clone A/B RC is exact source `48663297a3c9705141d158e383eb8e9592f39f41`: `sentinel-bs-48663297a3c9-linux-x86_64.tar.gz`, size `49,501,943` bytes, SHA-256 `75a213faea5ab5e37d0b1536ab784ce5ba567a9594ce0d308eeb16626525ce5d`; A/B archives are byte-for-byte identical. Strict clean extraction verifies exact release id, `4775` manifest entries, zero bundled bytecode, manifest SHA-256 `b171aa907de5adb05ec820558a7564e8c8cfde10767cc7a5a9abca5f8abbb1ff`. Offline packaged Hub install PASS with `current=releases/4866329...`, Policy Manager OFF, installed-manifest verify PASS and packaged Hub/Agent CLI smoke PASS. Canonical artifact preserved as `/opt/bs-sandbox/sentinel-bs-48663297a3c9-linux-x86_64.tar.gz`, mode `0600`; generated A/B/verify/offline scratch was removed after verification to restore build-host headroom.
- Production remains unchanged. Fresh read-only guard before this source fix showed CT103 Hub active with `/healthz=200`, Policy Manager OFF, `4/4` hosts online, `policy_applies=0`, and no active jobs. Live releases remain `e1513975...` on CT103/os1 and `54f6ae02...` on Proxmox/os2/Franek. Rollout disk prerequisites now include both os1 (`~456 MiB`, 95%) and Proxmox (`~665 MiB`, 97% before scratch cleanup); verified inventories exist and cleanup must retain current + verified rollback only after backup. No live release cleanup/deploy was performed. SentinelX remains ON. `RELEASE_READY=NOT_VERIFIED`.
- **FIRST UNEXECUTED STEP:** commit/push this exact `4866329...` RC/HANDOFF checkpoint and request exactly one fresh whole-branch Codex review against the resulting exact docs/source HEAD. Keep production frozen while that review is open. If and only if it reports no new current BLOCKER/IMPORTANT, take documented live backups, re-verify rollback manifests and current headroom, conservatively clean only positively verified unreferenced releases on os1 and Proxmox, then begin Hub-private-first controlled rollout from `docs/M7_DAILY_MATRIX.md`.


## 2026-09-22 CTO continuation — credential-recovery audit P1 closure + d17ee5c deterministic RC

- Fresh FINAL whole-branch Codex review of exact docs HEAD `8c5fb69aa0cb4b03a2053dcbc1561319687bc652` found one new current P1 before rollout: `/api/credential/recover` committed the new Agent credential and consumed the recovery token before appending the required `credential_recover` audit event. A transient SQLite/disk audit failure could therefore return HTTP 500 after authentication state had changed, leaving the transition permanently unaudited.
- Exact pushed source fix: `d17ee5cb178655069c874fb5dc8d03170b92275e` (`fix(auth): audit credential recovery atomically`). TDD RED reproduced the exact crash window on Python 3.12 and 3.13: simulated transactional audit failure returned HTTP 500 while the old implementation had already changed `hosts.credential_hash`. GREEN threads an audit callback through app -> `EnrollmentService` -> `SQLiteStorage`; `AuditLog.append_in_transaction()` now runs on the same `BEGIN IMMEDIATE` connection after host/token updates and before COMMIT. Audit persistence failure rolls back both credential rotation and token consumption. The exact consumed-token retry path remains idempotent and emits no duplicate transition audit. The current review thread was replied to and resolved.
- Fresh source verification for exact `d17ee5c...`: focused credential-recovery regression `3/3 PASS` x2; affected enrollment/storage/authenticated-WebSocket/Hub-CLI/lifecycle layer `99/99 PASS` x2; full source `939/939 PASS` on Python 3.12 and `939/939 PASS` on Python 3.13. `pip check` x2, external-cache compileall x2, `systemd-analyze verify`, `git diff --check` and cached diff-check PASS. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam legacy `/var/run` warning remain.
- RC `5044f9d8...` / SHA-256 `c7082acb...8045d8` and all earlier RCs are SUPERSEDED and MUST NOT be deployed. Current deterministic clean-clone A/B RC is exact source `d17ee5cb178655069c874fb5dc8d03170b92275e`: `sentinel-bs-d17ee5cb1786-linux-x86_64.tar.gz`, size `49,501,744` bytes, SHA-256 `dbf3c80f6083a44430d75adca6f1b2b2670046e9967a8b381852c0d9bd64b06a`; A/B archives are byte-for-byte identical. Strict clean extraction verifies exact release id, `4775` manifest entries, zero bundled bytecode, manifest SHA-256 `7ecec4c1d1b32adfd461156ded9cd70ab122820c6aa65e8b67655761d92a7dad`. Offline packaged Hub install PASS with `current=releases/d17ee5c...`, Policy Manager OFF, installed-manifest verify PASS, and packaged Hub/Agent CLI smoke PASS. The first offline-check wrapper stopped only because it expected an absolute `current` symlink while the installer correctly uses a relative `releases/<SHA>` link; no product or install step failed. Preserved canonical artifact: `/opt/bs-sandbox/sentinel-bs-d17ee5cb1786-linux-x86_64.tar.gz`, mode `0600`.
- Production remains unchanged on the previously verified old releases; Policy Manager remains OFF and SentinelX remains ON. No live rollout/deploy mutation occurred in this cycle. os1 remains the known disk-headroom prerequisite before any Agent rollout. `RELEASE_READY=NOT_VERIFIED`.
- **FIRST UNEXECUTED STEP:** commit/push this exact d17 RC/HANDOFF checkpoint and request exactly one fresh whole-branch Codex review against the resulting exact docs/source HEAD. No production mutation while that review is open. If and only if it reports no new current BLOCKER/IMPORTANT, refresh live backups/rollback/headroom checks and begin the documented Hub-private-first controlled rollout from `docs/M7_DAILY_MATRIX.md`.

## 2026-09-22 CTO continuation — exact-375da review closure + 5044f9d deterministic RC

- Fresh Codex whole-branch review of exact docs HEAD `375da9903762e00fbfc4598cf7ab33e88c0c32c0` produced two current actionable findings before rollout. P1: lifecycle jobs could remain active when `AgentSessionRegistry.send()` or `close()` removed the current session before the WebSocket handler's later `disconnect()`. P2: OAuth issuer/resource/JWKS validation accepted raw empty `?` / `#` delimiters that browsers/authorization servers canonicalize away, breaking exact issuer comparison. Both findings were reproduced and closed by TDD; both review threads were replied to and resolved.
- Lifecycle P1 source fix: `b376f4a49cc0a6a1fdf35603451d0859dcba5f9b` (`fix(lifecycle): finalize all removed sessions`). Every removal of the exact current Agent session now goes through one generation/session-fenced removal hook; normal disconnect, invalidate, forced close and send write failure synchronously finalize active lifecycle-update jobs using the existing atomic failed+audit path before a replacement generation can connect. Stale handles/sessions do not fire the hook. Focused `4/4 PASS` x2; affected session/auth/broker/lifecycle stack `185/185 PASS` x2; full source at that checkpoint `934/934 PASS` x2.
- OAuth P2 source fix: exact current pushed source `5044f9d8f2175561f4f9f874854410f91411e2ae` (`fix(auth): reject empty OAuth URL delimiters`). TDD RED reproduced exactly four failures per runtime across runtime+installer validation for `https://auth.example.test?` and `https://auth.example.test#`; GREEN rejects raw query/fragment delimiters before parsing while preserving valid OAuth URL paths. Focused canonical-URL gate `10/10 PASS` x2; affected OAuth/public-auth/installer gate `163/163 PASS` x2; full source `938/938 PASS` on Python 3.12 and `938/938 PASS` on Python 3.13. `pip check` x2, external-cache compileall x2, `systemd-analyze verify` and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and unrelated Veeam legacy `/var/run` warning remain.
- RC `9c7c45c...` / SHA-256 `01f594ea...51cfd` and all earlier RCs are SUPERSEDED and MUST NOT be deployed. Current deterministic A/B RC is exact source `5044f9d8f2175561f4f9f874854410f91411e2ae`: `sentinel-bs-5044f9d8f217-linux-x86_64.tar.gz`, size `49,501,738` bytes, SHA-256 `c7082acb709db8c76f119bdcd2b696dd5e3fa4ad274d76c6db1e5fb2eb8045d8`; independent clean-clone A/B builds are byte-for-byte identical. Strict clean extraction verifies exact release id, 4775 manifest entries, zero bundled bytecode, manifest SHA-256 `5c93ed6d1354ca42f9efe717640d321c0ab9222d3fc069c81b7b20a15421bacf`. Offline Hub install PASS with Policy Manager OFF and exact installed release; packaged Hub/Agent CLI smoke PASS. Preserved build-host artifact: `/opt/bs-sandbox/sentinel-bs-5044f9d8f217-linux-x86_64.tar.gz`, mode `0600`.
- Production remains unchanged on old releases; last read-only rollout guard remains Hub healthy, four hosts online, Policy Manager OFF and SentinelX ON. os1 remains the known disk-headroom risk requiring backup plus conservative verified cleanup before staging. `RELEASE_READY=NOT_VERIFIED`.
- **FIRST UNEXECUTED STEP:** commit/push this exact RC/HANDOFF/finish-line checkpoint and request exactly one fresh whole-branch Codex review against the resulting exact docs/source HEAD. No production mutation while that review is open. If and only if the review has no current BLOCKER/IMPORTANT, take documented live backups, re-verify rollback/headroom and begin Hub-private-first controlled rollout from `docs/M7_DAILY_MATRIX.md`.

## 2026-09-22 CTO continuation — lifecycle disconnect recovery + 9c7c45c deterministic RC

- A Codex review submission against exact docs/source HEAD `92c9253603bf8a0743f3f45ecb9eb48d44094642` exposed one further current P1 before rollout: a lifecycle update acknowledged by an Agent could remain durably `dispatched`/`running` forever if the current Agent session disconnected before `JOB_RESULT`. Because lifecycle idempotent retries intentionally reissue only terminal `FAILED`/`TIMED_OUT` attempts, the same release/archive request then returned the stranded job until Hub restart. The later review request against `b4a5e5ef46cfcdd3d6c6d0070e91ae0f2beaec22` became stale when this source fix changed HEAD.
- TDD RED reproduced three exact gaps on both Python runtimes (`3 FAIL` x2): missing broker disconnect finalization, WebSocket cleanup leaving an active lifecycle job running, and an ambiguous retry attempting reinstall even when the exact requested release had already become current. Exact pushed source fix: `9c7c45ca3f1f2372322c19ecf846a0de4d3b4d18` (`fix(lifecycle): recover disconnected updates`). On loss of the exact current Agent session, only active `lifecycle_update` DISPATCHED/RUNNING jobs are atomically changed to `FAILED` with `agent_disconnected_outcome_unknown` and their audit event is inserted in the same SQLite transaction. The existing lifecycle terminal-failure retry path can then create a fresh attempt. After archive/hash/layout/manifest verification, a retry whose requested exact release is already current returns idempotent success without reinstalling. The current P1 thread was replied to and resolved.
- Fresh verification on exact source: focused `3/3 PASS` x2; affected broker/WebSocket/lifecycle/installer/Agent path `239/239 PASS` x2; full source `931/931 PASS` on Python 3.12 and `931/931 PASS` on Python 3.13. `pip check` x2, external-cache compileall x2, `systemd-analyze verify` and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and the unrelated Veeam legacy `/var/run` warning remain.
- Previous RC `6e86dfc...` / SHA-256 `686e9906...5e23fee8` is SUPERSEDED and MUST NOT be deployed. Current deterministic RC is exact source `9c7c45ca3f1f2372322c19ecf846a0de4d3b4d18`: `sentinel-bs-9c7c45ca3f1f-linux-x86_64.tar.gz`, size `49,501,480` bytes, SHA-256 `01f594ea71bc3ab42542409615fdce84f7125c3432b1cfd0c6c091bf5c451cfd`; A/B archives are byte-for-byte identical. Clean archive manifest verify PASS with exact release id, 4775 entries and zero bundled bytecode; manifest SHA-256 `14fe72c0e77aa37d5bf13304141e3cc3aed0a89ed0b26ea62d56c492b2211f06`. Offline Hub install PASS with Policy Manager OFF and `current` on exact source; installed-manifest verify PASS; packaged Hub/Agent CLI smoke PASS. Preserved build-host artifact: `/opt/bs-sandbox/sentinel-bs-9c7c45ca3f1f-linux-x86_64.tar.gz`, mode `0600`.
- Fresh read-only rollout guard remains GREEN and production unchanged: CT103 Hub active with `/healthz=200`, Policy Manager OFF, exactly four hosts online. Live releases remain old (`e1513975...` on CT103/os1 and `54f6ae02...` on Proxmox/os2/Franek). os1 remains the only headroom risk at ~456 MiB free / 95% root usage and requires documented backup plus conservative verified cleanup before staging. SentinelX remains ON. `RELEASE_READY=NOT_VERIFIED`.
- **FIRST UNEXECUTED STEP:** commit/push this exact RC/HANDOFF/daily-matrix checkpoint and request exactly one fresh whole-branch Codex review against the resulting exact HEAD. If and only if no current BLOCKER/IMPORTANT reproduces, take documented live backups, re-verify rollback manifests/headroom, recover os1 space conservatively, then begin Hub-private-first controlled rollout from `docs/M7_DAILY_MATRIX.md`.

## 2026-09-22 CTO continuation — late exact-0fdf lifecycle P1 closure + 6e86dfc deterministic RC

- A later Codex submission for exact PR HEAD `0fdf8845a66bcdebee738571478d9e7dd4c66324` exposed one additional current P1 that was not part of the earlier three-thread closure: lifecycle update retry could remain permanently blocked after installer promotion if `_install_breakglass_tools()`, `_install_units()` or `_prepare_persistent_layout()` failed before `current` cutover, because the unselected promoted release directory remained and the exact retry then failed with `release already installed`. The pending fresh review request for docs HEAD `92c9253603bf8a0743f3f45ecb9eb48d44094642` is now stale because source changed before it returned.
- TDD RED reproduced the partial-release retry trap as `1 FAIL` on Python 3.12 and `1 FAIL` on Python 3.13. Exact pushed source fix: `6e86dfc81dfb7674c932741d2f782123b14ef16d` (`fix(installer): clean unselected partial releases`). `install_release()` now removes a newly promoted release only when it is still unselected by `current`; once `current` already points at the release, it is deliberately retained for recovery/rollback. The same exact SHA can then be retried successfully. The review thread was replied to with evidence and resolved.
- Fresh verification after the fix: focused `1/1 PASS` x2; affected installer/lifecycle `167/167 PASS` x2; full source `928/928 PASS` on Python 3.12 and `928/928 PASS` on Python 3.13. `pip check` x2, external-cache compileall x2, `systemd-analyze verify` and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and the unrelated Veeam legacy `/var/run` warning remain.
- Previous RC `8d59916...` / SHA-256 `f62beed3...0065276` is SUPERSEDED and MUST NOT be deployed. Current deterministic RC is exact source `6e86dfc81dfb7674c932741d2f782123b14ef16d`: `sentinel-bs-6e86dfc81dfb-linux-x86_64.tar.gz`, size `49,501,199` bytes, SHA-256 `686e9906529b067810bcbd7f2256344dcc66342844ef2678cfe4af7c5e23fee8`; A/B archives are byte-for-byte identical. Clean archive manifest verify PASS with exact release id, 4775 entries and zero bundled bytecode; manifest SHA-256 `f9fd1e44012ad2ba5f4bc7620ef984c1c98dce243eea461454e381c0600f3cce`. Offline Hub install PASS with `current` on exact source and Policy Manager OFF; installed manifest verify PASS; packaged Hub/Agent CLI smoke PASS. Final preserved archive on the build host: `/opt/bs-sandbox/sentinel-bs-6e86dfc81dfb-linux-x86_64.tar.gz`, mode `0600`.
- Production remains unchanged; last read-only guard remains CT103 Hub healthy, Policy Manager OFF, four hosts online and zero active/held policy mutations. No live rollout was performed while the source/review gate was changing. SentinelX remains ON. `RELEASE_READY=NOT_VERIFIED`.
- **FIRST UNEXECUTED STEP:** commit/push this exact RC/HANDOFF checkpoint and request exactly one fresh whole-branch Codex review of the resulting docs/source HEAD. If and only if no current BLOCKER/IMPORTANT reproduces, take documented live backups, re-verify rollback targets/headroom, then begin Hub-private-first controlled rollout from `docs/M7_DAILY_MATRIX.md`.

## 2026-09-22 CTO continuation — exact-0fdf review P1 closure + 8d59916 deterministic RC

- Fresh independent Codex whole-branch review of exact PR HEAD `0fdf8845a66bcdebee738571478d9e7dd4c66324` produced exactly three new current P1 release blockers: a confirmed remote `aborted` attestation rotation could leave local pending material after abort mutation failure; the equivalent authority-rotation path could leave the staged authority pin/receipt; and host revocation could commit before its required `host_revoke` audit event. All three were reproduced by TDD RED on Python 3.12 and 3.13.
- Source fix is exact pushed commit `8d59916ef4c2e9f5e0f5e1cd794316154b9a556d` (`fix(trust): recover aborted rotations safely`). Attestation abort fallback now accepts only a full matching `aborted` rotation/key/generation state before descriptor-safe pending cleanup. Authority abort fallback validates the same tuple and permits the existing descriptor-safe local revert for the signed terminal pre-activation `aborted` state. Host revocation now inserts the success audit row through `AuditLog.append_in_transaction()` on the same SQLite connection / `BEGIN IMMEDIATE` transaction before COMMIT; audit failure rolls back status/credential/token invalidation and does not close the live session. All three exact-0fdf review threads were replied to and resolved.
- Fresh verification: focused exact findings `3/3 PASS` x2; affected Agent trust + lifecycle/storage/enrollment/Hub CLI layer `143/143 PASS` x2; full source `927/927 PASS` on Python 3.12 and `927/927 PASS` on Python 3.13. `pip check` x2, forced external-cache compileall x2, `systemd-analyze verify` and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and the unrelated Veeam legacy `/var/run` warning remain.
- Previous deterministic RC `fa7c43cb...` / SHA-256 `b9fecc02...d30b8d5` is SUPERSEDED and MUST NOT be deployed. Current deterministic RC is exact source `8d59916ef4c2e9f5e0f5e1cd794316154b9a556d`: `sentinel-bs-8d59916ef4c2-linux-x86_64.tar.gz`, size `49,501,070` bytes, SHA-256 `f62beed3461baa828b2b4a82d67115eaa7be49a0133f856d3fb74c9210065276`; A/B archives are byte-for-byte identical. Clean archive manifest verification PASS with exact 40-SHA and 4775 entries; offline Hub install PASS with `current` on exact source and Policy Manager OFF; packaged Hub/Agent CLI smoke PASS.
- Fresh read-only rollout guard is GREEN: CT103 Hub service active and `/healthz=200`, Policy Manager OFF, four hosts online, zero active/held policy mutations. Live releases remain old (`e1513975...` on CT103/os1 and `54f6ae02...` on Proxmox/os2/Franek). Verified rollback targets remain CT103 Hub + os1 `156d77eb7458cc9296dcc5f658ba15f5323dbdcc`; Proxmox + os2 + Franek `e387456d4760f9b5d7a16d7c205771dfc1db358b`. os1 still has only ~456 MiB free and requires conservative release cleanup only after backup, retaining current + verified rollback.
- Production remains unchanged; SentinelX ON; Task 9 not started; `RELEASE_READY=NOT_VERIFIED`. **FIRST UNEXECUTED STEP:** commit/push this canonical `8d59916...` RC checkpoint and request exactly one fresh whole-branch Codex review against the resulting docs/source HEAD. If it reports no new current BLOCKER/IMPORTANT, take documented backups, recover os1 headroom conservatively, and begin Hub-private-first controlled rollout from `docs/M7_DAILY_MATRIX.md`. Otherwise fix only reproducing current-head findings by TDD and rebuild the RC.

## 2026-09-22 CTO continuation — exact-9e2 review P1 closure + fa7c deterministic RC

- Fresh independent Codex whole-branch review of exact PR HEAD `9e2c08d0148e2d8913d4f32e7d65b69e83ae42b9` produced exactly two new current P1 release blockers: trust-rotation stage/activate/abort state could commit before its required audit event, and authority-campaign promotion could commit before its promotion audit event. Both crash windows were reproduced by TDD on Python 3.12 and 3.13.
- Source fix is exact pushed commit `fa7c43cb108cc85b9b1290d08359fe3afd4424ef` (`fix(trust): audit rotations atomically`). Trust transitions now invoke `AuditLog.append_in_transaction()` on the same SQLite connection and inside the same `BEGIN IMMEDIATE` transaction before COMMIT; an audit persistence failure rolls the trust transition back. Authority campaign promotion uses the same atomic pattern. Exact idempotent retries that do not change state do not duplicate audit events. Both current review threads were replied to with evidence and resolved.
- Fresh verification: focused audit-atomicity regression `2/2 PASS` x2; full enrollment/storage/Hub-CLI trust layer `70/70 PASS` x2; full source `924/924 PASS` on Python 3.12 and `924/924 PASS` on Python 3.13. `pip check` x2, forced external-cache compileall x2, `systemd-analyze verify` and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and the unrelated Veeam legacy `/var/run` warning remain.
- Previous deterministic RC `c118b7e4...` / SHA-256 `dcfd94c8...3fd6` is SUPERSEDED and MUST NOT be deployed. Current deterministic RC is exact source `fa7c43cb108cc85b9b1290d08359fe3afd4424ef`: `sentinel-bs-fa7c43cb108c-linux-x86_64.tar.gz`, size `49,500,923` bytes, SHA-256 `b9fecc02d40b3986765a7e04c7811630b3733604e01c9f2ebeb47bf58d30b8d5`; A/B archives are byte-for-byte identical. Clean archive manifest verification PASS with exact 40-SHA and 4775 entries; offline Hub install PASS with `current` on exact source and Policy Manager OFF; packaged Hub/Agent CLI smoke PASS; post-smoke source-manifest verification remains PASS.
- Fresh read-only rollout preflight remains unchanged: CT103 health/API PASS, four hosts online on old releases, Policy Manager OFF, zero active/held policy mutations. Verified rollback targets: CT103 Hub + os1 `156d77eb7458cc9296dcc5f658ba15f5323dbdcc`; Proxmox + os2 + Franek `e387456d4760f9b5d7a16d7c205771dfc1db358b`. os1 still requires conservative release cleanup after backup because root FS was 95% used with ~456 MiB free; retain current + verified rollback and delete only positively verified unreferenced old releases.
- Production remains unchanged; SentinelX ON; Task 9 not started; `RELEASE_READY=NOT_VERIFIED`. **FIRST UNEXECUTED STEP:** commit/push this canonical fa7c RC checkpoint and request exactly one fresh whole-branch Codex review against the resulting docs/source HEAD. If it reports no new current BLOCKER/IMPORTANT, take documented backups and begin Hub-private-first controlled rollout from `docs/M7_DAILY_MATRIX.md`; otherwise fix only reproducing current-head findings by TDD and rebuild the RC.

## 2026-09-22 CTO continuation — exact-a4ce review closure + c118 deterministic RC

- Fresh independent Codex whole-branch review completed against exact PR HEAD `a4ce40b7e2bb30d5cf77edc2055ea7d92774d52a`. It produced three current-head findings. Two were actionable and were closed by TDD in exact pushed source commit `c118b7e4d6475394b96993e78e344c3bbdc8e95f` (`fix(release): close lifecycle and origin review`): lifecycle update retries after terminal `FAILED`/`TIMED_OUT`, and rejection of browser-canonicalized empty `?`/`#` delimiters in Policy Manager public origins at both runtime and installer preflight.
- Lifecycle TDD RED reproduced four failures per runtime before the fix; origin RED reproduced four runtime + four installer failures per runtime. After the minimal fix, focused affected gate is `163/163 PASS` on Python 3.12 and `163/163 PASS` on Python 3.13; fresh full source gate is `922/922 PASS` on Python 3.12 and `922/922 PASS` on Python 3.13. `pip check` x2, forced external-cache compileall x2, `systemd-analyze verify` and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and the unrelated Veeam legacy `/var/run` warning remain.
- The third Codex P2 suggested resolving configured file-rule roots such as `/var/run -> /run`. No code change was made because this conflicts with the existing R9/R10 security contract: signed/attested file-rule roots remain lexical while runtime candidates resolve before containment, preventing a symlink alias such as `/tmp/link -> /etc` from silently widening authority. The dedicated regression is fresh `1/1 PASS` x2. `/var/run` is confirmed as a symlink to canonical `/run`; no production profile uses `/var/run`. The thread was answered with this evidence and resolved as intentional fail-closed behavior.
- All three exact-a4ce review threads were replied to and resolved. Because source changed, RC `03d1128...` / SHA-256 `e5472bf6...b002b1b4` is SUPERSEDED and MUST NOT be deployed.
- Current deterministic RC is exact source `c118b7e4d6475394b96993e78e344c3bbdc8e95f`: `sentinel-bs-c118b7e4d647-linux-x86_64.tar.gz`, size `49,500,653` bytes, SHA-256 `dcfd94c83a02856ca80704d6cb09fff2ba43c3898c5702a03477c19401bf3fd6`; A/B archives are byte-for-byte identical. Clean archive extraction verifies exact 40-SHA and 4775 manifest entries. Offline Hub install PASS with `current` on exact source and Policy Manager OFF; packaged Hub/Agent CLI smoke PASS. The first manifest-check harness imported the verifier without `-B`, created `__pycache__` in a mutable build-root and was correctly rejected as an unlisted file; the canonical archive was unchanged and the clean re-extraction with bytecode disabled passed. That contaminated scratch root is not a release candidate.
- Fresh read-only rollout preflight remains healthy: CT103 Hub `/healthz=200`, `/api/hosts=200`, Policy Manager OFF, `policy_applies` zero rows/zero active or held mutations, and all four hosts online on their old releases. New rollout prerequisite: os1 is at 95% root filesystem usage with only ~456 MiB free and 10 installed old release directories consuming ~2.0 GiB. Before os1 upgrade, preserve backups/current-link evidence, retain current + known rollback release, and remove only positively verified unreferenced releases; do not blind-prune. Other nodes have adequate current headroom.
- Production remains unchanged; SentinelX remains ON; Task 9 is not started. `RELEASE_READY=NOT_VERIFIED`: source/package gates are current, but the final docs/source HEAD still requires one fresh whole-branch Codex review with no new current BLOCKER/IMPORTANT plus the controlled Hub+4-agent live matrix.
- **FIRST UNEXECUTED STEP:** commit/push this canonical c118 RC/review/preflight checkpoint, request exactly one fresh whole-branch Codex review against that resulting exact HEAD, and inspect only findings reproducing there. If that gate is clean, take the documented pre-cutover backups, resolve os1 disk headroom conservatively, and begin Hub-private-first controlled rollout from `docs/M7_DAILY_MATRIX.md`. No production rollout while the fresh review is open.

## 2026-09-22 CTO continuation — post-re-review quarantine fix + RC rebuilt

- Fresh Codex whole-branch re-review of exact PR HEAD `ee73755420ec481aaeaec52c7dc14c64929a6d1f` found one new current P1: a `coordinator.apply()` exception after signed authorization delivery could persist active `unknown` without `POLICY_APPLY_AUTHORIZATION_QUARANTINE_REASON`, allowing reconnect reconciliation to release the mutation lock before the still-valid envelope expired.
- TDD RED reproduced both the ordinary coordinator-exception path and its terminal-audit-recovery fallback on Python 3.12 and 3.13 (`2 FAIL` x2). Source fix is pushed as `03d1128ee53f2ed1c117e0fbf2d4b27774458192` (`fix(policy): quarantine coordinator exceptions`): both paths now persist the authorization-quarantine reason, normal exception schedules reconciliation only after authorization expiry + clock skew, and audit-failure fallback uses the existing quarantine-aware recovery/scheduler helper.
- Fresh verification on the fixed source: focused `2/2 PASS` x2; affected policy-control/storage/integration `81/81 PASS` x2; full source `912/912 PASS` on Python 3.12 and `912/912 PASS` on Python 3.13. `pip check` x2, root-context compileall x2, `systemd-analyze verify` and `git diff --check` PASS; only known Starlette/httpx + AnyIO deprecation warnings and unrelated Veeam `/var/run` warning remain.
- Codex thread `4067698023` was replied to with exact RED→GREEN evidence and resolved. Because source changed again, RC `2e0f425...` / SHA-256 `c6bd6f6d...f805b` is SUPERSEDED and MUST NOT be deployed.
- Current deterministic RC is exact source `03d1128ee53f2ed1c117e0fbf2d4b27774458192`: `sentinel-bs-03d1128ee53f-linux-x86_64.tar.gz`, size `49,500,172` bytes, SHA-256 `e5472bf6271d3ce980de7a3c566dbbde0f3d736f71e33d2a8dc53ce9b002b1b4`; A/B byte-identical. Manifest verify PASS with exact 40-SHA and 4775 entries. Offline Hub install PASS with `current` on exact release and Policy Manager OFF; packaged Hub/Agent CLI smoke PASS. The first offline install invocation incorrectly passed the archive file rather than the verified release directory and failed before installation; the corrected documented invocation passed.
- Production remains unchanged on old releases; Policy Manager OFF; SentinelX ON; Task 9 not started. `RELEASE_READY=NOT_VERIFIED` until one fresh whole-branch re-review of the new docs/source HEAD has zero current BLOCKER/IMPORTANT findings and the controlled real Hub+4-agent daily matrix passes.
- **FIRST UNEXECUTED STEP:** commit/push this canonical `03d1128...` RC checkpoint, request exactly one fresh Codex whole-branch review against that resulting HEAD, and inspect only findings reproducing there. Do not perform production rollout while review is open.

## 2026-09-22 CTO continuation — fresh Codex findings fixed + current RC rebuilt

- Fresh independent Codex whole-branch review was completed against exact PR HEAD `220b33ca223cf53b0fc9a9b5cd4aa958673e1923`. It reported two current actionable findings: lifecycle-update timeout contraction (P1/IMPORTANT; Hub 120s → normal Agent policy clamp as low as 60s → root installer allowed 300s) and unbounded aggregate `host_git add` work (P2; unlimited path count/aggregate bytes and timeout reset per subprocess). No production mutation was performed.
- Both findings were reproduced by TDD RED on Python 3.12 and 3.13, then fixed in pushed source commit `2e0f42520be9f661a7b6538c5b1889d3be243ba7` (`fix(lifecycle): bound update and git add work`). Lifecycle now uses one shared contract: installer budget 300s and end-to-end lifecycle operation budget 420s across Hub dispatch, Agent dedicated lifecycle route and privileged-helper response wait; normal policy timeout no longer truncates this dedicated root update operation.
- `host_git add` now rejects more than 128 paths before spawning Git, caps aggregate staged file bytes to the existing request `max_read_bytes`, and uses one monotonic operation deadline whose remaining budget is passed to object-format lookup, tracked-delete checks, each `hash-object` and final `update-index`. Deadline exhaustion returns bounded `timed_out/timeout` before another subprocess starts.
- Fresh verification for the fix: focused regression `7/7 PASS` x2; affected lifecycle/executor/helper/job/broker gate `135/135 PASS` x2; canonical full source gate under read-only root context `910/910 PASS` on Python 3.12 and `910/910 PASS` on Python 3.13. The non-root full-suite/compileall attempt hit only the intentional `0750 root:root` break-glass script and is classified ENVIRONMENT-only; permissions were not changed. `pip check` x2, root-context compileall x2, `systemd-analyze verify`, staged/current `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecation warnings and unrelated Veeam legacy `/var/run` warning remain.
- Both fresh Codex review threads were replied to with exact RED→GREEN evidence and resolved. Because source changed, the earlier `1f7ee5f...` release artifact is SUPERSEDED and MUST NOT be deployed.
- Current deterministic release candidate is built from a clean exact-SHA clone of `2e0f42520be9f661a7b6538c5b1889d3be243ba7`: `sentinel-bs-2e0f42520be9-linux-x86_64.tar.gz`, size `49,500,188` bytes, SHA-256 `c6bd6f6d17516c3f0e7baf0d7d7b8afbccff837b0c4f36c15053d2d5c25f805b`. A/B archives are byte-for-byte identical. Manifest verify PASS with exact 40-SHA and 4775 entries; offline Hub install PASS with `current` on exact release, Policy Manager default OFF, packaged Hub/Agent CLI smoke PASS.
- Current-source static/security gate is fresh: production TODO/FIXME/PLACEHOLDER scan PASS; unsafe Jinja `|safe` PASS; actual external asset-reference scan PASS (vendored local `htmx.min.js` content is not treated as a CDN reference); MCP contract `2/2 PASS` x2 and remains exactly 10 public tools with no policy/trust/rotation/authority mutation MCP surface.
- Production remains unchanged on old releases; Policy Manager OFF; SentinelX ON; `features.lifecycle_update` not enabled in production profiles. `RELEASE_READY=NOT_VERIFIED` because a fresh whole-branch re-review of the post-fix final docs/source HEAD and the controlled real Hub+4-agent daily matrix are still open.
- **FIRST UNEXECUTED STEP:** commit/push this canonical fix/RC checkpoint, request exactly one fresh Codex whole-branch review against the resulting exact HEAD, and inspect only new current-head findings. If current BLOCKER/IMPORTANT is zero, proceed to controlled rollout preparation from `docs/M7_DAILY_MATRIX.md`; otherwise fix by TDD and rebuild the exact artifact again. Task 9/SentinelX-off does not begin yet.

## 2026-09-22 CTO continuation — exact-head release/package gate complete

- Exact release source: `1f7ee5f5b8b8aa5b67fd27c19fc5c1ff67de5933`. Fresh full source verification on that exact HEAD: Python 3.12 `906/906 PASS`, Python 3.13 `906/906 PASS`; only known Starlette/httpx and AnyIO deprecation warnings. `pip check` x2, compileall x2 with fresh external caches, `systemd-analyze verify` and `git diff --check` PASS; only unrelated existing Veeam legacy `/var/run` warning.
- Static/security gate on exact HEAD: no production TODO/FIXME/PLACEHOLDER markers after a root-readable scan; panel templates/static contain no external CDN URL or unsafe Jinja `|safe`; AST confirms exactly 10 public MCP tools and no policy/trust/rotation MCP mutation tool.
- Deterministic release A/B built from a clean temporary local clone of exact HEAD, intentionally leaving the feature worktree's untracked `.bak.*` / `.sentinel-edit-backups/` untouched. Archive: `sentinel-bs-1f7ee5f5b8b8-linux-x86_64.tar.gz`, size `49,499,706` bytes, SHA-256 `ba7f0a9befbac78ead3e58e05f7294e82853d6cc894beaa06d160d3374c528b8`. A and B are byte-for-byte identical (`cmp` PASS).
- Packaged manifest verify PASS before installation: exact release id `1f7ee5f...`, 4775 manifest entries. Offline Hub install into a temporary root PASS: `current` points to exact 40-SHA release, generated `hub.env` keeps Policy Manager OFF, packaged `sentinel-bs-hub --help` and `sentinel-bs-agent --help` PASS. No live systemd or production state was touched.
- Non-product build attempts were explicitly not counted as release failures: direct-file invocation lacked package import context; feature worktree correctly failed the builder clean-worktree gate because preserved backup files are untracked; one background wrapper timed out only after both final archives had already completed. Final verification above uses the completed exact artifacts and clean-clone source.
- Task 8 release/package/static gate is CLOSED. Remaining Task 8 gates are: (1) fresh independent whole-branch Codex review with no current BLOCKER/IMPORTANT and (2) controlled current-release Hub+4-agent live daily matrix from `docs/M7_DAILY_MATRIX.md`. Production remains on old releases and was not mutated. `RELEASE_READY=NOT_VERIFIED`.
- **FIRST UNEXECUTED STEP:** commit/push this release-gate checkpoint, request one fresh Codex whole-branch review at the resulting exact HEAD, then inspect the resulting review. If external review remains unavailable/quota-blocked, treat that as a REAL_BLOCKER for production rollout; do not substitute self-review. SentinelX remains ON and Task 9 does not begin.

## 2026-09-22 CTO continuation — Task 8 real 4-host daily-matrix preflight

- Canonical preflight/runbook: `docs/M7_DAILY_MATRIX.md`. This pass was read-only; no deployment, config mutation, Policy Manager enable or SentinelX disable was performed.
- Fresh production baseline: CT103 Hub healthy on release `e1513975c3657707d6e998835d7eba01b90201a8`; Proxmox/os2/Franek Agents are on `54f6ae02860a1bc6170fb9b37da2ca5f6de4105c`; os1 is on `e1513975...`. All four `sentinel-bs-agent` services are active and Hub DB freshly reports `proxmox`, `franek`, `os1`, `os2` online.
- Current Task-8 docs/source HEAD `04ac9af9023ea4a2f07f0b9052444b108adbbeb3` is therefore not live: Hub/os1 are 84 branch commits behind; Proxmox/os2/Franek 105 commits behind. The current production Hub DB predates telemetry columns, so current-head telemetry/release-alignment acceptance cannot honestly be claimed on this deploy.
- Persistent-config preservation creates a required rollout step. Proxmox/os2/Franek live config bytes still exactly match their old `54f6ae...` source profiles. os1 live config is older than its installed `e1513975...` source profile (no playbooks/security section and `script_run=true`). Current source profiles are intentionally stricter and have different hashes. Binary upgrade will preserve these old live configs by design; current-profile migration must therefore be deliberate and reversible, not silently performed by installer.
- Policy Manager enable prerequisites are incomplete: signing seed exists and has the expected root/group/mode/32-byte shape, but `/etc/sentinel-bs/panel-owner-subjects.json` and `/etc/sentinel-bs/panel-csrf.secret` are missing and `SENTINEL_BS_PANEL_PUBLIC_ORIGIN` is empty. Policy Manager remains correctly OFF. Panel Cloudflare Access itself is configured and operational after the CT104 trusted-proxy repair.
- Ruling: Task 8 real daily matrix remains OPEN and must be run only after an exact reviewed current release is deliberately rolled out. Old-release success is baseline evidence only. Controlled order is independent review → deterministic exact artifact → backups → Hub private-first upgrade → one Agent pilot then fleet → provision PM prerequisites → disabled-mode smoke → restrictive config apply + fresh-attested rollback → deliberate remaining profile migrations → complete 4-host Operations/Work matrix. SentinelX stays available until Task 9.
- Initial current-head release A/B build attempts were stopped before artifact creation by safety gates: first invocation lacked repo-root module path; second correctly refused a dirty Git worktree after this preflight doc was created. Re-run only after this docs checkpoint makes the worktree clean.
- **FIRST UNEXECUTED STEP:** from the clean post-preflight HEAD, build current release twice with portable CPython 3.12.14, require byte-identical archives, manifest/package/offline smoke, then continue non-production Task 8 gates. Production rollout remains blocked on independent exact-head review and explicit controlled rollout readiness.

## 2026-09-22 CTO continuation — Task 8 SentinelX parity matrix closure

- Exact pushed parity commit: `bd9279200e46a029da3c16f63f591891b2385353` (`test(m7): pin SentinelX parity matrix`) on `feature/m5b-policy-manager`. Canonical matrix: `docs/M7_SENTINELX_PARITY.md`; enforcement: `tests/test_m7_product_acceptance.py`.
- Live SentinelX reference was read directly from `blackserv`: `sentinelx-cloud-core.service`, `/etc/sentinelx/config.yaml`, 149 command patterns, `/` with `rw`, services `nginx`, `docker`, `sentinelx-cloud-core`, and 13 named playbooks. Sentinel_BS was compared against its exact 10-tool public MCP surface, current runtime/lifecycle/trust primitives and all four production source profiles.
- Every matrix row has a final disposition only: `PASS` where an equivalent or safer bounded Sentinel_BS workflow exists, or `INTENTIONAL-NONPARITY` where broad reference defaults are deliberately not copied. Intentional non-parity includes root-wide `rw`, broad shell/SSH/package/network defaults, public drop.pensa.ar transfer, destructive Git history/remote operations, and globally pre-authorized Docker/nginx/diagnostic policy. These remain opt-in policy or are replaced by narrower deterministic workflows.
- Verification on exact matrix tree: initial TDD RED `2 FAIL / 2 PASS` x2 because the canonical matrix file did not exist; focused GREEN `4/4 PASS` x2; full source `906/906 PASS` on Python 3.12 and `906/906 PASS` on Python 3.13; `pip check` x2, compileall x2 with fresh external caches, `systemd-analyze verify` and `git diff --check` PASS. Only known Starlette/httpx + AnyIO deprecations and the unrelated Veeam legacy `/var/run` warning remain.
- This closes Task 8 source parity disposition only. It does NOT prove the real Hub+4-agent daily matrix, current-branch rollout, independent exact-head review or SentinelX-OFF cutover. Production remains unchanged, Policy Manager OFF, `RELEASE_READY=NOT_VERIFIED`.
- **FIRST UNEXECUTED STEP:** Task 8 real Hub+4-agent daily matrix preflight. Re-read current production Hub/Agent release ids, 4/4 connectivity, capabilities and safe operator paths. Determine which checks are valid on the currently deployed release and which require a controlled current-source rollout; do not deploy merely to advance the checklist.

## 2026-09-22 CTO continuation — deterministic A/B + offline lifecycle acceptance closure

- Exact pushed acceptance commit: `b8a7b471d0be750a8565cd14fbdc6bd7d3bab07b` (`test(release): pin offline A/B lifecycle`) on `feature/m5b-policy-manager`. This slice changes tests only; production/runtime code is unchanged.
- Agent offline A/B acceptance pins deterministic install A → upgrade B → rollback/reactivate A → reactivate B while preserving exact bytes of config, env, identity, root attestation key, policy-authority pin, host id and trust-generation metadata. Both exact 40-SHA release directories remain installed.
- Hub offline A/B acceptance pins the same A → B → A → B lifecycle while preserving Hub environment and durable DB bytes. No network, SentinelX or live Hub/Agent runtime is required for these acceptance paths.
- Verification on the exact current tree: focused offline A/B `2/2 PASS` on Python 3.12 and `2/2 PASS` on Python 3.13; affected installer/release/lifecycle/break-glass bundle `145/145 PASS` x2; full source `902/902 PASS` x2. `pip check` x2, compileall x2 with fresh external caches, `systemd-analyze verify` and `git diff --check` PASS. The only systemd output is the pre-existing Veeam `/var/run/veeamservice.pid` legacy-path warning.
- Task 7 source acceptance is now complete: terminal lifecycle, exact release visibility/update, credential recovery, attestation rotation, policy-authority rotation, independent break-glass recovery and deterministic offline A/B rollback/reactivation are all pinned. Destructive physical host purge remains intentionally omitted because the accepted lifecycle is soft revoke with retained audit/history; add purge only if a product requirement explicitly demands erasure.
- Production mutation: NONE. Current feature branch is not deployed; Policy Manager remains OFF; `features.lifecycle_update` production profiles remain unchanged. `RELEASE_READY=NOT_VERIFIED`; independent exact-head Codex review and live rollout gates remain open.
- **FIRST UNEXECUTED SOURCE STEP:** Task 8 — build the exact SentinelX-vs-Sentinel_BS parity matrix from current reference config/features, marking each row `PASS` or `INTENTIONAL-NONPARITY` with rationale. Do not deploy merely to advance the matrix; real 4-host/live rollout remains a later gate.

## 2026-09-22 CTO continuation — independent break-glass recovery acceptance closure

- Exact pushed acceptance commit: `b14f829001940847c9ecd9c0aa81552f18e41db4` (`test(release): pin independent break-glass recovery`) on `feature/m5b-policy-manager`. Production code was unchanged; this slice adds acceptance evidence for the already-installed standalone root-only break-glass toolset.
- Hub recovery is proven without SentinelX, MCP, network, or a working Hub runtime: the installed `/usr/local/lib/sentinel-bs-breakglass` copy rejects a corrupted current release, verifies an exact installed 40-SHA previous release manifest, atomically reactivates it via `reinstall-release`, and then passes `check`. Audit JSONL records failed check → successful reinstall → successful check and contains only bounded action/result/role/release id fields.
- Agent recovery is proven for a bad but structurally intact installed release without SentinelX: after A→B install, B is made manifest-invalid while its current validator runtime remains available; standalone break-glass rejects B, reactivates verified A under the policy transaction lock, preserves Agent config bytes, and passes post-recovery check. This preserves the existing rollback safety rule that the current hardened Agent runtime validates file-path authorization before switching to an older parser.
- Explicit fail-closed boundary retained: if the current Agent release runtime itself is physically destroyed (for example `current/venv/bin/python` missing), rollback does not bypass the current-runtime file-path safety validation. That case is intentionally NOT treated as automatically recoverable because weakening it could permit rollback to widen file policy authorization.
- Verification: Hub standalone recovery `1/1 PASS` x2; Agent standalone recovery `1/1 PASS` x2; complete break-glass tests `9/9 PASS` x2; affected release/break-glass bundle `116/116 PASS` x2; full source `900/900 PASS` on Python 3.12 and `900/900 PASS` on Python 3.13; `git diff --check` PASS. The immediately preceding unchanged production source hygiene (`pip check`, compileall, systemd verify) remains valid.
- Production mutation: NONE. Current feature branch is not deployed, Policy Manager remains OFF, `RELEASE_READY=NOT_VERIFIED`.
- **FIRST UNEXECUTED SOURCE STEP:** deterministic A/B + offline install/upgrade/rollback lifecycle acceptance. Audit existing installer/release tests first; add only missing acceptance coverage unless a real implementation gap is proven.

## 2026-09-22 CTO continuation — Task 7C2b Hub policy-authority rotation source closure

- Repo/worktree/branch: `llipinsk82-rgb/Sentinel_BS`, `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-policy-manager`, `feature/m5b-policy-manager`. Exact pushed branch HEAD independently verified through GitHub: `f9f46eb70c3686108edf29f012ccb7baea2cd546` (`feat(trust): complete authority rotation campaign`). Intentional `.sentinel-edit-backups/` and `.bak.*` remain untracked recovery material; never reset/clean/delete them.
- 7C2b is **SOURCE_COMPLETE**. Commits: implementation plan `523b9d396cd0a3310e9c13ed94ad5b9b444fbff2`; strict authority V1 protocol/token `39f48e6f49bb4396cf4dabde744c6d1d7e35674a`; durable campaign state + bounded Hub key store `503900b9db22ef2c8dc85063b0d4d3ffa48310ef`; per-host Policy Manager signer selection `fdac3bd208d7fbf610901d07d70d0ce97bfaec85`; Hub authority rotation service/API/root CLI/dynamic enrollment `722d1b3218fbb9d6872db7c141385c16ddd827e3`; root-safe Agent authority-pin lifecycle/CLI `1beed977b877d717c61d1d8363c7d60048b5f6da`; final mixed-fleet/restart/installer acceptance `f9f46eb70c3686108edf29f012ccb7baea2cd546`.
- Implemented campaign contract: one DB-canonical authority plus at most one staged next signer; each host persists monotonic `authority_generation`; ordinary Policy Manager review/apply selects the signer only from the host's persisted `authority_key_id`; stale old confirmation is rejected after host cutover; apply-start and authority activation are transactionally fenced. Previous Hub seed is recovery-only and is never present in the ordinary signer map.
- Root/operator flow is staged and fail-closed. `aur1` mutation token TTL is `1..600s`; host root attestation signs request/activation/abort/status proofs; the current/old Hub authority signs the staged authorization; post-activation acceptance is read-only, requires a fresh live root-attested policy state and is signed by the new authority. Agent credential, browser owner auth and MCP auth cannot create or advance authority trust rotation. Public MCP remains exactly 10 tools and exposes no trust/authority/campaign operation.
- Crash/restart semantics are pinned: DB canonical key id is authoritative. If DB promotion commits before seed filenames normalize, restart loads only the new canonical signer from `*.next.seed`; rerun normalization produces `current=new`, `previous=old`, `next` absent. Previous seed retirement is explicit and refuses unsafe campaign/reference/mismatch states.
- Final acceptance found and closed one real gen2 binding bug: after canonical promotion, new trusted enrollment and trust migration originally stored the new authority key id with `authority_generation=1`. Storage now derives canonical generation atomically from `authority_campaign_state` in the same bind transaction; stale key id fails closed. Regression proves both direct enrollment and legacy trust migration persist generation 2.
- Mixed-fleet acceptance also pinned an important campaign rule: a new trusted enrollment while a campaign is staged intentionally pins the still-canonical old authority and therefore becomes another host that blocks campaign promotion until it too rotates. Promotion never skips such a host. Terminal revoked hosts do not block and their outstanding rotations are invalidated.
- Final 7C2b evidence on exact source: mixed-fleet/promotion-fence `2/2 PASS` x2; gen2 enrollment/migration `1/1 PASS` x2; installer pending/previous trust preservation `2/2 PASS` x2; exact MCP surface `1/1 PASS` x2; focused 7C2b gate `36/36 PASS` x2; affected regression `359/359 PASS` x2; full source `898/898 PASS` on Python 3.12 and `898/898 PASS` on Python 3.13. `pip check` x2, compileall x2 with external pycache, `systemd-analyze verify`, staged/current diff checks PASS. Known Starlette/httpx + AnyIO deprecations and unrelated legacy `/var/run/veeamservice.pid` warning only.
- Security self-review on the exact source is clean: mutation requires token + host-attestation proof; mutation TTL is enforced before idempotent state return; status/accept do not advance rotation state; keyring is max two signers only during staged campaign; previous is never ordinary signer; promotion requires every non-terminal trusted host target-aligned, no issued/staged authority rotation and no active/uncertain policy apply; audit contains IDs/generations/key ids only, never token/seed/signature/credential/security-file content.
- Production state is unchanged by 7C2b: feature source is **NOT deployed**, Policy Manager remains OFF, production `features.lifecycle_update` remains unchanged. `RELEASE_READY=NOT_VERIFIED`; local source verification is not an independent exact-head release approval.
- The earlier CT104 migration incident remains resolved: panel trusted proxy points to CT104 `192.168.1.201/32`; CT103 UFW has exact Agent `/32` allows; final fleet was confirmed **4/4 online**; `bs-port` remains `IN SYNC` for public NAT/FORWARD.
- **FIRST UNEXECUTED SOURCE STEP:** continue Task 7 with the remaining independent break-glass release-recovery acceptance and deterministic A/B + offline install/upgrade/rollback lifecycle acceptance. Do not deploy current branch merely to advance M7; controlled rollout remains a later release gate.

## 2026-09-21 CTO continuation — Task 7C2a host-attestation rotation source closure + CT104 incident fix

- Repo/worktree/branch: `llipinsk82-rgb/Sentinel_BS`, `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-policy-manager`, `feature/m5b-policy-manager`. Exact pushed branch HEAD independently verified through GitHub: `2379cbb0c91af20e84dae717cfe570676536efac` (`feat(trust): complete attestation key rotation`). Intentional `.sentinel-edit-backups/` and `.bak.*` remain untracked recovery material; never reset/clean/delete them.
- 7C2a is **SOURCE_COMPLETE**. Commits: protocol `cd98dadf8d8db4cbffbb6fecc2e1ba7cd2d2ca57`; durable generation/storage ledger `5e3156b7759a69238e6c1b609fbb5dfaa09a0ac7`; Hub service/API/CLI/audit `ae9d93fdd3d2a28f279568c0d9f6d72254eff696`; root-safe Agent rotation/crash recovery `38149fab233c1d2181e01d35da05e634f07d23db`; final acceptance `2379cbb0c91af20e84dae717cfe570676536efac`.
- Implemented contract: current/old root attestation signs stage; pending/new root key proves activation; Hub CAS advances `attestation_generation` exactly `+1`; mutation token TTL is `1..600s` and exact retries stop after expiry; signed new-key status is read-only and supports lost-response/crash recovery; revoke/terminal state aborts outstanding rotations; Agent credential alone cannot mint/stage/activate/abort/replace trust. Public MCP surface remains exactly 10 tools.
- Task 4 self-review closed three real filesystem/crash gaps before source closure: descriptor-safe revalidation after abort race, orphan `attestation.next.key` before receipt, and interrupted promotion between previous-key persistence and active-key rename. `promotion_started` resumes via new-key signed status and never restages the retired old key.
- Final Task 5 acceptance: attestation cutover/retry/reload `3/3 PASS` x2; exact MCP 10-tool surface `1/1 PASS` x2; generation-2 ordinary policy rejects retired generation-1 key `1/1 PASS` x2; focused 7C2a gate `46/46 PASS` x2; affected regression gate `193/193 PASS` x2; full source `854/854 PASS` on Python 3.12 and `854/854 PASS` on Python 3.13. `pip check` x2, compileall x2, `systemd-analyze verify`, current/staged diff checks PASS. Only known Starlette/httpx + AnyIO deprecation warnings and unrelated systemd legacy `/var/run/veeamservice.pid` warning remain.
- Security self-review on the exact source state is clean: no Agent credential trust authority; old-key stage/new-key activation fencing intact; token expiry checked before exact mutation retry; status cannot mutate state; revoke invalidates issued/staged rotations; audit/log payload contains IDs/generations/key IDs only, never token/signature/private seed.
- Source branch is **NOT deployed** and Policy Manager remains OFF. `RELEASE_READY=NOT_VERIFIED`; independent exact-head external release review is still not available as approval. Next trust slice is **7C2b staged Hub policy-authority rotation campaign**; after that remain independent break-glass recovery, deterministic A/B + offline lifecycle acceptance and controlled rollout.
- Operational incident during this session: after the prior reverse-proxy migration to CT104 (`192.168.1.201`), `hub.blackserv.eu/panel/` returned `403 {"detail":"forbidden"}` because CT103 still trusted the old proxy `192.168.1.100/32`. Verified history showed old proxy requests `200 OK` before migration and CT104 requests `403` immediately after migration. Production `/etc/sentinel-bs/hub.env` was corrected so both `SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS` and `SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS` now trust only `192.168.1.201/32`; backup: `/etc/sentinel-bs/hub.env.pre-ct104-trust-20260921T200517Z`. Hub restarted healthy and panel returned `200` after Cloudflare Access login.
- The same migration had left CT103 UFW `8780/tcp` allowing only CT104 and os2, so os1/franek/proxmox could not reconnect after Hub restart. Exact `/32` allows were added for os1 `192.168.0.100`, franek `192.168.2.100`, proxmox `192.168.1.254`; existing os2 `192.168.1.100` and CT104 `192.168.1.201` remained. Offline Agent services were restarted only after TCP reachability was verified. Final Hub sockets/DB: **4/4 online** (`blackserv.eu`, `franek`, `os1.blackserv.eu`, `os2.blackserv.eu`). `bs-port` remains `IN SYNC`; it manages public DNAT/FORWARD, not these internal Agent→CT103 connections.
- **FIRST UNEXECUTED SOURCE STEP:** begin 7C2b with a read-only audit of current Hub policy-authority signing/pinning/key-id selection and the 7C2 design. Implement staged per-host authority rotation only under a dedicated TDD plan; no global big-bang signer swap and no ordinary dual-trust fallback. Do not deploy merely to advance M7.

## 2026-09-21 CTO continuation — Task 7C2 trust-rotation design/plan checkpoint

- Repo/worktree/branch unchanged: `llipinsk82-rgb/Sentinel_BS`, `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-policy-manager`, `feature/m5b-policy-manager`. Intentional `.sentinel-edit-backups/` and `.bak.*` remain untracked recovery material; do not reset/clean/delete them.
- 7C1 remains source-complete at `fc32bc15e07640802eebaf1bf48f54f3a8981da2`; prior docs checkpoint `c1e07938639674c786158bbd751c030055cebe5e`; production remains untouched and `RELEASE_READY=NOT_VERIFIED`.
- Read-only 7C2 audit confirmed current M5B-1 trust is deliberately immutable: one root-only host attestation key, one pinned Hub policy-authority public key on Agent, one Hub signing seed, and DB `authority_key_id` matching. A direct/global key swap would strand offline/failed hosts; generic dual-trust would widen ordinary policy trust. Both are rejected.
- Approved architecture is staged per-host rotation with durable monotonic generations, strict signed V1 control objects, replay protection, bounded overlap only inside the exact rotation record, root filesystem invariants and no new MCP/public shell surface. 7C2 is split into independent source slices: **7C2a host-attestation rotation first**, then **7C2b Hub policy-authority campaign**.
- Exact pushed design commit: `5d9809963014b0f5f50b95da67804f9fc2d495b8` (`docs: design staged trust rotation`), file `docs/superpowers/specs/2026-09-21-m7-trust-rotation-design.md`.
- Exact pushed 7C2a implementation-plan commit: `db00d8773b046bdc10dbad51290c5a98d8a1f3b4` (`docs: plan attestation trust rotation`), file `docs/superpowers/plans/2026-09-21-m7-7c2a-attestation-rotation.md`. Plan self-review fixed one initial omission by adding explicit signed pre-activation abort and explicit unchanged 10-tool MCP acceptance.
- 7C2a planned contract: combined short-lived `atr1.<rotation_uuid>.<secret>` token; old/current attestation key must sign stage; new pending key must prove possession for activation; SQLite CAS advances `attestation_generation` exactly by one; signed status proof enables crash/lost-response recovery without a live mutation token; root pending key/receipt/previous-key files are strict, locked, atomic and fsynced; revoke/terminal state fails closed; mutation retry TTL applies even after consumption; old key stops authenticating ordinary state after activation.
- **No 7C2 production code has been implemented yet.** No 7C2 tests have been claimed PASS. Current checkpoint is docs/design/plan only.
- **FIRST UNEXECUTED STEP:** after human review of the newly created 7C2a plan, execute Task 1 with TDD: create failing dual-runtime strict-model/token tests in `tests/test_policy_crypto.py`, confirm RED because `sentinel_bs_shared.trust_rotation` is absent, then implement the minimal shared rotation models/token helpers. Use the plan task-by-task; do not skip RED/GREEN or touch production.

## 2026-09-21 CTO continuation — Task 7C1 credential rotation/recovery source closure

- Exact pushed source commit: `fc32bc15e07640802eebaf1bf48f54f3a8981da2` (`feat(lifecycle): add credential recovery`) on `feature/m5b-policy-manager`; GitHub remote was re-read after push and matches this exact SHA. Intentional `.sentinel-edit-backups/` and all `.bak.*` recovery files remain untracked and MUST NOT be reset/cleaned/deleted.
- 7C1 implements a maintenance-only credential recovery flow for an existing trusted non-terminal host. Hub mints a host-scoped token with TTL `1..600s`; recovery additionally requires a valid Ed25519 signature from the existing root-owned attestation key over a domain-separated host+token message. `host_id`, attestation binding and authority trust remain unchanged; only the credential hash rotates atomically.
- The Hub stores only the token hash plus an AES-GCM encrypted exact-retry result blob and the committed credential hash. Plaintext token/new credential are not persisted or audited. Successful recovery closes the old active Agent session with policy code `1008`, exposes the new credential only in the HTTPS response with `Cache-Control: no-store`, and emits a redacted `credential_recover` audit event containing only the attestation key id. The Agent root CLI verifies identity/trust host binding, preserves the identity file owner and mode `0600`, writes atomically, and restarts the Agent unless explicit `--no-systemctl` is used.
- Terminal-state fencing remains fail-closed: `DISABLED`/`REVOKED` hosts cannot mint or consume recovery tokens, and revoke consumes outstanding tokens while clearing retry blobs/result hashes. Old credential reconnect is rejected after rotation; the new credential is accepted.
- CTO security self-review found one real post-implementation gap before commit: a consumed recovery token could retrieve the exact committed retry blob after its original TTL because the storage path checked `consumed_at` before `expires_at`. TDD reproduced this as RED `1/1 FAIL` on both Python 3.12 and 3.13. Minimal fix moved expiry validation ahead of consumed-retry handling; the new expiry regression is GREEN `1/1` on both runtimes and the committed credential remains unchanged after an expired retry attempt.
- Final verification on the exact source state before commit: credential-recovery focused gate `10/10 PASS` on Python 3.12 and `10/10 PASS` on Python 3.13; affected enrollment/CLI/session/lifecycle/storage/runtime/trust/panel integration gate `127/127 PASS` on Python 3.12 and `127/127 PASS` on Python 3.13; full source gate `804/804 PASS` on Python 3.12 and `804/804 PASS` on Python 3.13. `pip check` x2, forced compileall x2 with bytecode redirected outside the worktree, `systemd-analyze verify deploy/systemd/*.service deploy/systemd/*.socket`, staged/current `git diff --check` all PASS. Only the two known Starlette/httpx + AnyIO deprecation warnings remain.
- Production mutation: NONE. CT103 and the fleet remain on the prior production release; current feature branch/7C1 is NOT deployed. Independent exact-head external review/release gate is still not available as release approval; `RELEASE_READY=NOT_VERIFIED`.
- Task 7 remains OPEN. **NEXT source slice: 7C2 authority-trust rotation** — audit the existing immutable attestation/authority trust primitives first, then design and TDD a bounded staged rotation that cannot replace trust using only the Agent credential and cannot strand a host between old/new authority. After 7C2, remaining Task 7 work is independent break-glass release recovery, deterministic A/B + offline install/upgrade/rollback acceptance and controlled live rollout. Do not deploy merely to advance the plan.

## 2026-09-21 controlled session handoff — Task 7C1 credential rotation/recovery DIRTY checkpoint

- Repo: `llipinsk82-rgb/Sentinel_BS`; worktree: `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-policy-manager`; branch: `feature/m5b-policy-manager`. Verified pre-handoff local HEAD = origin = `e5ee327430d74f597c3e937703c4d80aabc3c7ca` (docs checkpoint following Task 7B2 source closure). This HANDOFF update is docs-only; after its commit/push the next chat MUST re-read actual HEAD/origin before touching the dirty worktree.
- Current work in progress is **Task 7C1 credential rotation/recovery** and is intentionally **DIRTY / UNCOMMITTED / NOT FULLY VERIFIED**. Do not reset, clean, checkout, stash, or delete recovery files. `.sentinel-edit-backups/` and all `.bak.*` remain intentional recovery material.
- Exact non-recovery dirty set at controlled handoff: modified `agent/sentinel_bs_agent/identity.py`, `agent/sentinel_bs_agent/main.py`, `agent/sentinel_bs_agent/runtime.py`, `hub/sentinel_bs_hub/app.py`, `hub/sentinel_bs_hub/enrollment.py`, `hub/sentinel_bs_hub/main.py`, `hub/sentinel_bs_hub/panel/routes.py`, `hub/sentinel_bs_hub/storage.py`, `tests/test_agent_cli.py`, `tests/test_authenticated_agent_ws.py`, `tests/test_enrollment.py`, `tests/test_hub_cli.py`, `tests/test_panel_lifecycle.py`; new untracked source file `shared/sentinel_bs_shared/credential_recovery.py`.
- Verified design/ruling for 7C1: recovery is maintenance flow for an existing trusted non-terminal host. Hub mints a short-lived host-scoped one-time recovery token; request must additionally prove possession of the existing root-owned Ed25519 attestation key. Recovery keeps `host_id` and trust binding unchanged, atomically rotates only the credential hash, closes the old active session, and returns the new credential only in the HTTPS response. Exact retry after a lost response must return the same committed credential through an encrypted retry blob derived from the token; plaintext token/new credential must not be persisted or audited. `DISABLED`/`REVOKED` hosts must fail closed and revoke clears outstanding recovery results/tokens.
- Verified TDD evidence **before the later concurrent CLI/WS edits**: service/storage recovery tests initial RED `2/2 FAIL` (`credential_recovery` module absent) -> `2/2 PASS` on Python 3.12 and `2/2 PASS` on Python 3.13; public HTTP recovery endpoint initial RED `1/1 FAIL` with `404` -> `1/1 PASS` on Python 3.12 and `1/1 PASS` on Python 3.13. Those tests verified atomic rotation + exact retry, terminal-state fence, strict signed `/api/credential/recover`, old-session close and audit redaction at that checkpoint.
- **NOT_VERIFIED current dirty additions:** while the session was still active, the dirty tree advanced further with Hub CLI `token credential-recover`, Agent root `credential-recover` CLI/runtime/identity handling, websocket old-credential/new-credential acceptance coverage, Audit UI allowlist and related lifecycle tests. These later edits are present in the dirty set above but were NOT run through a focused dual-runtime gate in this controlled handoff, and there is NO fresh affected/full-suite/hygiene evidence for the current dirty tree. Do not infer PASS from the earlier 7C1 tests.
- Last completed clean source baseline remains Task 7B2: source `8dbb3de266bb5d50f8c1595c5596ea8451dae0b4`, docs checkpoint `e5ee327430d74f597c3e937703c4d80aabc3c7ca`; exact 7B2 evidence `179/179 focused x2`, `257/257 affected x2`, `794/794 full x2`, hygiene PASS. Production mutation since then: NONE. CT103 remains on the prior production release; Policy Manager remains OFF; current branch/7C1 is NOT deployed. Independent exact-head Codex review/release gate remains quota-blocked; `RELEASE_READY=NOT_VERIFIED`.
- RED FLAG / UNKNOWN: current 7C1 dirty CLI/WS implementation may contain unfinished or incorrect behavior because it has not received the required focused/current-tree verification. 7C2 authority-trust rotation, independent break-glass release recovery, deterministic A/B + offline lifecycle acceptance and live rollout remain OPEN.
- **FIRST UNEXECUTED STEP:** do not implement anything else. First run the focused 7C1 tests for the current dirty tree on both Python 3.12 and 3.13, specifically the new credential-recovery cases in `tests/test_enrollment.py`, `tests/test_hub_cli.py`, `tests/test_agent_cli.py`, `tests/test_authenticated_agent_ws.py` and `tests/test_panel_lifecycle.py`. Read every failure, diagnose current code only, and preserve the dirty checkpoint. Only after focused GREEN may 7C1 proceed to affected/full gates, hygiene, commit/push and HANDOFF/Asana/PR sync.

## 2026-09-21 CTO continuation — Task 7B2 controlled Agent upgrade source closure

- Exact pushed source commit: `8dbb3de266bb5d50f8c1595c5596ea8451dae0b4` (`feat(lifecycle): add controlled agent upgrades`) on `feature/m5b-policy-manager`; local/origin matched immediately after push. Recovery `.bak.*` / `.sentinel-edit-backups/` remain intentionally untracked and MUST NOT be cleaned/reset/deleted.
- Added `features.lifecycle_update`, strict and default OFF. Enabling it is classified high-risk. The update path is internal lifecycle/job orchestration and does NOT add an 11th MCP tool. Owner-only Host Detail action requires lifecycle capability, subject-bound CSRF, literal `UPDATE <host_id>`, a strict archive SHA-256, and targets the exact currently running Hub release SHA.
- Update activation is deliberately separated from artifact transport: the deterministic release archive must already be pre-staged as `/var/tmp/sentinel-bs-<sha12>-linux-x86_64.tar.gz`. The root helper accepts only the strict release/hash request, rereads canonical root-owned policy for every request, and serializes lifecycle updates. The staged archive must be regular, single-link, exact owner/group, mode `0600`, <=256 MiB, exact SHA-256, bounded to <=20,000 regular files/directories and <=1 GiB extracted bytes; traversal, duplicate members, devices/FIFOs/hardlinks/symlinks and manifest/release mismatch fail closed.
- The helper invokes only the trusted installer from the actually running release. `tools/install.py upgrade` reuses verified install semantics and preserves Agent config/identity/trust/current environment rather than reconstructing policy. The helper switches `current` without restarting inside the job, sends success first, then exits after the response so socket activation can load the new helper; only after Hub receives `JOB_RESULT=success` does the Agent `execv` the canonical `current/venv/bin/sentinel-bs-agent`. Failed update never triggers restart. Running-release telemetry remains tied to the executable process, avoiding the pre-restart `current` race.
- Helper response timeout now honors the structured operation timeout (`None` keeps the prior 10s default; explicit requests clamp 10..300s), fixing the lifecycle update >10s case without regressing ordinary privileged operations. Concurrent lifecycle installs are serialized. Audit summary whitelists only `release_id` and `archive_sha256`; `lifecycle_update` is filterable in Audit UI.
- Canonical config bytes/digest intentionally changed because the new explicit default `features.lifecycle_update=false` is part of the strict config model. Golden canonical fixture SHA is now `dba9107433d56f98bf7baddc2e0b160d627834846094e62be72f88650ae2e750`. Treat this as rollout-sensitive expected config-revision/digest churn, not a hidden policy mutation.
- Verification: focused lifecycle/config/helper/panel/audit gate `179/179 PASS` on Python 3.12 and `179/179 PASS` on Python 3.13; affected 7B2b bundle `257/257 PASS` on Python 3.12 and `257/257 PASS` on Python 3.13; final exact full source gate `794/794 PASS` on Python 3.12 and `794/794 PASS` on Python 3.13. `pip check` x2, forced root-context compileall x2, `systemd-analyze verify deploy/systemd/*.service deploy/systemd/*.socket`, `git diff --check`, and staged diff check PASS. Known Starlette/httpx deprecation warnings only.
- Task 7 is still OPEN: artifact pre-staging/transport remains a release-pipeline concern; trust/credential rotation/recovery, independent break-glass release recovery, deterministic A/B + offline install/upgrade/rollback acceptance and live rollout remain unverified. Production mutation: NONE; CT103 remains on the prior production release; Policy Manager remains OFF; independent exact-head Codex review/release gate remains quota-blocked; `RELEASE_READY=NOT_VERIFIED`.
- NEXT safe source work: complete trust/credential rotation and recovery workflow, then pin independent break-glass release recovery and deterministic A/B/offline lifecycle gates. Do not enable `lifecycle_update` in production profiles or deploy current branch merely to advance the plan.

## 2026-09-21 CTO continuation — Task 7B1 exact release visibility

- Exact pushed source commit: `fd0bb87b25e96321ba0f387e744156eaab1a2a7f` (`feat(lifecycle): report exact release alignment`) on `feature/m5b-policy-manager`; local/origin matched immediately after push. Recovery `.bak.*` / `.sentinel-edit-backups/` remain intentionally untracked and MUST NOT be cleaned/reset/deleted.
- Added a strict shared runtime release detector for the canonical layout `/opt/sentinel-bs/current -> /opt/sentinel-bs/releases/<40-lowercase-hex SHA>`. It returns no release id for a non-symlink current path, noncanonical target, invalid SHA, missing target, or symlink escape outside the releases directory.
- Agent telemetry now publishes optional exact `release_id` as a strict 40-hex field. Host Detail/Dashboard compare Agent release SHA against the Hub runtime release SHA when both are available: same SHA = `aligned`; different SHA = `update available` plus `Agent release differs from Hub`. If exact release SHA is unavailable, the prior package-version comparison remains the backward-compatible fallback.
- This slice is visibility only. It does NOT fetch, install, activate, restart, or roll back a release; Task 7B2 safe config-preserving update action remains open.
- TDD evidence: focused release detector/telemetry/panel gate `4/4 PASS` on Python 3.12 and `4/4 PASS` on Python 3.13. Affected protocol/runtime/storage/panel/package gate `90/90 PASS` on Python 3.12 and `90/90 PASS` on Python 3.13. Final exact full source gate `765/765 PASS` on Python 3.12 and `765/765 PASS` on Python 3.13. `pip check` x2, forced root-context compileall x2, `systemd-analyze verify deploy/systemd/*.service deploy/systemd/*.socket`, `git diff --check`, and staged diff check PASS. Known Starlette/httpx deprecation warnings only.
- Task 7 remains OPEN. Production mutation: NONE; CT103 remains on prior production release; Policy Manager remains OFF; current branch is NOT deployed; independent exact-head Codex review/release gate remains quota-blocked; `RELEASE_READY=NOT_VERIFIED`.
- NEXT safe source work: Task 7B2. Reuse the deterministic manifest-verified installer/rollback semantics behind a structured, root-helper lifecycle update contract; preserve `/etc/sentinel-bs/config.yaml` and Agent identity/trust; no arbitrary shell/fetch bypass.

## 2026-09-21 CTO continuation — Task 7A fail-closed host revocation / soft decommission

- Exact pushed source commit: `ec0f48e03bc77a0fdafd36fdc275fd4a8c003af1` (`feat(lifecycle): add fail-closed host revocation`) on `feature/m5b-policy-manager`; local/origin matched immediately after push. Recovery `.bak.*` / `.sentinel-edit-backups/` remain intentionally untracked and MUST NOT be cleaned/reset/deleted.
- Audit found a real lifecycle fail-open: `HostStatus.DISABLED` / `HostStatus.REVOKED` existed in the model, but authenticated Agent websocket admission checked only credential hash and `HostRegistry.mark_online()` could unconditionally restore `ONLINE`. A terminal host could therefore reconnect with its old credential.
- Slice 7A closes the boundary at every layer: websocket HELLO rejects disabled/revoked hosts even with a matching old credential; the registry refuses online/heartbeat/capability mutations for terminal hosts and never changes them to reconnecting/offline; an already-connected session rechecks terminal state before every subsequent Agent message and closes with policy code `1008` instead of processing post-revoke traffic.
- Added `HostLifecycleService.revoke_host()`: storage transaction switches status to `REVOKED`, replaces the credential hash with a random tombstone and consumes all outstanding trust-migration tokens for that host; the current session is invalidated/closed; `host_revoke` audit records actor/result/status without publishing credential material. Repeated revoke is idempotent; unknown host is rejected.
- Host Detail exposes owner-only soft decommission when Cloudflare-authenticated panel lifecycle is enabled. The action is hidden from non-owners and terminal hosts, uses a dedicated subject-bound CSRF secret, and requires literal confirmation `REVOKE <host_id>`. `host_revoke` is also an allowed Audit filter. Physical DB deletion is intentionally NOT performed so historical host/jobs/audit evidence is preserved; destructive purge remains open only if explicitly required later.
- TDD evidence: initial backend lifecycle RED `6/6`; panel contract RED `3/3`; Hub wiring RED `1/1`; self-review race/audit RED `2/2`. Final focused lifecycle/panel gate `14/14 PASS` on Python 3.12 and `14/14 PASS` on Python 3.13. Affected auth/enrollment/storage/session/broker/panel/package gate `216/216 PASS` on Python 3.12 and `216/216 PASS` on Python 3.13 in the required root read-context. Final exact full source gate `761/761 PASS` on Python 3.12 and `761/761 PASS` on Python 3.13. `pip check` x2, forced compileall x2 with bytecode outside worktree, `systemd-analyze verify deploy/systemd/*.service deploy/systemd/*.socket`, `git diff --check`, and staged diff check PASS. Known Starlette/httpx deprecation warnings only.
- Task 7 remains OPEN. Production mutation: NONE; CT103 remains on prior production release; Policy Manager remains OFF; current branch is NOT deployed; independent exact-head Codex review/release gate remains quota-blocked; `RELEASE_READY=NOT_VERIFIED`.
- NEXT safe source work: Task 7B. Audit current release/version/install/rollback primitives and add version/update availability plus a safe config-preserving update action without creating arbitrary shell or bypassing deterministic release verification. Trust/credential rotation/recovery, independent break-glass acceptance and deterministic A/B/offline lifecycle gates remain open.

## 2026-09-21 CTO continuation — Task 6B2 bounded service health / Task 6 source closure

- Exact pushed source commit: `42cc8ac064ea4587f962aca6f0e20e5c6b633279` (`feat(telemetry): add bounded service health`) on `feature/m5b-policy-manager`; local/origin matched immediately after push. Recovery `.bak.*` / `.sentinel-edit-backups/` remain intentionally untracked and MUST NOT be cleaned/reset/deleted.
- Added strict nested service-health telemetry with at most 16 entries. Only policy-listed services that explicitly allow `is-active` are sampled. Checks reuse `OperationExecutor`; production rules are privileged, so they route through the existing `UnixPrivilegedClient` and the root-owned helper reloads/revalidates policy. No direct parallel `systemctl` escape path was added.
- Each check requests max 3s and collection concurrency is capped at 8; >16 eligible services are not scanned in this heartbeat and the payload sets `truncated=true`. Service output/stderr is not published. Only the service logical name plus a normalized bounded state (`active`, `inactive`, `failed`, transitional states, or `unknown`) reaches telemetry.
- Runtime HELLO remains lightweight; the first normal heartbeat and subsequent heartbeats publish service health from the currently loaded policy snapshot. Config hot reload therefore changes the monitored service set without Agent restart.
- Host Detail Control now renders active/attention summary and bounded service-state chips. Every non-active monitored service produces an actionable warning; Dashboard warning count includes it. Legacy/no-service-health hosts remain compatible and render `—`/no extra warning.
- TDD evidence: initial 6B2 contract RED `3/3`; collector/model/runtime/render focused gate `8/8 PASS` on Python 3.12 and `8/8 PASS` on Python 3.13. Affected protocol/Agent runtime/privileged helper/Hub transport/registry/storage/panel/package gate `94/94 PASS` on Python 3.12 and `94/94 PASS` on Python 3.13. Final exact full source gate `747/747 PASS` on Python 3.12 and `747/747 PASS` on Python 3.13. `pip check` x2, forced root-context compileall x2 with bytecode outside worktree, `systemd-analyze verify`, and `git diff --check` PASS. Known Starlette/httpx deprecation warnings only.
- Task 6 is now `SOURCE_COMPLETE / LIVE_ACCEPTANCE_OPEN`. Production mutation: NONE; CT103 remains on prior production release; Policy Manager remains OFF; independent exact-head Codex review/release gate remains externally quota-blocked; `RELEASE_READY=NOT_VERIFIED`.
- NEXT safe source work: Task 7 lifecycle/update/enrollment completion. Start with a read-only audit of installer/enrollment/trust/release/update/rollback/decommission/rotation/recovery primitives and pin the actual missing state-machine gaps before implementation. Do not deploy current branch merely to advance the plan.

## 2026-09-21 CTO continuation — Task 6B1 reported control state + warnings

- Exact pushed source commit: `e72dc9ad05647b880a9d5d1faca73a2d466cbc25` (`feat(telemetry): add control-state warnings`) on `feature/m5b-policy-manager`; local/origin matched immediately after push. Recovery `.bak.*` / `.sentinel-edit-backups/` remain intentionally untracked and MUST NOT be cleaned/reset/deleted.
- Extended the existing bounded telemetry envelope with nested `HostConfigSummaryPayload` sourced from the already-loaded `AgentConfigSnapshot`: canonical config digest, allowed command/path/service counts and Policy Manager compatibility. This is explicitly **reported config state**, not root-attested Policy Manager state; the Host Detail label is `Reported config` to prevent trust-boundary confusion.
- HELLO includes the config summary from the current snapshot and HEARTBEAT refreshes it from the runtime's latest loaded snapshot, so config reloads become visible without adding a new MCP/control path. The nested schema is strict/extra-forbid, digest-constrained and count-bounded.
- Added compact Control visibility: reported config digest (12-char display), policy counts, Policy Manager compatibility and Agent-vs-Hub package version alignment. This is version visibility only; actual update availability/action/rollback remains Task 7.
- Added deterministic operator warnings only: online telemetry unavailable/stale (>30s; normal heartbeat default 10s), available RAM <10%, free root storage <10%, and Agent package version != Hub package version. Dashboard shows warning count; Host Detail lists exact warnings. No arbitrary thresholds/config knobs or new mutation paths were introduced.
- TDD evidence: 6B1 core RED `3/3`; render RED `2/2`; final affected protocol/config/runtime/storage/registry/panel/package gate `81/81 PASS` on Python 3.12 and `81/81 PASS` on Python 3.13 in the required root read-context (service-account package copy still hits the known root-only breakglass permission boundary). Final exact full source gate `743/743 PASS` on Python 3.12 and `743/743 PASS` on Python 3.13. `pip check` x2, forced root-context compileall x2, `systemd-analyze verify`, and `git diff --check` PASS. Known Starlette/httpx deprecation warnings only.
- Task 6 remains OPEN. NEXT source slice: 6B2 policy-listed service-health summary, bounded and read-only, without arbitrary shell or bypassing service policy. Production mutation: NONE; CT103 remains on prior production release; Policy Manager remains OFF; independent exact-head Codex review/release gate remains blocked by review quota; `RELEASE_READY=NOT_VERIFIED`.

## 2026-09-21 CTO continuation — Task 6A bounded host telemetry

- Exact pushed source commit: `fe29a76be52cf7cbb8b129ab5004d5aa1cf269e1` (`feat(telemetry): publish bounded host metrics`) on `feature/m5b-policy-manager`, pushed to origin. Intentional `.bak.*` / `.sentinel-edit-backups/` recovery files remain untracked and MUST NOT be cleaned/reset/deleted.
- Added strict optional `HostTelemetryPayload` to HELLO and HEARTBEAT. Fixed whitelist only: OS name/version, kernel release, architecture, logical CPU count, total/available RAM, root-filesystem total/free bytes and uptime seconds. Telemetry subpayload is `extra=forbid`; strings are bounded, integer metrics are strict and int64-bounded, CPU count is capped at 4096. No process list, environment, network/interface inventory, mount list, credentials or arbitrary key/value publication.
- Agent collects telemetry with bounded reads (`/etc/os-release`, `/proc/meminfo`, `/proc/uptime`) plus `platform`, `os.cpu_count()` and root `disk_usage('/')`. HELLO publishes a snapshot and each normal heartbeat refreshes it. Legacy Agents remain compatible because telemetry is optional.
- Hub persists `telemetry_json` + `telemetry_updated_at` in `hosts`; `initialize()` adds both columns for existing databases. HELLO stores telemetry at online transition; HEARTBEAT refreshes telemetry + timestamp. Public host state exposes only the already-whitelisted telemetry document and timestamp.
- Dashboard now shows compact System + Resources columns. Host Detail adds one compact System section for OS/kernel/arch/CPU/RAM/storage/uptime/telemetry timestamp. Legacy/no-telemetry hosts render a single `—` placeholder rather than noisy partial values. Recent jobs/audit remain unchanged.
- TDD evidence: initial Task 6A telemetry contract/persistence/view RED `6/6`; HTML render RED `2/2`; CPU ceiling robustness RED `1/1`. Final affected telemetry/protocol/Agent runtime/storage/registry/panel/package gate `69/69 PASS` on Python 3.12 and `69/69 PASS` on Python 3.13. Final exact full source gate `740/740 PASS` on Python 3.12 and `740/740 PASS` on Python 3.13. `pip check` x2, forced root-context compileall x2 with bytecode outside worktree, `systemd-analyze verify`, and `git diff --check` PASS. Known Starlette/httpx deprecation warnings only.
- Task 6 remains OPEN. Slice 6A covers transport/persistence/basic render only. NEXT: Slice 6B — config/policy summary (digest + allowed command/path/service counts), update/release state and actionable telemetry freshness/resource/version warnings; then service-health summary. Production mutation: NONE; current source not rolled out; Policy Manager remains OFF; independent exact-head Codex review/release gate remains blocked by review quota; `RELEASE_READY=NOT_VERIFIED`.

## 2026-09-21 CTO continuation — Task 5 Operations Console v2 source closure

- Exact pushed source commits: Slice A `93a37814e765ab24be626964e36f82a50334c447` (`feat(panel): add typed operations console`) and Slice B `7da16a4bedf43deff513765a8371fe9e963ca94c` (`feat(panel): add live operations job feedback`). Branch `feature/m5b-policy-manager`; both commits pushed to origin. Recovery `.bak.*` / `.sentinel-edit-backups/` remain intentionally untracked and MUST NOT be cleaned/reset/deleted.
- Operations Console is no longer JSON-first. Stable browser selectors are preserved while typed forms cover all 10 operation categories. Host capability metadata derives UX choices for `exec`, `script_run`, `files`, `services`, and `git`; this is UX only, never a replacement for Agent/policy authorization.
- Typed form POSTs are converted server-side into the same payload shape used by Advanced JSON, then pass through the exact existing `is_mutating_operation` -> owner/CSRF/`CONFIRM` -> `dispatch_operation` path. Missing `payload_mode` still defaults to Advanced JSON for backward compatibility. Advanced JSON remains available as a secondary expert path with identical server-side validation.
- Live job feedback is implemented without a new broker/model: submitted job mappings render a bounded job card with status, job ID, host, exact correlation ID, duration, stdout/stderr and error state. Pending `queued`/`dispatched`/`running` jobs poll authenticated read-only `/operations/jobs/{job_id}` every 2s and stop polling at terminal state. Job IDs are URL-encoded in the HTMX path.
- Output/correlation are copyable; related audit opens via the existing host+operation audit filter. The job partial deliberately does NOT render `args_summary`, preventing patch/script/content leakage. A retry-safe operation key is generated as `panel-` + 24 lowercase hex chars (valid under existing MCP key regex), preserved after submit for retry of the same mutation, and can be explicitly regenerated in the UI.
- TDD: Slice A initial typed-form contract RED `2/2`; Slice B live-feedback contract RED `3/3`; both closed GREEN. Final affected panel/integration/package/M6 browser gate is `31/31 PASS` on Python 3.12 and `31/31 PASS` on Python 3.13. Final exact full source gate is `732/732 PASS` on Python 3.12 and `732/732 PASS` on Python 3.13. `pip check` x2, forced root-context compileall x2 with bytecode outside worktree, `systemd-analyze verify`, and `git diff --check` PASS. Known Starlette/httpx deprecation warnings only. `node --check` was not available because Node is not installed on the host; no Node dependency was introduced.
- Task 5 is `SOURCE_COMPLETE / LIVE_ACCEPTANCE_OPEN`. Production mutation: NONE. CT103 remains on the previously verified release and Policy Manager remains OFF. Hub-only rollout + harmless read + reversible mutation smoke is still OPEN and is not authorized while independent exact-head Codex review remains externally BLOCKED by code-review quota. `RELEASE_READY=NOT_VERIFIED`.
- NEXT source work: Task 6 Dashboard + Host Detail telemetry. Audit current telemetry publication/storage/rendering first; do not rebuild already-present telemetry. Continue safe source work while release/live gates remain blocked.

## 2026-09-21 CTO continuation — Task 4 Policy Manager source audit

- Task 4 source implementation is already present and current; do NOT rebuild it from scratch. Verified domains: Commands, Paths, Services, Capabilities, Limits, Playbooks, Security, and Advanced YAML full-document editing.
- Structured drafts and Advanced YAML share the same strict `AgentConfigV1` validation/canonical digest path. Current tests cover authoritative full config rendering, structured/YAML digest equivalence, duplicate-key and runtime-invalid YAML rejection, stale review conflict, unknown/conflict/ACK flows, expansion risk, applied V2 rollback review/action, legacy rollback compatibility handling, and durable reconciliation/audit safety.
- Fresh current-branch focused Policy Manager gate: `95/95 PASS` on Python 3.12 and `95/95 PASS` on Python 3.13. Current branch full gate remains `728/728 PASS` on Python 3.12 and `728/728 PASS` on Python 3.13 from the immediately preceding Task 3 closure checkpoint.
- Therefore Task 4 is `SOURCE_COMPLETE / LIVE_ACCEPTANCE_OPEN`: current branch has not been rolled out. Production Policy Manager remains OFF. Required disabled-mode smoke + controlled reversible restrictive pilot (`120 -> 119`, root attestation/hot publication, fresh-review rollback) remains unexecuted on current source.
- Independent exact-head Codex review remains externally BLOCKED by code-review quota. Do not treat local tests/self-review as release approval and do not start the production pilot until that gate is resolved.
- NEXT source work: Task 5 Operations Console v2. The current console is still JSON-first and technical; it needs operation-aware typed forms, capability-derived choices, Advanced JSON secondary path, progress/result/copy/audit-correlation/operation-key UX while preserving existing auth/CSRF/owner boundaries and stable browser selectors.

## 2026-09-21 CTO continuation — Task 3 structured-admin source closure

- Exact pushed closure-test HEAD: `e1454d3be3365ba467a679aee7c6833fa22242f0` (`test(admin): pin task3 parity closure`), immediately after Git implementation `8a5e85eed63bae3d26fe3c7557b29ebafd7eeed4` and docs checkpoint `2aa5d18bb0130e48ec997464a8d8740d0a5a0c8a`.
- Public parity matrix is now explicitly pinned while preserving exactly 10 MCP tools: `host_read` = read/stat/list/search/project_snapshot/download; `host_edit` = write/append/replace/copy/move/delete/chmod/chown/upload; `host_service` = status/is-active/is-enabled/start/stop/restart/reload; `host_git` = status/diff/log/rev-parse/add/commit/apply-patch.
- Root-required mutation closure is verified: Agent edit/upload/copy/move/delete/chmod/chown routes through `UnixPrivilegedClient`; privileged service/exec routes according to canonical rule flags; helper parses a structured request, reloads `ConfigManager(config_path).load().policy` for every operation request, fixes `execution_context="privileged"`, and re-authorizes before execution. Git is deliberately rejected in privileged-helper context and runs only as the Agent user.
- A new real Unix-helper regression proves root-side canonical policy is reloaded between requests: first write under `rw` succeeds; config is changed to `r` without helper restart; the next write is denied and original content remains unchanged. Real M3A integration already exercises upload/copy/move/delete/chmod/chown through the running helper.
- Task 3 closure bundle: `30/30 PASS` on Python 3.12 and `30/30 PASS` on Python 3.13. Fresh exact closure full gate: `728/728 PASS` on Python 3.12 and `728/728 PASS` on Python 3.13; `pip check` x2, forced compileall x2, systemd verify and `git diff --check` PASS.
- Canonical Task 3 functional/source checklist is complete. Dedicated host-to-host/media remains intentionally omitted under the plan/spec `where justified/where useful` clause because bounded binary download -> upload covers the justified case without adding a cross-host coordinator.
- Task 3 is `SOURCE_COMPLETE`, not independently release-reviewed: fresh Codex exact-head/slice review remains externally BLOCKED by code-review quota. This does not authorize production rollout and does not change `RELEASE_READY=NOT_VERIFIED`.
- Production mutation: NONE. CT103 remains on the previously verified release; Policy Manager remains OFF. NEXT: synchronize PR/Asana, then continue the first still-open source work in the canonical M7 plan while the external review gate remains blocked.

## 2026-09-21 CTO continuation — safe Git parity slice

- Exact pushed source HEAD: `8a5e85eed63bae3d26fe3c7557b29ebafd7eeed4` (`feat(admin): add safe git parity operations`); branch `feature/m5b-policy-manager`; pushed to `origin/feature/m5b-policy-manager`. Intentional `.sentinel-edit-backups/` and `.bak.*` recovery files remain untracked and MUST NOT be reset/cleaned/deleted.
- Existing public `host_git` remains inside the exact 10-tool MCP surface. Read actions `status`, `diff`, `log`, `rev-parse` now require OAuth `sentinel:read`; mutating `add`, `commit`, `apply-patch` require `sentinel:write`. Operations panel owner/CONFIRM classification is action-aware, so Git reads stay reader-accessible while mutations remain owner-gated.
- `diff` is hardened against repository-configured execution with exact `safe.directory`, `core.fsmonitor=false`, `core.hooksPath=/dev/null`, `submodule.recurse=false`, `--no-ext-diff`, and `--no-textconv`; shared process output remains bounded by canonical `max_output_bytes`. Git base also forces `commit.gpgSign=false` and `log.showSignature=false` to prevent repo/global signing or signature-verification programs from executing.
- `apply-patch` is a bounded typed mutation: Hub and Agent cap inline patch input at 512 KiB, Agent also applies canonical `max_write_bytes`, patch content is sent by stdin only, `git apply --check` must pass before mutation, and the real apply revalidates applicability. Parser fail-closes NUL, `.git`, traversal, and symlink-mode creation/conversion while preserving ordinary safe paths with spaces. TDD/self-review caught and fixed a quoted `rename/copy` traversal parsing gap before commit.
- Git patch regression coverage pins all-or-nothing behavior when one hunk is invalid, explicit symlink-creation rejection, legal paths containing spaces, traversal rejection, and no patch-body leakage into audit/job summaries. Real Hub -> MCP -> broker -> Agent -> executor integration applies a real patch, verifies file content, then retrieves bounded diff output.
- Existing `git add` was hardened because repo `.gitattributes` clean filters can execute programs. Final implementation no longer calls `git add`: regular files are descriptor-safely read, hashed with `hash-object`, missing paths must already be tracked, and a single `update-index -z --index-info` batch stages additions/modifications/deletions. This preserves file-level deletion staging while preventing clean-filter execution. `.git`, NUL, symlink escape, non-regular targets and oversized sources fail closed.
- Verification: fresh focused executor/MCP/panel/real-Agent/M6 bundle `100/100 PASS` on Python 3.12 and `100/100 PASS` on Python 3.13 with identical diff hash before/after. Fresh full source gate `726/726 PASS` on Python 3.12 and `726/726 PASS` on Python 3.13. `pip check` x2, forced root-context compileall x2 with bytecode outside worktree, `systemd-analyze verify`, and `git diff --check` PASS. Known Starlette/httpx deprecation warnings only.
- Host-to-host/media remains intentionally omitted as not justified: bounded binary download -> upload already composes safe small transfers without adding cross-host coordinator/retry state. Native binary/media read is covered by bounded download. Production mutation: NONE. Policy Manager remains OFF; no finish-line release/deploy performed. Independent exact-head Codex review remains unavailable while review quota is exhausted, therefore `RELEASE_READY` remains NOT_VERIFIED.
- NEXT: complete the remaining Task 3 closure audit: pin/confirm parity matrix and prove every root-required mutation traverses the privileged helper with root-side canonical policy revalidation. If GREEN, mark Task 3 source-complete and continue the canonical M7 finish-line plan without production rollout.

## 2026-09-20 CTO continuation — service read-check parity slice

- Exact pushed source HEAD: `fd708c568ebbb1d5a3ec7980aaa7c8838056bf80` (`feat(admin): add service read checks`); branch `feature/m5b-policy-manager`; pushed to `origin/feature/m5b-policy-manager`. Intentional `.sentinel-edit-backups/` and `.bak.*` recovery files remain untracked and MUST NOT be reset/cleaned/deleted.
- Existing public `host_service` remains within the exact 10-tool MCP surface. Typed actions are now restricted at FastMCP/service boundary to `status`, `is-active`, `is-enabled`, `start`, `stop`, `restart`, `reload`. `status`/`is-active`/`is-enabled` require OAuth `sentinel:read`; mutations retain `sentinel:write`. Canonical Agent service policy still independently authorizes the specific logical service/action and controls privileged-helper delegation.
- Operations panel authorization is action-aware: authenticated readers may run the three read checks; mutating service actions still require owner allowlist authorization, Operations CSRF and literal `CONFIRM`. UI contract now marks `host_service` conditional instead of falsely labeling all service actions as mutations.
- Production profile source for `os1`, `os2`, `franek`, and `proxmox` now includes `is-enabled` for the existing privileged `sentinel-agent` logical service. No runtime/production config was changed or deployed.
- Backward compatibility closure: full M6 acceptance caught an attempted rejection of `operation_key` on read-only service actions. Final behavior preserves the established public contract: a valid caller-supplied `operation_key` is accepted/forwarded for service read checks; invalid keys remain rejected by the existing validator.
- Verification: focused service/MCP/panel/profile/M6 acceptance gate `88/88 PASS` on Python 3.12 and `88/88 PASS` on Python 3.13. Fresh full source gate `714/714 PASS` on Python 3.12 and `714/714 PASS` on Python 3.13. `pip check` x2, forced root-context compileall x2 with bytecode outside worktree, `systemd-analyze verify`, staged/current `git diff --check` PASS. Known Starlette/httpx deprecation warnings only.
- Git integrity note: default Git status in this root-owned worktree failed to surface several fresh edits until checks were rerun with `-c core.fsmonitor=false`. All final status/diff/stage/commit verification for this slice explicitly disabled fsmonitor; the four production profiles and their regression test were included in the commit. Do not trust a default clean/status result here without `core.fsmonitor=false`.
- Production mutation: NONE. Policy Manager remains OFF; no finish-line release/deploy performed. Independent exact-head Codex review remains unavailable while review quota is exhausted, therefore `RELEASE_READY` remains NOT_VERIFIED.
- Host-to-host/media remains intentionally omitted for now: bounded download -> upload composes secure small transfers and a dedicated coordinator would add state/retry surface without a demonstrated requirement. NEXT: continue Task 3 with Git diff/apply-patch/project parity, preserving the 10-tool surface, policy boundaries, no-shell design and bounded output/mutation semantics.

## 2026-09-20 CTO continuation — bounded inline upload/download slice

- Exact pushed source HEAD: `58317d7f7cd65430be7312938be98ff9530fb5a4` (`feat(admin): add bounded inline file transfer`); branch `feature/m5b-policy-manager`; pushed to `origin/feature/m5b-policy-manager`. Intentional `.sentinel-edit-backups/` and `.bak.*` recovery files remain untracked and MUST NOT be reset/cleaned/deleted.
- Existing public tool surface remains exactly 10 MCP tools. `host_read(operation="download")` and `host_edit(operation="upload")` provide binary-safe inline transfer using canonical base64 plus SHA-256. Upload defaults to no-clobber, supports explicit overwrite, verifies optional caller checksum before mutation, supports zero-byte files, and is atomically staged/published through the existing privileged-helper path. Download accepts only regular files, detects source mutation, returns the complete file or fails closed (never partial success), and reports bytes/SHA-256/base64.
- Inline transport has an explicit 512 KiB raw ceiling in both Hub and Agent, in addition to canonical `max_read_bytes` / `max_write_bytes` / `max_output_bytes`. This ceiling deliberately stays below the Unix helper 1 MiB request/response boundary after base64/JSON overhead. The generic browser Operations route retains its existing 64 KiB JSON request cap, so the panel console only supports smaller inline uploads; larger browser/file UX belongs to later Operations Console v2 rather than weakening that generic request bound.
- Security/self-review: canonical base64 is validated before broker dispatch and again at the Agent; malformed/oversized payloads fail before helper mutation. Audit/job summaries never store base64 file content; they recompute and record only path/mode/byte count/SHA-256/overwrite. Destination/path authorization remains canonical `rw`; download remains canonical read policy. TDD self-review also caught and fixed the zero-byte edge where valid base64 `""` was incorrectly treated as a missing payload.
- Real Hub -> MCP -> broker -> Agent -> Unix privileged helper upload plus Agent read-only download -> `job_get` binary round-trip PASS on Python 3.12 and 3.13. Final focused executor/MCP/panel/audit/real-Agent gate: `92/92 PASS` x2. Fresh full source gate: `713/713 PASS` on Python 3.12 and `713/713 PASS` on Python 3.13. `pip check` x2, forced root-context compileall x2 with bytecode outside worktree, `systemd-analyze verify`, and staged/current `git diff --check` PASS. Initial non-root full-suite/compileall attempts hit only the known root-owned `tools/sentinel_bs_breakglass.py` permission boundary; exact reruns in the established root test context passed without changing permissions.
- Production mutation: NONE. Policy Manager remains OFF; no finish-line release/deploy performed. Independent exact-head Codex review remains unavailable while review quota is exhausted, therefore `RELEASE_READY` remains NOT_VERIFIED.
- Host-to-host/media decision remains deliberately unimplemented pending value/risk review: secure composition through bounded download -> upload already exists for small transfers, while a dedicated host-to-host primitive would add coordinator/state/retry surface. NEXT: decide whether that primitive is justified; if not, record it as intentionally omitted and continue Task 3 with service status/is-enabled plus Git diff/apply-patch/project parity.

## 2026-09-20 CTO continuation — bounded project snapshot slice

- Exact pushed source HEAD: `57eb261954a00eefd2f71073b2d1d4734abb15e8` (`feat(admin): add bounded project snapshot`); branch `feature/m5b-policy-manager`; pushed to `origin/feature/m5b-policy-manager`. Intentional `.sentinel-edit-backups/` and `.bak.*` recovery files remain untracked and MUST NOT be reset/cleaned/deleted.
- Existing public `host_read` now exposes typed `operation="project_snapshot"` without increasing the MCP surface (still exactly 10 tools). It is read-only, requires canonical `files` read authorization, and accepts bounded `max_depth=1..8` / `max_entries=1..1000`; global discovery scan budget remains 5000 entries and structured output remains bounded by `max_output_bytes`.
- Snapshot works for both plain directories and Git project roots. It returns project kind/path, top-level directories, extension counts and truncation state; for authorized Git roots it additionally returns branch/HEAD/detached/dirty/ahead/behind, staged/unstaged/untracked counts, bounded diff line totals and tracked-file count. Git metadata is only attempted when the same path also passes existing read-only `git` policy; otherwise the response remains a directory snapshot.
- Security self-review closed repo-configured execution paths before commit: every snapshot Git subprocess forces `core.fsmonitor=false`, `core.hooksPath=/dev/null`, `submodule.recurse=false`; diff calls also force `--no-ext-diff --no-textconv`. No shell strings are used. TDD also caught a global scan-budget edge where an already queued directory could still be opened after the budget was consumed; final BFS does not enqueue additional directories after budget exhaustion.
- Real Hub -> MCP -> broker -> Agent -> executor -> `job_get` project snapshot acceptance PASS on Python 3.12 and 3.13. Final focused executor/MCP/panel/real-Agent bundle: `77/77 PASS` x2. Fresh full source gate: `705/705 PASS` on Python 3.12 and `705/705 PASS` on Python 3.13. `pip check` x2, forced compileall x2 outside worktree, `systemd-analyze verify`, staged/current `git diff --check` PASS. Only known upstream Starlette/httpx deprecation warnings plus harmless shell/MOTD terminal warnings remain.
- Production mutation: NONE. Policy Manager remains OFF; no finish-line release/deploy performed. Independent exact-head Codex review remains unavailable while review quota is exhausted, therefore `RELEASE_READY` remains NOT_VERIFIED.
- Task 3 now has list/search/project snapshot + copy/move/delete-with-backup/chmod/chown. NEXT: bounded upload/download as an independently testable slice, preserving policy limits/tool-count contract; then host-to-host/media only where justified, followed by service/git parity.

## 2026-09-20 CTO continuation — safe chmod/chown slice

- Exact pushed source HEAD: `19384fbd085f57ad6769334b829d71053261956f` (`feat(admin): add safe chmod and chown`); branch `feature/m5b-policy-manager`; pushed to `origin/feature/m5b-policy-manager`. Intentional `.sentinel-edit-backups/` and `.bak.*` recovery files remain untracked and MUST NOT be reset/cleaned/deleted.
- Existing public `host_edit` now exposes typed `chmod` and `chown` without increasing the public MCP tool count (still exactly 10). Both require canonical `rw` file policy and always traverse the Unix privileged helper, which reloads/revalidates root-owned canonical config before mutation. Targets are opened descriptor-safely through pinned parent FDs + `O_NOFOLLOW`; only regular files/directories are accepted; no shell `chmod`/`chown` fallback exists.
- `chmod` accepts only ordinary permission bits `000..777` with optional leading zero; setuid/setgid/sticky/special-bit requests such as `4755` are fail-closed. `chown` accepts explicit numeric uid and/or gid, at least one required, bounded to `0..2^31-1`; missing side is passed as `-1` to preserve it.
- Security self-review found a FastMCP/Pydantic coercion gap before commit: boolean `uid=true` was being converted to integer `1` before service validation. TDD RED reproduced the bypass; final MCP boundary uses `StrictInt` for uid/gid while service/executor strict checks remain defense-in-depth.
- Audit/job summaries contain only typed metadata (`path/mode/file_mode` or `path/mode/uid/gid`). Panel, MCP service, MCP schema and executor reject incompatible fields and unsafe values before/at mutation boundary.
- Real Hub -> MCP -> broker -> Agent -> Unix privileged helper -> executor -> `job_get` chmod/chown acceptance PASS on Python 3.12 and 3.13. Final focused executor/MCP/panel/audit/real-Agent bundle: `78/78 PASS` x2. Fresh final full source gate: `699/699 PASS` on Python 3.12 and `699/699 PASS` on Python 3.13. `pip check` x2, forced compileall x2 outside worktree, `systemd-analyze verify`, staged/current `git diff --check` PASS. Only known upstream Starlette/httpx deprecation warnings plus harmless shell/MOTD terminal warnings remain.
- Production mutation: NONE. Policy Manager remains OFF; no finish-line release/deploy performed. Independent exact-head Codex review remains unavailable while review quota is exhausted, therefore `RELEASE_READY` remains NOT_VERIFIED.
- Task 3 typed file-mutation line now has copy/move/delete-with-backup/chmod/chown implemented in independently committed slices. Task 3 remains OPEN: canonical plan still includes project snapshot plus bounded upload/download/host-to-host/media and later service/git/project parity.
- NEXT: close the still-unimplemented read-only `project snapshot` requirement before moving to upload/download; preserve the existing public tool-count contract and use a bounded typed operation rather than arbitrary shell.

## 2026-09-20 CTO continuation — recoverable delete slice

- Exact pushed source HEAD: `7aaa2f95b7a540da1a9bb981f993413bd57bbad0` (`feat(admin): add recoverable file delete`); branch `feature/m5b-policy-manager`; pushed to `origin/feature/m5b-policy-manager`. Intentional `.sentinel-edit-backups/` and `.bak.*` recovery files remain untracked and MUST NOT be reset/cleaned/deleted.
- Existing public `host_edit` now adds typed `delete` without increasing the MCP tool count. Contract: `operation="delete"`, `path=<source>`, mandatory `backup_path=<recovery target>`. Both source and recovery target require canonical `rw` file policy; backup is always no-clobber and must have an existing authorized parent. Delete is implemented through the already hardened move/staging path and real Unix privileged helper, so root-owned policy is reloaded/revalidated before mutation; no shell/rm fallback exists.
- Recovery semantics are fail-closed: content is copied/staged first, source dev/inode/size/mtime/ctime is verified before destination publication and again before source unlink, backup collision returns `destination_exists`, source mutation returns `source_changed`, and oversized sources fail before deletion. Real restore remains possible through the existing typed move/copy primitives.
- Self-review found and TDD pinned an ownership-recovery gap before commit: move/delete staging initially inherited destination-directory uid/gid. Regression RED showed requested owner `(999,989)` instead of source owner. Final implementation preserves source uid/gid for semantic move/delete while normal copy ownership behavior is unchanged; source mode is also preserved.
- Audit/job summary for delete contains only `path`, `mode`, and `backup_path`; no file content. MCP and Panel require explicit recovery path and reject incompatible delete fields before dispatch.
- Real Hub -> MCP -> broker -> Agent -> Unix privileged helper -> executor -> `job_get` delete acceptance PASS on Python 3.12 and 3.13. Focused executor/MCP/panel/audit/real-Agent bundle: `67/67 PASS` x2. Fresh final full source gate after the ownership fix: `688/688 PASS` on Python 3.12 and `688/688 PASS` on Python 3.13. Non-root full-suite collection still hits the known root-owned `tools/sentinel_bs_breakglass.py` permission boundary; the exact full suites were rerun read-only in the established root test context. `pip check` x2, forced compileall x2 outside worktree, `systemd-analyze verify`, staged/current `git diff --check` PASS. Only known upstream Starlette/httpx deprecation warnings plus harmless shell/MOTD terminal warnings remain.
- Production mutation: NONE. Policy Manager remains OFF; no finish-line release/deploy performed. Independent exact-head Codex review remains unavailable while review quota is exhausted, so `RELEASE_READY` remains NOT_VERIFIED.
- Asana/PR checkpoint to follow this source commit. Task 3 broad filesystem parity remains OPEN: chmod/chown is next; upload/download/host-to-host transfer and other plan primitives remain incomplete.
- NEXT: implement typed `chmod`/`chown` as a separate TDD slice through existing `host_edit` + privileged helper + canonical `rw` policy; preserve 10-tool public contract; then rerun dual-runtime/full gates and checkpoint.

## 2026-09-20 CTO continuation — safe copy/move slice

- Exact pushed source HEAD: `34ccbaa87fe3e7384f93fe54e248de9479907f64` (`feat(admin): add safe file copy and move`); branch `feature/m5b-policy-manager`; pushed to `origin/feature/m5b-policy-manager`. Intentional `.sentinel-edit-backups/` and `.bak.*` recovery files remain untracked and MUST NOT be reset/cleaned/deleted.
- Task 3 structured-admin parity now includes typed regular-file `copy` and `move` through the existing public `host_edit`; MCP public tool count remains exactly 10. Copy requires source read + destination write policy. Move requires source write + destination write. Agent runtime sends both mutations through the real `UnixPrivilegedClient`; helper reloads/revalidates root-owned canonical config before execution. No shell/`cp`/`mv` bypass exists.
- Transfers are binary-safe and bounded by `min(max_read_bytes,max_write_bytes)`. Copy supports explicit overwrite; move overwrite is deliberately fail-closed (`overwrite_not_supported`) until delete/recovery-backup semantics exist. Destination publication is staged. Move verifies source `dev/ino/size/mtime/ctime` before publication and again before unlink; if source mutates during transfer it returns `source_changed`, preserves the source, and does not publish the destination. TDD caught and fixed the pre-fix data-loss case where a growing source was unlinked after only its initial bytes were copied.
- Audit/job summaries for file transfer are typed and redacted: only `path`, `mode`, `destination`, and `overwrite`; no file content. Panel and MCP service reject move overwrite before dispatch.
- Real acceptance includes Hub -> MCP -> broker -> Agent -> Unix privileged helper -> executor -> `job_get` for copy and move on Python 3.12 and 3.13. Focused executor/MCP/panel/audit/real-agent bundle: `59/59 PASS` x2. Fresh full source gate: `680/680 PASS` on Python 3.12 and `680/680 PASS` on Python 3.13; `pip check` x2, forced compileall x2 with bytecode outside worktree, `systemd-analyze verify`, and `git diff --check` PASS. Only two known upstream Starlette/httpx deprecation warnings remain.
- Production mutation: NONE. CT103 remains on previously verified `e1513975c3657707d6e998835d7eba01b90201a8`; Policy Manager remains OFF. Exact-head independent Codex whole-branch review is still unavailable due review quota, therefore `RELEASE_READY` remains NOT_VERIFIED and this source MUST NOT be deployed as the finish-line release.
- Asana M7.3 has commit/evidence. The broad PR filesystem-parity finding remains OPEN: delete-with-recovery-backup, chmod/chown, upload/download/host-to-host transfer and other remaining Task 3 primitives are not complete.
- NEXT: implement `delete` only with mandatory recovery backup as a separate TDD slice; then chmod/chown separately. Do not broaden to arbitrary shell and do not deploy production.

## 2026-09-20 CTO continuation — structured discovery slice

- Exact pushed source HEAD: `f4d022a235f11f91f00d37456ff487187071433d` (`feat(admin): add structured file discovery`); branch `feature/m5b-policy-manager`; source commit pushed to `origin/feature/m5b-policy-manager`. Intentional `.sentinel-edit-backups/` and `.bak.*` recovery files remain untracked and MUST NOT be reset/cleaned/deleted.
- Task 3 structured-admin parity has its first independently reviewable slice: the existing public `host_read` tool keeps backward-compatible default `read` and now exposes typed `stat`, bounded directory `list`, and bounded recursive `search`; public MCP tool count remains exactly 10.
- Agent-side authorization still uses the existing canonical `file_ops` read policy. Search does not follow directory symlinks, accepts depth `1..8`, result cap `1..1000`, uses a hard `5000` scanned-entry budget, and structured output is capped by existing `max_output_bytes`. The final self-review regression also pins `stat.path` to the full authorized path instead of a basename.
- Real transport evidence: Hub -> MCP `host_read(search)` -> broker -> Agent -> executor -> `job_get` PASS on Python 3.12 and Python 3.13. Affected discovery/MCP/panel integration gate: `45/45 PASS` on 3.12 and `45/45 PASS` on 3.13. Fresh full source gate: `670/670 PASS` on 3.12 and `670/670 PASS` on 3.13; `pip check` x2, forced compileall x2 with bytecode outside worktree, `systemd-analyze verify`, and `git diff --check` PASS.
- Production mutation: NONE. Live CT103 remains on the previously verified `e1513975c3657707d6e998835d7eba01b90201a8`; Policy Manager remains OFF. Do not deploy `f4d022a...` while exact-head independent review/release gate is unavailable.
- Asana M7.2 has the exact commit and evidence. The broader PR finding for bounded filesystem primitives remains OPEN because copy/move/delete-with-recovery/chmod/chown/upload/download are not implemented yet.
- NEXT: continue Task 3 exactly from the canonical plan with typed `copy`/`move` first, reusing the existing `host_edit`/helper/policy boundaries and preserving the 10-tool public contract; then delete-with-backup/chmod/chown in separate TDD slices.

## 2026-09-20 CTO continuation — P1 operator-boundary closure

- Exact pushed source HEAD: `07261b343143fa825ef0bb22079b1960e99f66c5` (`fix(security): close operator authorization gaps`); branch `feature/m5b-policy-manager`; local and `origin/feature/m5b-policy-manager` matched immediately after push. `origin/main` remains `8165195f4e6fe072238a8fb27ff5a328ad2a2650`. Tracked tree was clean after commit; intentional `.sentinel-edit-backups/` and `.bak.*` recovery files remain untracked and MUST NOT be reset/cleaned/deleted.
- TDD RED reproduced four exact gaps on Python 3.12 before implementation: non-owner Operations mutation returned 200; PM-OFF policy page had no authoritative version/config; PM-OFF app dropped the signing-key-backed policy backend; production profiles still exposed unrestricted `python3` + `script_run`.
- Exact source fix closes three whole-product P1s from PR #1: (1) mutating Operations now requires the owner allowlist in addition to Operations CSRF + literal `CONFIRM`, while read-only Operations stay available to authenticated readers; owner identity is deliberately independent from Policy Manager mutation mode, but Policy CSRF remains hard-disabled when PM is OFF; (2) policy inspection remains root-attested/read-only while PM mutation mode is OFF when the existing signing authority is readable; mutation routes remain absent; (3) all four production profiles (`os1`, `os2`, `franek`, `proxmox`) remove unrestricted `python3` and set `script_run: false`, preserving the public API while denying the unsafe interpreter escape in production policy.
- GREEN evidence: focused 5/5 PASS on Python 3.12 and 5/5 on Python 3.13; affected panel/security/profile gate 86/86 PASS on Python 3.12 and 86/86 on Python 3.13; full source gate 666/666 PASS on Python 3.12 and 666/666 on Python 3.13; `pip check` x2, forced compileall x2 (bytecode redirected outside worktree), `systemd-analyze verify`, staged/current `git diff --check` PASS. Initial full-suite/compileall attempts as the SentinelX service account were ENVIRONMENT FAIL only because pre-existing `tools/sentinel_bs_breakglass.py` is `0750 root:root`; rerunning the exact suites read-only under root context passed without changing source permissions.
- Production mutation in this continuation: NONE. Last verified Hub production remains CT103 exact `e1513975c3657707d6e998835d7eba01b90201a8`, Policy Manager OFF, Hub active/running, health PASS. Do NOT deploy `07261b3...` until a fresh deterministic release/rollback gate and the owner-boundary rollout prerequisites are re-verified.
- Infrastructure correction after the earlier OOM checkpoint: Proxmox global OOM at 15:02 UTC was real, but VM101/os2 was later restarted by Proxmox `onboot=1`; VM101 was subsequently reduced to `memory=12288 MiB`, `balloon=8192 MiB` and rebooted. Fresh Hub DB guard showed 4/4 hosts ONLINE; Proxmox had ~18 GiB available RAM and zero swap in use. Treat the OOM as mitigated/under observation, not erased.
- Exact-head independent Codex review remains a release-gate blocker because the latest `a32543a...` request was not reviewed: GitHub Codex returned its code-review usage-limit message. The new `07261b3...` source therefore has strong local dual-runtime evidence but no fresh independent whole-branch verdict yet. Do not label `RELEASE_READY=yes` until that gate exists or an explicitly approved replacement independent review is completed.
- CURRENT remains M7.2 in Asana until the owner-authenticated live PM enable -> restrictive `120 -> 119` -> root attestation/hot publication -> fresh-review rollback drill is actually executed and verified. In parallel, unresolved M7-wide work remains structured daily primitives, Operations Console v2, host telemetry, lifecycle/update, whole-product acceptance and final SentinelX-OFF cutover.
- NEXT safe source step while external review is quota-blocked: continue the canonical M7 plan with the first independently testable structured-admin primitive slice, without production deploy or privilege broadening; keep PR/HANDOFF/Asana synchronized after every GREEN commit.

## Objective / owner acceptance

- Owner rejects a partial/Frankenstein release. Sentinel_BS is NOT finished until the complete M7 product and final M7.9 SentinelX-OFF acceptance pass.
- SentinelX remains fallback/reference during M7. FRANEK remains blocked until M7.9.
- Canonical spec: `docs/superpowers/specs/2026-09-19-m7-product-finish-line-design.md`.
- Canonical plan: `docs/superpowers/plans/2026-09-19-m7-product-finish-line.md`.
- Asana owner-visible M7 ordering is authoritative. CURRENT = M7.2 Policy Manager v2.

## 2026-09-20 exact-head checkpoint — historical (superseded by final SESSION HANDOFF section)

- Current pushed implementation head: `44b5694dcbb418845c2c214afd4f14e75fdd9d83` (`fix(policy): quarantine base-digest reconciliation`); local branch and origin matched at commit time. Recovery `.bak.*` / `.sentinel-edit-backups/` remain intentionally untracked and untouched.
- Fresh exact-`4cafa30...` Codex review found one new P1: helper-success + authoritative base-digest reconciliation was scheduled immediately while the signed authorization could still remain valid. TDD reproduced the unsafe immediate scheduling on Python 3.12 and 3.13.
- Exact `44b5694...` fix preserves the durable compromised-Agent safety hold as `unknown`, removes the immediate `call_soon` reconciliation path, and reuses the existing quarantine scheduler so reconciliation cannot run before authorization `expires_at + policy clock skew + 1s`. The existing compromised-Agent regression remains GREEN.
- Fresh affected policy gate: `46/46 PASS` on Python 3.12 and `46/46 PASS` on Python 3.13. Fresh full source gate: `659/659 PASS` on Python 3.12 and `659/659 PASS` on Python 3.13; `pip check` x2, forced compileall x2, `systemd-analyze verify`, and `git diff --check` PASS. Only the two known upstream deprecation warnings remain.
- Deterministic exact-`44b5694...` release A/B: byte-identical SHA-256 `a047ff3b85f11773529460f1739e8cc3c4d456397b1887c1d64898aebe4d63ec`; size `49,440,910` bytes. Manifest SHA-256 `4667d2fafe41566e5f745a53f2a2e9a0ed7e4677c807280ca0a0e8f677e729da`; release id exact `44b5694dcbb418845c2c214afd4f14e75fdd9d83`; 4,775 manifest entries; bundled bytecode count `0`; fresh strict manifest verify PASS.
- Offline compatibility drill PASS: clean `e151397...` install -> `44b5694...` upgrade with PM OFF -> rollback to `e151397...`; `hub.env` SHA `5c17c93f5eb46c3f6d9f6a65d384c2481da51e5ae5fe6c3cd4afabdb66bac3b3` preserved byte-for-byte and both installed release manifests verify.
- Fresh whole-branch Codex re-review was requested on PR #1 for exact `44b5694...` (request comment id `5750945065`). At this checkpoint no Codex review for that exact commit has returned yet. Therefore `RELEASE_READY` remains **NOT_VERIFIED / REVIEW_PENDING**.
- Production was not mutated in this source/review cycle. Last verified live M7.2 pilot remains CT103 + os1 on `e151397...` with Policy Manager OFF; do not reinterpret that historical live state as a fresh guard.
- Verified owner subject remains available but intentionally absent from repo/Asana/HANDOFF. Explicit CT103 targeting through the previously operator-approved `/usr/sbin/pct` path remains required once the exact-head review gate is clean.

## Repository / reviewed release

- Repo `llipinsk82-rgb/Sentinel_BS`; worktree `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-policy-manager`; branch `feature/m5b-policy-manager`; base main `8165195f4e6fe072238a8fb27ff5a328ad2a2650`.
- Exact reviewed + deployed M7.2 release SHA: `e1513975c3657707d6e998835d7eba01b90201a8` (`docs: checkpoint m7.2 trailing-dot origin gate`), containing source fix `8c492fb7e48e9f2a4902a561534ea1404fac9870`.
- Exact `e151397...` Codex whole-branch review: `Didn't find any major issues`; no fresh actionable BLOCKER/IMPORTANT finding published for that reviewed commit.
- M7.2 lineage after initial `c0fdd5a...`: `156d77e...` -> `e7ce3f1...` -> `9739827...` -> `314b201...` -> `471e126...` -> `8c492fb...` -> reviewed release checkpoint `e151397...`.
- Draft PR #1 remains open/draft. Do not merge as part of M7.2 live acceptance.
- Intentionally preserved untracked `.sentinel-edit-backups/` and `.bak.*` recovery files remain. DO NOT reset/clean/delete them.

## M7.1 — DONE

- M7.1 canonical one-file host config is DONE in pushed commit `6f5ea77...`.
- Final gate: Python 3.12 `564/564 PASS`; Python 3.13 `564/564 PASS`; pip check, compileall, diff-check PASS.

## M7.2 — SOURCE/ARTIFACT GREEN / EXACT-HEAD REVIEW PENDING

- Full `AgentConfigV1` V2 authority, V1 compatibility, structured/Advanced editing, immutable base/desired review storage, semantic diff/risk, stale-review CAS, bounded unknown recovery, audited fresh-review rollback, V2 privileged dispatch, descriptor-safe root edits and browser-canonical Origin validation are implemented.
- Final trailing-dot Origin finding reproduced TDD RED as exactly 4 failures for `https://127.0.0x1.` and `https://example.127.` across runtime+installer. Fix `8c492fb...` removes only the terminal empty root label before the existing WHATWG `ends in a number` test; regression also covers `https://127.0.0.1.`.
- Final source gate: Python 3.12 `620/620 PASS`; Python 3.13 `620/620 PASS`; targeted Origin `50/50 PASS` x2; affected policy-security+installer `99/99 PASS` x2; pip check x2, compileall -f x2, systemd-analyze verify, git diff --check PASS. Only the two known upstream deprecation warnings remain.

### Deterministic release — GREEN

- Clean detached exact-`e151397...` worktree built with portable CPython 3.12.14 and `PYTHONDONTWRITEBYTECODE=1` / `-B`; main worktree recovery artifacts untouched.
- A/B archives byte-identical: SHA-256 `fc077f241e5f0772b804c5cd6a6aae8eaad1721cdba553ac439509c960542a3f`; size `49,438,088` bytes each.
- Manifest SHA-256 `0a6c9ace2103db6ddcb1d261c2d8bad9113a6ebbeec830cb5ac70e259f9c6580`; exact release id `e1513975c3657707d6e998835d7eba01b90201a8`; `4,775` entries; bundled runtime bytecode count = 0.
- Fresh extract strict manifest verify PASS.
- Packaged fresh Hub install PASS with PM OFF; packaged imports PASS; installed manifest verify PASS; break-glass target mode 0750.
- Packaged MCP surface exactly 10 tools: `audit_recent, host_capabilities, host_edit, host_exec, host_git, host_read, host_script_run, host_service, hosts_list, job_get`.
- Offline compatibility drill using verified prior `156d77e...`: old install -> upgrade `e151397...` -> rollback `156d77e...` PASS; hub.env SHA preserved byte-for-byte; both installed manifests verify PASS.

### Backups / rollback — GREEN

- Predeploy backups on CT103 and os1: `/var/backups/sentinel-bs-m72-pre-e151397-20260919T231445Z`.
- Off-host copy: `/opt/bs-sandbox/backups/sentinel-bs-m72-pre-e151397-20260919T231445Z`.
- Off-host SHA-256: CT103 `hub.db` `7ad2c0b92b15cab0d991f71742fb10807b61a4d824f3eeac1436c44a482cf770`; CT103 `/etc/sentinel-bs` archive `8bf3bc47b055ff221d11fb7b15c90a2af31bb3b2d0ae8165e366e5b854be6f02`; os1 `/etc/sentinel-bs` archive `0c370b576b2e3c655f8dc5de1b203628ec258626d02c7787d553262668a3e311`.
- Artifact SHA matched `fc077f...42a3f` on Proxmox, CT103 and os1 before install.
- Common rollback release `156d77eb7458cc9296dcc5f658ba15f5323dbdcc` exists on CT103 and os1 and fresh strict `sentinel-bs-breakglass verify-release` PASS on both.

### Disabled-mode live rollout — GREEN

- CT103 Hub upgraded `156d77e...` -> exact `e151397...`; `/etc/sentinel-bs/hub.env` SHA unchanged before/after: `47f11a0ebc68a99df85c6bf0ed7bc93c70b28ba4c5e2e550886ba17e3fd382ca`; Policy Manager remains explicitly OFF.
- Hub final: active/running, `NRestarts=0`, `/healthz` PASS, fleet 4/4 ONLINE, current `e151397...` break-glass check/verify PASS, rollback `156d77e...` verify PASS, live MCP exact 10/10, unauthenticated public `/panel/` and `/panel/operations` = 403.
- First immediate post-install health probe hit `ConnectionRefusedError` while systemd already showed active. Systematic diagnosis proved a readiness race only: restart 23:15:45, Uvicorn bound `0.0.0.0:8780` at 23:15:47, `NRestarts=0`, then all four Agent WebSockets reconnected. No speculative fix/rollback was applied; subsequent fresh health acceptance PASS.
- os1 private pinned SSH alias is valid for `192.168.0.100` with pinned identity/known_hosts and `StrictHostKeyChecking yes`; no host-key bypass used.
- os1 upgraded `156d77e...` -> exact `e151397...`. Before/after SHA unchanged for config `6da5233201d05a51aba024a71120893ec52739f2c70c87af8df73b1ee588874b`, identity `2be074acb1c8eea5a544d5e967cdc9fcbc4959897d6e94260501c1c518b86163`, agent.env `77423f0f233099bec4fd4e66f5da1de6a0d55ffdd8ab7853fe9b776987315c19`, policy-authority pub `e55b08a5557bbfe76fd113cc7d0ba8d495c7ad1740cd2e85665c6ab20be713c8`, attestation key `feb694534ac4f3de7356d74cb7429c671c8136b205429f3b06702b3ca6abfef9`.
- os1 final: Agent active/running, privileged socket active, `NRestarts=0`, current `e151397...` check/verify PASS, rollback `156d77e...` verify PASS.
- Fresh root attestation PASS: host id `d7f253f3-08ff-4820-bb8e-7b35035c5a37`; config digest `31dbe36c94bc6944695c8ee74efa92f78fcf00979840b6b1f0aecac324a6f6eb`; policy digest `93ba516308daf9550c4edc072b09edd705ae457768a03da226bf8525cd456db5`; runtime ConfigManager digest exactly matches signed attestation.
- Proxmox/os2/Franek were not mass-upgraded in this M7.2 pilot; they remain connected/ONLINE. M7.2 disabled-mode acceptance intentionally targets Hub + os1 before owner-authenticated policy mutation.
- Operational targeting rule: SentinelX currently connects directly to Proxmox host `blackserv` (`host_e174a7a41f23328d`), not CT103. Never infer Hub production state from an implicit/local SentinelX target. Verify CT103 explicitly via `pct exec 103 -- ...`; otherwise Proxmox's separate `/opt/sentinel-bs/current` / service state can create a false Hub regression signal. os1 remains verified through the pinned `sentinel-bs-os1` SSH alias.

## Asana / Codex

- Asana project `Sentinel_BS — CTO Control Loop`, GID `1218541828246152`.
- M7.1 task `1218654246151184` COMPLETE.
- M7.2 task `1218654304397724` remains CURRENT/incomplete. Latest release/live evidence comment GID `1218656334317938`.
- Fresh exact-`e151397...` Codex review is clean/no major issues. A HANDOFF-only docs checkpoint after this does not change the reviewed/deployed release SHA.

## REAL BLOCKER / RED FLAGS

- Verified Cloudflare Access owner `user_uuid/sub` was supplied by the owner in chat on 2026-09-20. Do NOT persist the UUID value in repo/Asana/logs; use it only for the reviewed bootstrap flow.
- Previous execution-tooling blocker remains RESOLVED: `/usr/sbin/pct` is operator-allowlisted, SentinelX reloaded successfully, and explicit CT103 targeting works. Current HOLD is only the pending exact-`44b5694...` Codex whole-branch review; no additional owner/operator input is required at this checkpoint.
- Live `/etc/sentinel-bs/policy-signing.seed` exists: `0640 root:sentinel-bs-hub`, 32 bytes. Live `/etc/sentinel-bs/panel-owner-subjects.json` and `/etc/sentinel-bs/panel-csrf.secret` are intentionally MISSING while PM is OFF.
- Do NOT fabricate owner subject, sniff/reuse JWT/cookie, disable auth, expose debug bypass, or directly edit authoritative policy config outside the reviewed flow.
- Owner identity gate is now cleared. The exact UUID value remains intentionally outside repo/Asana; do not request any additional Cloudflare token/cookie/JWT.
- Policy Manager remains OFF until that exact owner subject is bootstrapped through the reviewed installer.
- Prepared restrictive pilot remains os1 `max_timeout_seconds 120 -> 119`, then fresh root attestation/hot publication and fresh-review rollback to exact original semantic config/canonical digest. Stop on unknown/conflict/unhealthy state.
- Node remains absent, so standalone `node --check` is NOT_VERIFIED; route/template/JS contract tests are GREEN.

## NOT_VERIFIED / UNKNOWN

- Controlled reversible live Policy Review -> Apply -> hot publication -> fresh-review Rollback: NOT RUN. Owner identity is available; execution is held until exact-`44b5694...` Codex review returns clean and the reviewed release is deployed/bootstrapped.
- Fresh authenticated browser visual smoke after PM enable: NOT RUN. Owner identity is available; browser acceptance follows reviewed deploy/bootstrap.
- M7.2 therefore remains NOT DONE despite source/release/disabled-live GREEN.

## EXACT NEXT STEP

1. Wait only for the already-requested exact-head Codex whole-branch review of `44b5694...`; do not deploy if it reports any actionable BLOCKER/IMPORTANT finding. No user action is required for this gate.
2. If review is clean, fresh-verify CT103/os1 guard again, then create a fresh predeploy backup.
3. Deploy exact deterministic `44b5694...` to CT103 with Policy Manager still OFF, preserving current Hub/MCP/panel env values; verify exact current release, Hub active/NRestarts=0, health, 4/4 ONLINE, strict current+rollback release verification and public unauth 403.
4. Run reviewed `configure-hub` on the installed current release using the already-verified owner subject, preserving all existing env values. Verify owner allowlist + CSRF creation, signing seed preservation, exact public origin, permissions, PM ENABLED, Hub health/fleet and auth boundaries.
5. Authenticated browser Policy UI on os1: Limits -> `max_timeout_seconds 120 -> 119` -> Review changes -> Apply policy. No auth bypass.
6. Verify fresh root attestation reports desired config digest/value, hot runtime publication succeeded without Agent restart/reconnect regression, Hub health + 4/4 ONLINE stay GREEN.
7. Use `Review rollback` on the actually-applied V2 review, creating a fresh review of immutable base config; Apply rollback through the same owner-authenticated flow. Restoring `119 -> 120` is access expansion and must use the normal expansion confirmation.
8. Verify exact original semantic config/canonical digest restored, fresh root attestation PASS, health/fleet GREEN. Then update Asana/HANDOFF, mark M7.2 DONE and continue M7.3.

---

# M6 CURRENT — Sentinel_BS direct ChatGPT control plane / SentinelX retirement — 2026-09-19

- Owner reopened the project with one new primary goal: Sentinel_BS must replace SentinelX for normal daily work with ChatGPT. SentinelX is now development/recovery scaffolding only until M6 cutover; it is not the target architecture.
- Canonical M6 spec: `docs/superpowers/specs/2026-09-19-m6-sentinelx-retirement-design.md`. Canonical M6 implementation plan: `docs/superpowers/plans/2026-09-19-m6-sentinelx-retirement.md`.
- M6 sequence: direct ChatGPT MCP path -> daily admin parity -> multi-chat/reconnect/idempotency/audit -> independent break-glass -> SentinelX-off cutover -> retirement.
- Existing production Sentinel_BS remains healthy from the last verified guard: Hub CT103 on release implementation `5d8fa0dba17c12f7bf279e63c8e5397f7e036c98`, fleet 4/4 ONLINE, os1 max timeout 120, Policy Manager OFF. Previous Policy Manager browser mutation/rollback work is owner-deferred, not a technical PASS, and is not a blocker for ordinary administration.
- First concrete M6.1 gap: `/mcp` is already a remote Streamable HTTP MCP with exactly 10 tools, but external authorization is currently Cloudflare Access assertion based. Native ChatGPT custom MCP expects standard MCP OAuth resource metadata / bearer authorization for private user-scoped access. M6 will keep Cloudflare Access for the human panel and add a separate standards-compliant MCP OAuth boundary.
- Product entitlement gate discovered from current OpenAI documentation on 2026-09-19: full custom MCP write/modify actions are currently available to ChatGPT Business and Enterprise/Edu; Pro is read/fetch only, and the owner account is currently Plus. Therefore SERVER_READY can be completed technically on Sentinel_BS, but CHATGPT_NATIVE_READY and final SentinelX retirement must not be claimed until an eligible ChatGPT surface can perform the write acceptance. Do not bypass this by disabling auth or embedding static secrets.
- M6 Task 1 GREEN in implementation commit `4b8b2493b0db95d7478ab684c70bf0a38d2e5a99` (`feat(mcp): add oauth authorization boundary`), pushed local=origin feature. Added standards-oriented OAuth resource-server mode alongside legacy Cloudflare mode: fail-closed Bearer JWT validation with exact issuer/audience/expiry/signature checks, RFC9728 protected-resource metadata, generic 401 `WWW-Authenticate` challenge, trusted-internal no-token path preserved, public proxy bearer forwarding, and exact 10-tool surface unchanged. Exact issuer spelling (including trailing slash) is preserved to avoid MCP/OAuth discovery mismatch.
- Task 1 TDD evidence: initial RED 7 failed / 12 passed for missing OAuth behavior; JWT/env RED 6 failed / 11 passed; exact-issuer RED reproduced silent trailing-slash canonicalization. Final targeted gate 52/52 PASS on Python 3.12 and 52/52 on 3.13. Fresh full source gate after final fix: Python 3.12 `519/519` PASS + pip check + compileall + diff-check PASS; Python 3.13 `519/519` PASS + pip check + compileall PASS. Only the two known upstream Starlette/httpx + anyio deprecation warnings remain.
- External auth provider is intentionally not invented inside Sentinel_BS. The Hub is now an OAuth resource server; an actual OAuth/OIDC authorization server with refresh-token support must be selected/configured before native ChatGPT connection acceptance. OpenAI docs explicitly note `offline_access`/refresh-token support is needed for persistent OAuth connectivity.
- M6 Task 2 GREEN in implementation commit `517ecc03c02ad53fe4d311487ae1073b63c89856` (`feat(mcp): enforce scopes and actor attribution`), pushed local=origin feature. `sentinel:read` gates hosts/capabilities/read/job/audit; `sentinel:write` gates exec/script/edit/service/git. Trusted internal MCP remains explicit `mcp:internal`. OAuth actors are derived only from verified subject/client identity, component-bounded/stable, and never contain bearer token/full claims. Exact public MCP surface remains 10 tools.
- Task 2 TDD evidence: RED 4 failed / 20 passed; targeted GREEN 25/25 PASS on Python 3.12 and 25/25 on 3.13. Fresh full source gate: Python 3.12 `524/524` PASS; Python 3.13 `524/524` PASS; pip check, compileall and diff-check PASS.
- M6 Task 3 GREEN in implementation commit `d7f0792d1e510135b7027cc7b861c8b8b59da9bc` (`feat(mcp): make mutation retries idempotent`), pushed local=origin feature. Mutation tools accept optional bounded `operation_key`; JobStore persists only the key plus canonical request SHA-256, bound to actor/host/operation. Same key+same request returns the original job without redispatch; mismatched payload fails closed with `idempotency_conflict`; a fresh JobBroker instance on the same DB resolves the original job without duplicate Agent send. Read-only tools are not deduplicated.
- Task 3 TDD evidence: RED 6 failed / 25 passed; targeted GREEN 31/31 PASS on Python 3.12 and 31/31 on 3.13. Fresh full source gate: Python 3.12 `529/529` PASS; Python 3.13 `529/529` PASS; pip check, compileall and diff-check PASS.
- M6 Task 4 GREEN in implementation commit `16bbbe627ee0d18c8541522cb463792be04ece29` (`feat(ops): add sentinel bs break glass`), pushed local=origin feature. Added independent root-only local CLI `sentinel-bs-breakglass` with no network listener and no arbitrary shell/script option. Allowed actions are fixed: status/check/restart for Sentinel_BS units, verify an exact installed release SHA, and re-activate a verified installed release using the existing rollback primitive. Installer places an independent helper toolset under `/usr/local/lib/sentinel-bs-breakglass` plus `/usr/local/sbin/sentinel-bs-breakglass`, outside the `current` symlink. Bounded local JSONL audit records action/result/role/release only.
- Task 4 TDD evidence: initial RED import failure because the entry point did not exist; after implementation old release fixtures exposed the new artifact contract (38 failed / 55 passed) and were updated rather than weakening installer validation. Final focused break-glass/installer/release gate: `94/94` PASS on Python 3.12 and `94/94` PASS on Python 3.13. Fresh full source gate after executable-shebang self-review fix: Python 3.12 `537/537` PASS; Python 3.13 `537/537` PASS; pip check, compileall and diff-check PASS.
- M6 Task 5 GREEN in commit `c5c60f8870c25c5e454cdeb063a6dd596d734b4b` (`test(m6): prove direct chatgpt control plane`), pushed local=origin feature. Acceptance harness uses real Streamable HTTP + OAuth middleware + exact production 10-tool definitions and exercises all daily tool surfaces. It caught and fixed a real `host_service` name-shadowing bug without changing the public parameter name.
- SERVER_READY evidence: disposable real Hub + real AgentRuntime + WebSocket agent + OAuth bearer client completed `hosts_list`, `host_read`, harmless `host_edit`, `job_get` and `audit_recent`; file mutation verified and audit actor was bounded `mcp:oauth:*`; SentinelX was not in the MCP request path. Final source gate after the real-agent smoke: Python 3.12 `541/541` PASS; Python 3.13 `541/541` PASS; pip check, compileall and diff-check PASS; public MCP remains exactly 10 tools.
- Native ChatGPT write acceptance is currently `PRODUCT_GATE`, not a server defect: OpenAI Help Center checked 2026-09-19 states full custom MCP including write/modify is available to Business and Enterprise/Edu; Pro is read/fetch only; owner account is Plus. Do not weaken auth or claim native write PASS on Plus. Runbook: `docs/runbooks/sentinel-bs-chatgpt.md`.
- NEXT: M6 Task 6 — cutover/retirement decision. Complete all server-side retirement prerequisites now; final SentinelX disconnect is blocked until an eligible ChatGPT surface can perform native write acceptance, unless a separately reviewed Plus-compatible OpenAI integration path is proven.

## M6 Plus/Work Operations Console — LIVE / WORK_READY — 2026-09-19

- Plus-compatible path is now deployed: `ChatGPT Work Cloud Browser -> https://hub.blackserv.eu/panel/operations -> existing Sentinel_BS broker/policy/audit -> Agent`. This does not weaken MCP auth and does not re-enable Policy Manager mutation.
- Exact live Hub source release: `2e848f02e57916471a4cf91eed8a0dd555ddf08a` (`feat(panel): make operations console Work-ready`). Deterministic A/B archive SHA-256: `34ecf6a8e6fb0ee7ccfe985b6617ac683ec0f666f022a828d24c22eb3fc096d2`; byte-identical PASS; release wheel contains Operations assets/stable DOM contract; immutable runtime bytecode 0.
- Source verification: Operations/panel focused gate `14/14` PASS; full source gate `558/558` PASS on Python 3.12 and `558/558` PASS on Python 3.13; `pip check`, compileall and `git diff --check` PASS.
- Work-readiness contract: stable element IDs `operations-form`, `operations-host`, `operations-operation`, `operations-payload`, `operations-confirmation`, `operations-run`; exact 10 operation hints/examples; mutating operations are explicitly marked and still require literal `CONFIRM`; CSRF and Cloudflare Access subject binding unchanged.
- Live CT103 rollout: `hub.env` SHA preserved 1:1; Hub active; NRestarts=0; fleet 4/4 ONLINE; break-glass `check` + `verify-release` PASS. Public unauthenticated `/panel/operations` returns 403.
- Live post-deploy smoke through the real Hub MCP (SentinelX only launched the harness, was not in the request path): exact 10/10 tools; `hosts_list` = 4 hosts / 4 online; `host_capabilities` PASS; harmless real `host_read(/etc/os-release)` PASS; post-smoke immutable runtime bytecode remains 0 and release verify still PASS.
- SentinelX remains fallback only until the final ChatGPT Work Cloud Browser acceptance is run with SentinelX unavailable from the request path. After that acceptance, retire SentinelX.

---

# R15 FINAL checkpoint — 2026-09-18 00:40 Europe/London

- Canonical Asana CURRENT remains `FINAL: Full source gates + Codex re-review` (`1218542197852509`). Release Gate is CLOSED; production untouched.
- Exact feature code commit: `b3465512b1b93666411a4fb4b9ee7b9916c54111` (`fix: recover policy apply audit failures`), pushed local=origin feature; `origin/main` remains `8165195f4e6fe072238a8fb27ff5a328ad2a2650`.
- R15 findings fixed: terminal policy_apply status+audit persistence failure is bounded live to durable `unknown` with append-only transition evidence; startup inflight `applying -> unknown` recovery atomically writes transition plus one redacted initiating `policy_apply` audit event and rolls back if audit insertion fails.
- Focused storage/policy-control gate: 30/30 PASS on Python 3.12 and 30/30 PASS on Python 3.13.
- Full exact-code source gate: Python 3.12 = 443/443 PASS, pip check PASS, compileall PASS; Python 3.13 = 443/443 PASS, pip check PASS, compileall PASS; only 2 known upstream deprecation warnings per runtime; `git diff --check` PASS.
- NEXT: commit/push this HANDOFF checkpoint, refresh Draft PR #1 to exact new head/evidence, request fresh whole-branch `@codex review`. Do not enter Release Gate unless independent exact-head result is BLOCKER=0 IMPORTANT=0 RELEASE_READY=yes.


## 2026-09-17 — R11 trusted enrollment recovery

- Codex P1 finding `discussion_r4035641887` fixed: trusted enrollment now persists a root-owned `0600` pending enrollment receipt, bound to the existing attestation key, before root trust finalization.
- If trust finalization or `identity.json` persistence fails/crashes after the Hub consumed the one-time token, the next trusted enrollment invocation recovers the same `host_id` and credential locally without calling `/api/enroll` again; after identity persistence the receipt is fsync-removed.
- TDD RED reproduced the failure (`len(calls)==2`); GREEN recovery test proves retry keeps the same host and performs only one Hub enrollment.
- Focused regression: `tests/test_agent_cli.py tests/test_policy_trust.py tests/test_m5b_policy_manager_integration.py` => 21 passed; `pip check`, `compileall`, `git diff --check` PASS.
- Fresh full source gates after the fix: Python 3.12 = 430 passed / 2 known upstream warnings; Python 3.13 = 430 passed / 2 known upstream warnings; pip check + compileall PASS on both; git diff --check PASS.

# CHAT HANDOFF / OWNER STOP — 2026-09-16 19:15 Europe/London

- Owner explicitly ordered STOP: no further coding, release work, deploys, loops or schedules in this chat. Handoff only.
- `Sentinel_BS CTO Loop` automation `6aa5aa05b6108191bfda3f8cc6e9d65f` is DISABLED; 07:00 report is already disabled; final automation check showed all historical loops/schedules disabled.
- Asana project `Sentinel_BS — CTO Control Loop` (`1218541828246152`) is now ON HOLD for chat handoff only. Status update GID `1218560543095217`. Canonical CURRENT remains `FINAL: Full source gates + Codex re-review` task `1218542197852509`.
- Local branch `feature/m5b-policy-manager`; committed code HEAD before handoff-only doc edit: `b80849cb437f6d12cd26e2ac3783dc11696791a7`; `origin/main=8165195f4e6fe072238a8fb27ff5a328ad2a2650`; remote feature/PR #1 still at `96e91eada59f7d286216404b8594b0af247f4b7b` and is stale until the next chat finishes FINAL and pushes.
- IMPORTANT dirty checkpoint preserved: `tests/test_installer_layout.py` has the first of two runtime-invalid installer fixtures changed from symlink-loop to deterministic embedded-NUL path; the second fixture still uses symlink-loop. Safe-editor backup `tests/test_installer_layout.py.bak.20260916-172206-608318` exists. DO NOT reset/clean.
- FINAL gate attempt: Python 3.12 `393 passed`; Python 3.13 `391 passed / 2 failed`; the two failures are the new symlink-loop portability fixtures. Manual probe verified embedded-NUL path gives `AgentConfigV1 PASS / ConfigManager FAIL` on both 3.12 and 3.13.
- Exact NEXT for new chat: inspect status/diff → convert second fixture to embedded-NUL → focused both envs → remove only verified `.bak` → diff-check → commit portability fix → full 3.12/3.13 + pip check + compileall + exact 10 MCP tools → push exact branch HEAD → fresh `@codex review` on Draft PR #1 → only after `BLOCKER=0 / IMPORTANT=0 / RELEASE_READY=yes` move to Asana Release Gate.
- Full start/handoff file prepared for owner to give the next chat: `SENTINEL_BS_START_DLA_NOWEGO_CHATU_2026-09-16.md`. It contains SentinelX, hosts/IPs, Asana IDs, Git/Codex/Cloudflare contracts, security file paths, architecture, release gates and operating rules. It intentionally contains NO plaintext passwords/tokens/private keys; secrets remain in connected credential stores/root-owned files and must never be copied into chat.
- Continuity context: `sentinelx_context_sxc_DH6PYTRD` (`sxc_DH6PYTRD`), last observed revision 44 before final handoff save.

---

# M5B-1 Task 14 R2 — installer runtime ConfigManager validation GREEN — 2026-09-16

- Codex R2 finding `Installer validates runtime ConfigManager semantics` addressed.
- Agent installer validation now runs both strict `AgentConfigV1` validation and the release's real `sentinel_bs_agent.config.ConfigManager.load()` before first-install activation or upgrade switch.
- This catches configs that are schema-valid but fail real runtime semantics; TDD fixture uses an absolute path traversing a symlink loop, which the strict lexical model accepts but runtime `Path.resolve(strict=False)` rejects.
- First install and upgrade paths both fail closed before `current` switch on runtime-invalid config.
- TDD RED: 2 failing tests before implementation. Fresh focused regression: runtime mismatch tests `2 passed`; `tests/test_installer_layout.py tests/test_agent_config.py` => `31 passed`; `git diff --check` PASS.
- Main/live untouched. NEXT selected only after re-reading Asana per CTO Loop Commandment.

---

# M5B-1 Task 14 R2 — owner ACK gate GREEN — 2026-09-16

- Codex R2 finding `Owner ACK gates reconciled success` addressed.
- `applied_after_unknown_awaiting_owner_ack` is now part of the durable one-active-apply-per-host uniqueness guard, so no second mutation can start before acknowledgement.
- Storage exposes explicit `acknowledge_policy_apply()` which atomically transitions awaiting-ACK -> applied and appends immutable transition evidence with desired digest + timestamp.
- Policy panel exposes the active apply id and renders an explicit owner acknowledgement action only for the reconciled-success incident state.
- ACK POST is owner-gated and requires exact Origin + valid CSRF; stale/wrong apply ids are rejected with 409. Successful ACK performs a 303 full page reload so normal editing is re-evaluated from authoritative state.
- TDD RED reproduced missing active unique guard / missing ACK method and missing panel ACK surface. Fresh focused regression: `tests/test_storage.py tests/test_policy_panel_routes.py tests/test_policy_control_service.py` => `26 passed, 2 known upstream warnings`; `git diff --check` PASS.
- Main/live untouched. NEXT must be selected by re-reading Asana per CTO Loop Commandment.

---

# M5B-1 Task 14 R2 — Policy Manager security file ownership GREEN — 2026-09-16

- Codex R2 finding `Fail closed on security-file group + parent ownership` addressed.
- Enabled Policy Manager startup now resolves the expected `sentinel-bs-hub` group and rejects any owner/CSRF/signing security file whose GID differs, while retaining exact regular-file/no-symlink/`0640` checks.
- The immediate security parent directory is now required to be a real directory, root-owned in production, and not group/other writable.
- Tests inject the current test GID only when `enforce_root_owner=False`; production defaults remain strict and fail closed if `sentinel-bs-hub` is unavailable.
- TDD RED: 2 failed / 3 passed before implementation. Fresh security/integration regression: `46 passed, 2 known upstream warnings`; `git diff --check` PASS.
- Main/live untouched. NEXT selected only after re-reading Asana per CTO Loop Commandment.

---

# M5B-1 Task 14 R2 — durable unknown transition history GREEN — 2026-09-16

- Codex R2 finding `Preserve unknown transition durable history` addressed in storage with append-only `policy_apply_transitions` evidence.
- Startup recovery now records durable `applying -> unknown` transition evidence with timestamp; later reconciliation records `unknown -> terminal/awaiting-owner-ACK` plus observed config digest and timestamp.
- Transition rows are immutable via SQLite UPDATE/DELETE guards; existing `policy_applies` current-state row remains the operational projection while transition history preserves the incident trail.
- Fresh focused regression: `tests/test_storage.py tests/test_policy_control_service.py tests/test_authenticated_agent_ws.py` => `16 passed, 2 known upstream warnings`; `git diff --check` PASS.
- Main/live untouched. NEXT is always selected by re-reading Asana `Sentinel_BS — CTO Control Loop` per the permanent CTO Loop Commandment.

---

# M5B-1 Task 13 GREEN — end-to-end policy control — 2026-09-16

- Commit `8023f30 test: verify policy manager end to end`.
- Production `create_app()` now composes Policy Manager security, durable review/apply service, Hub signing authority, panel backend and installer-provided environment wiring without adding any public MCP tool.
- Real E2E: Hub + Agent + Unix root-helper + owner panel + one live MCP session; restrictive policy apply preserves the same Agent session generation and exact 10-tool MCP surface, while a removed command is denied immediately after hot apply.
- Compromised-Agent negative E2E: forged `helper_success` without matching fresh root attestation is persisted/returned as `unknown`, never authoritative `Applied`.
- Task 13 focused security/integration gate: `56 passed`; canonical full source gates as root: Python 3.12 `374 passed, 2 known upstream warnings`, Python 3.13 `374 passed, 2 known upstream warnings`; both `pip check` PASS and compileall PASS; `git diff --check` PASS.
- Main/live remain untouched. NEXT: Task 14 independent whole-branch security review, deterministic release x2, offline smoke, then private-first controlled rollout only after every release gate is GREEN.

---

# M5B-1 Task 12 GREEN — owner Policy Manager UX — 2026-09-16

- Commit `824be6f feat: add owner policy manager ux`.
- Added route-backed Policy Manager UX for Commands, Paths, Services, Capabilities and Limits with local structured draft editing, add/remove controls, server-authoritative Review/apply flow, semantic diff, risk framing, app-owned high-risk confirmation, read-only fallback for legacy/non-owner hosts, conflict/unknown handling, root-attested Policy version display, unsaved-changes guard, responsive compact Jinja/HTMX UI and hostile-value escaping.
- Security boundary preserved: mutation routes only exist when Policy Manager mode is enabled; owner subject + exact Origin + CSRF required server-side; no native browser confirm/prompt/alert; no CDN/`|safe`; Agent helper result never becomes authoritative Applied without root attestation.
- Focused panel regression: `37 passed`; full Python 3.12 suite immediately before checkpoint: `371 passed, 2 known upstream warnings`; `git diff --check` PASS.
- Main/live untouched. NEXT: Task 13 RED end-to-end compatibility + compromised-Agent negative test + exact 10-tool MCP boundary; then full 3.12/3.13 gates and Task 14 release/security review.

---

# M5B-1 Task 11 GREEN — installer bootstrap/preservation — 2026-09-16 night shift

- Continued from `b32b3e4`; branch `feature/m5b-policy-manager`, no reset/clean, main/live untouched.
- Task 11 installer RED proved missing explicit Policy Manager bootstrap and env wiring: `2 failed`.
- Minimal GREEN adds explicit `policy_manager_mode`, public Origin, owner-subject source, preserved root security material paths, atomic 32-byte CSRF/signing seed creation, and upgrade preservation. Mode `off` creates no security material.
- Task 11 + M5A auth/integration regression: `51 passed`; `git diff --check` PASS before commit.
- NEXT: Task 12 RED route/security/template matrix and compact Jinja/HTMX Policy Manager UX. Production remains forbidden before Task 14 release gates.

---
# M5B-1 Task 11 IN PROGRESS — owner + Origin/CSRF GREEN — 2026-09-16 night shift

- Continued from `91b3422`; branch `feature/m5b-policy-manager`, no reset/clean, main/live untouched.
- Added RED `tests/test_policy_panel_security.py`; initial collection failed because `panel.policy_security` did not exist, establishing the missing boundary.
- Minimal GREEN commit `1f4cb8f feat: enforce policy panel csrf boundary`: strict enabled-mode Cloudflare auth requirement, bare HTTPS public Origin, strict owner allowlist, exact 32-byte CSRF/signing files, owner membership, subject-bound 15-minute HMAC CSRF and exact-single-Origin/token checks.
- Focused security/auth regression: `27 passed`; `git diff --check` PASS before commit. Public MCP unchanged.
- NEXT: finish Task 11 startup/env wiring + installer bootstrap/preservation tests, then full Task 11 + M5A auth regression and independent security review. Production remains forbidden before Task 14 release gates.

---

# M5B-1 Task 11 IN PROGRESS — verified owner identity slice — 2026-09-16 night shift

- Task 10 durable review/recovery checkpoint remains GREEN (`d32b501` + `e81c2d8`); moved forward rather than reopening closed slices.
- Task 11 first RED proved Cloudflare Access claims were verified but stable `sub` was not propagated and a verified token without `sub` still passed. RED: `2 failed, 22 passed`.
- Minimal GREEN: Panel auth now requires a non-empty verified JWT `sub`, stores only that stable identity in request-local `scope["sentinel_bs.panel_subject"]`, and does not propagate raw JWT/full claims. Missing subject is fixed 403. Focused auth regression: `24 passed`; `git diff --check` PASS.
- Commit: `8991cab feat: bind verified panel subject`.
- Main/live untouched; public MCP surface unchanged. NEXT: continue Task 11 RED for fail-closed Policy Manager settings/owner file/public Origin/CSRF, then installer bootstrap and M5A auth regression.

---

# M5B-1 Task 10 GREEN — durable review/recovery state — 2026-09-16 night shift

- Completed Task 10 durable-state slice after deterministic risk GREEN: immutable SQLite policy review ledger, persisted apply ledger, optimistic review-base digest check, startup `applying→unknown`, and explicit unknown reconciliation.
- Reconciliation is fail-closed and never replays: observed desired digest → `applied_after_unknown_awaiting_owner_ack`; observed expected digest → `not_applied`; any third digest → `conflict`.
- Focused Task 10 + apply/root/state regression: `30 passed`; `git diff --check` PASS before commit.
- Main/live untouched; public MCP surface unchanged.
- NEXT: finish Task 10 service orchestration/CAS if required by plan contract, then Task 11 RED owner authorization + exact Origin + subject-bound CSRF. Do not touch production before release gates.

---

# M5B-1 Task 10 IN PROGRESS — deterministic risk GREEN — 2026-09-16 night shift

- Task 10 RED established missing deterministic risk classifier; minimal implementation is GREEN.
- Risk lattice: removals/restrictions remain `no_expansion`; command/service/file additions, feature enables and limit increases become `expands_access`; privileged grants/escalation and broad root RW grants become `high_risk`; mixed changes take highest risk.
- Focused policy-control/storage/apply regression: `8 passed`; Pydantic instance-field deprecation removed; `git diff --check` PASS.
- NEXT within Task 10: RED durable schema/review ledger, optimistic review-base conflict, startup `applying→unknown`, and explicit unknown reconciliation (`desired→applied-after-unknown-awaiting-owner-ack`, expected→not-applied, other→conflict). Never auto-replay.

---

# M5B-1 Task 9 GREEN — 2026-09-16 night shift

- Task 9 implements generation-bound apply transport without adding MCP tools: Hub registers result waiter before send; Agent relays exact signed authorization to root helper; helper response is transport-only; Agent reloads/publishes only when observed digest matches the root-written config.
- Hub `PolicyApplyCoordinator` never treats `helper_success` as authoritative. It issues a fresh one-time state challenge and returns `applied` only after a valid attestation-key signature bound to current host/challenge/nonce and exact `desired_config_digest`; mismatch/timeout/disconnect/signature failure becomes `unknown`, never replay.
- Incoming `POLICY_APPLY_RESULT` is accepted only on the negotiated current session generation. Stale sessions cannot satisfy apply waiters.
- Compromised-Agent regression proves forged/immediate helper-success with mismatched root state cannot become Applied. Matching fresh root state is required.
- Focused Task 8/9 + runtime/session/reconnect regression: `44 passed`; `git diff --check` PASS. Public MCP surface code remains untouched.
- Independent Codex review still pending because bootstrap SSH host-key verification fails before execution; no trust bypass performed.
- Main/live untouched. NEXT: Task 10 RED durable Hub policy state + deterministic diff/risk + review/apply ledger + unknown reconciliation; then Task 11 browser security.

---

# M5B-1 Task 8 GREEN — 2026-09-16 night shift

- Branch/worktree: `feature/m5b-policy-manager` / `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-policy-manager`; pre-change HEAD `694adcf`.
- Task 8 implements root-only signed policy apply under the existing policy transaction lock: exact Ed25519 authority envelope verification, host/key/time binding, current-config digest CAS, desired digest reconstruction preserving the agent section, strict no-symlink/root-owned inputs, descriptor-based atomic config write + fsync, and durable root-owned replay ledger.
- Root helper accepts only exact `{kind: policy_apply, authorization: ...}` control requests and returns bounded status/digest or fixed `policy_apply_failed`; raw config/signature reasons are not returned.
- Security matrix covers bad signature, wrong host, expiry, desired-digest mismatch, CAS conflict preserving bytes, replay across calls, symlink config/ledger rejection, injected atomic-write failure preserving prior config, and concurrent same-base applies serializing to one success + one conflict.
- Focused Task 8 + privileged regression: `24 passed`; `git diff --check` PASS. Python bytecode writes disabled during tests.
- Independent Codex VM101 review channel remains unavailable: direct bootstrap SSH reached VM101 path but failed host-key verification before Codex execution. No SSH trust guard or credential store was bypassed. Local diff/security review found no blocker; full independent review remains required before release gate.
- Main/live untouched; public MCP surface unchanged.
- NEXT: Task 9 RED compromised-Agent and real apply integration; Agent helper result remains non-authoritative and Hub may mark Applied only after a fresh matching root-signed state attestation.

---

# M5B-1 Task 7 GREEN — 2026-09-16 night shift

- Branch/worktree: `feature/m5b-policy-manager` / `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-policy-manager`.
- Task 7 committed: `60966d0 feat: negotiate policy state control plane`.
- RED established negotiation/session gaps; focused Task 7 + M5B-0 session/MCP regression: `22 passed`; `git diff --check` PASS.
- New Agent advertises exact `policy_manager_v1`; new Hub ACKs only exact feature, legacy empty PONG remains compatible and disables policy control. Malformed non-empty ACK fails closed.
- Negotiated feature state is bound to `SessionHandle.generation`; policy-state challenge waiters are keyed by host + generation + challenge ID, so stale sessions cannot satisfy a current challenge.
- Agent relays negotiated state challenges only to the privileged helper and returns the signed attestation envelope; Hub accepts only a matching outstanding challenge on the current negotiated session. No apply path and no MCP surface change were added.
- Independent Codex VM101 invocation was attempted through the existing bootstrap SSH path but blocked by the platform safety layer before execution; no credential store was read and no guard was bypassed. Local security diff review found no Task-7 BLOCKER/IMPORTANT; public MCP files are unchanged.
- Safe-editor backup artifacts were removed; no reset/clean. Main/live untouched.
- NEXT: Task 8 RED security matrix for root-signed apply, locked CAS, durable replay ledger and descriptor-hardened atomic config write. Agent apply result remains non-authoritative; authoritative Applied is reserved for Task 9 fresh root attestation.

---

# M5B-1 Task 6 GREEN — 2026-09-16 night shift

- Branch/worktree: `feature/m5b-policy-manager` / `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-policy-manager`.
- Task 6 committed: `b8946e9 feat: add root policy attestation trust`.
- Focused Task 6 + authenticated WS regression: `22 passed`; `git diff --check` PASS before commit.
- Implemented immutable enrollment/migration attestation-key binding, agent credential cannot replace trust, strict no-symlink/root-owned trust-file validation, root-only Ed25519 attestation seed, exact signed managed-config state challenge with host/nonce/expiry checks, installer/CLI wiring.
- Removed only generated safe-editor `.bak.20260915-*` artifacts; no reset/clean. Main/live untouched.
- Fresh pre-Task-7 baseline: agent/hub/session/M3A MCP regression `7 passed`; no existing `policy_manager_v1` negotiation implementation found.
- NEXT: Task 7 RED compatibility matrix and generation-bound policy state challenge relay. Public MCP must remain exactly 10 tools.

---

# M5B-1 Task 2 GREEN — 2026-09-15 night shift

- Branch/worktree: `feature/m5b-policy-manager` / `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-policy-manager`.
- Task 1 remains complete: `074e494 feat: harden strict policy control models`; focused policy-model gate 22/22 PASS.
- Task 2 complete: `7b56d59 feat: add signed policy protocol`.
- Task 2 added strict Ed25519 `SignatureEnvelopeV1`, `PolicyConfirmationBindingV1`, `PolicyStateAttestationSignedV1`, `PolicyApplyAuthorizationV1`, canonical base64url verification, deterministic key IDs, exact signature length validation, known-byte Ed25519 fixtures, HELLO `policy_manager_v1` negotiation payload, four policy MessageType values, strict challenge/attestation/apply/result payloads and explicit rejection of authoritative `status=applied` from Agent.
- Focused Task 2 regression: `tests/test_policy_crypto.py tests/test_protocol.py tests/test_agent_client.py tests/test_hub_agent_ws.py` => 19 passed, 2 known upstream warnings; shared compileall PASS; `git diff --check` PASS; safe-editor `.bak` files removed before commit.
- Public MCP surface has not been changed; production/main untouched.
- NEXT: Task 3 from `docs/superpowers/plans/2026-09-15-m5b-policy-manager.md`: RED tests for managed `AgentConfigV1` projection, stable root-authoritative `config_digest`, and legacy/unknown config remaining runnable but read-only/non-mutable for Policy Manager. Continue TDD without waiting for owner.

---

# M5B-1 design GREEN / implementation start — 2026-09-15

- Worktree: `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-policy-manager`, branch `feature/m5b-policy-manager`, based on stable `origin/main=8165195f4e6fe072238a8fb27ff5a328ad2a2650` plus UX commit `9128e89`.
- UX input from Frontend Design Premium is integrated as docs only: `DESIGN.md`, `UX-CONTRACT.md`, `docs/superpowers/specs/2026-09-15-m5b-policy-manager-ux-design.md`.
- Baseline before M5B-1 source changes: Python 3.12 `273 passed, 2 known upstream warnings`.
- Architecture: `docs/superpowers/specs/2026-09-15-m5b-policy-manager-architecture.md`.
- Final independent Codex design review after six iterations: `BLOCKER none / IMPORTANT none / DESIGN_READY=yes`; one wording-only MINOR was corrected immediately. Core invariant: Agent apply result is transport-only; authoritative `applied` requires a fresh root-signed post-apply attestation matching `desired_config_digest`.
- Security model now includes: strict `AgentConfigV1`/`PolicyDocumentV1`; shared canonical bytes; Ed25519 root↔Hub trust in both directions; one-time root-attested state challenges; signed apply CAS; root lock + replay ledger + atomic config write; immutable M5B-1 trust keys; owner-sub allowlist; exact Origin + CSRF; config-preserving upgrades; one runtime publication lock; live limits; exact mutual `policy_manager_v1` negotiation; exact 10 public MCP tools unchanged.
- Implementation plan: `docs/superpowers/plans/2026-09-15-m5b-policy-manager.md` — 14 TDD tasks, release/rollout last.
- Standing execution mode: inline `/cto /loop`; do not stop for routine choices. NEXT: commit design/plan checkpoint, then Task 1 RED for strict shared policy/config models and canonical bytes.

---

# M5B-1 Policy Manager — STARTED — 2026-09-15

- Fresh worktree: `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-policy-manager`, branch `feature/m5b-policy-manager`, base `origin/main=8165195f4e6fe072238a8fb27ff5a328ad2a2650`.
- UX commit `9128e89` cherry-picks the reviewed plugin output (`DESIGN.md`, `UX-CONTRACT.md`, full Policy Manager UX spec).
- Fresh Python 3.12 baseline after UX docs: `273 passed, 2 known upstream warnings`; `pip check` PASS.
- Architecture security decision: no policy mutation MCP tool and no unsigned root-helper policy write. Hub-signed Ed25519 authorization is required so a compromised `sentinel-bs-agent` account cannot broaden its own privileged policy.
- Architecture draft: `docs/superpowers/specs/2026-09-15-m5b-policy-manager-architecture.md`. CURRENT GATE: independent security/architecture review, then writing-plan and TDD.
- Live production remains M5B-0 `63fae919b13f176d9dcf7edd5d0d856a8d0669e0`; do not mutate production during M5B-1 design/TDD.

---

# M5B-0 LIVE acceptance — 2026-09-15

- **Milestone:** M5B-0 Live Control Plane / Lifeboat — source + release + production acceptance zakończone.
- **Release candidate / live CT103:** `63fae919b13f176d9dcf7edd5d0d856a8d0669e0` (`fix: close M5B control-plane review`).
- **Source gates:** Python 3.12 `273 passed, 2 known upstream warnings`; Python 3.13 `273 passed, 2 known upstream warnings`; `pip check` PASS; focused control-plane gate `34 passed`; release/installer packaging gate `51 passed`; static/security PASS.
- **Independent Codex final re-review:** `BLOCKER NONE / IMPORTANT NONE / MINOR NONE`. Review objął generation fencing, stale-send race, fail-fast reconnect/offline, restart recovery, stable MCP errors, no replay i niezmieniony 10-tool surface.
- **Deterministic release x2:** oba archiwa `53,375,502` B; archive SHA-256 `3f228c0a512fc67e6d87948ef1cc62552d8435afc6f6b437a2918f65e3fefbd3`; oba `manifest.json` SHA-256 `be6d9d1ebc4651185cf2b56702a2980ba386a718613c1fc18e942741fc341661`. Byte-for-byte `cmp` PASS.
- **Offline release acceptance:** fresh extract manifest `5407` entries PASS; offline Hub install PASS; installed manifest + `venv/` PASS; `/healthz` 200; `/panel/` 200 + CSP/no-store; dokładnie 10 MCP tools.
- **Preflight backup CT103:** `/var/backups/sentinel-bs-m5b-preflight-20260915T193844Z/preflight.tgz`, SHA-256 `bba8e8feb8938dad674585e988126e585897f01f2a5249fa8b72b0f607743b49`.
- **Rollback target:** deterministic M4B `6c91237ef59b2f8e8c4e47f474788833e0572f4c`, cold-rebuilt i zweryfikowany (`5405` manifest entries).
- **Rollout incident / lesson:** pierwsza próba final acceptance uruchomiła automatyczny rollback wyłącznie dlatego, że harness użył nieistniejącego na CT103 `curl`; journal potwierdził, że M5B w tym czasie miał `Application startup complete`, 4 zaakceptowane WebSockety i panel 200. Druga próba użyła Python `urllib` i przeszła. To był błąd harnessu, nie Huba.
- **Final live acceptance:** `current=63fae919...`, `sentinel-bs-hub` active/running, `NRestarts=0`; te same cztery `host_id` zachowane; 4/4 online bez re-enrollment; MCP dokładnie 10/10 tools; realny `host_exec(["hostname"])` po restarcie zakończył się `success`, exit `0`, stdout `blackserv`; panel polling po finalnym switchu wrócił na HTTP 200; brak 5xx/Traceback burst.
- **Runtime immutability invariant:** installer i wszystkie systemd unity już ustawiają `PYTHONDONTWRITEBYTECODE=1`. Każde ręczne maintenance invocation z release (`venv/bin/python`, `pip`, bundled runtime) MUSI używać tego env; rootowe uruchomienie bez niego może zmienić manifest-tracked `runtime/**/__pycache__` i celowo spowodować FAIL verifiera. Nie oznacza to runtime corruption usługi.
- **M5B-1 UX input gotowy:** branch `feature/m5b-policy-manager-ux`, commit `4a0e529af9e487430e711f320a9766cce1b4d61c` (`docs: define M5B Policy Manager UX`) zawiera `DESIGN.md`, `UX-CONTRACT.md` i pełny Policy Manager UX spec. Nie jest jeszcze scalony z M5B-0.
- **NEXT:** opublikować/merge M5B-0 do `main`; następnie utworzyć świeży M5B-1 worktree z nowego `main`, włączyć UX docs i zaprojektować/zaimplementować dedykowany policy control-plane + browser mutation flow TDD.

---

# M5B-0 checkpoint — 2026-09-15

- M5A jest opublikowane i stabilne na `main=aaca47e17f4abb0f7d9299ad72864d1e376eecee`; nie wracać do zamkniętych zadań M5A bez świeżej regresji.
- Utworzono izolowany worktree `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-live-control-plane`, branch `feature/m5b-live-control-plane`, exact base `aaca47e17f4abb0f7d9299ad72864d1e376eecee`. Main nie został zmieniony.
- Przed M5B browser mutations aktywny jest obowiązkowy M5B-0 Live Control Plane/Lifeboat design gate wynikający z wymogu hot-plug/hot-reload bez nowego czatu.
- Fresh code discovery potwierdził istniejące fundamenty: persistent identity `host_id`, `ConfigManager` z runtime revision/LKG, `CAPABILITIES_UPDATE`, agent reconnect/backoff, Hub reconnect grace i stały host-agnostyczny 10-tool MCP surface. Obecny `JobBroker.submit()` odrzuca host `reconnecting`, a `AgentSessionRegistry.disconnect(host_id)` nie rozróżnia generacji sesji — to są główne luki do zaprojektowania/testowania.
- Brainstorming/design draft zapisany jako `docs/superpowers/specs/2026-09-15-m5b-0-live-control-plane-design.md`. Kierunek minimalny: generation-safe session replacement + bounded durable queue tylko dla nowych jobów podczas reconnect; żadnego blind replay dispatched/running; ordinary MCP reconnect acceptance przed rozważeniem osobnego gatewaya.
- `git diff --check` PASS; placeholder scan clean. To jest DESIGN DRAFT, bez kodu implementacyjnego i bez live mutacji. Następny gate: niezależny security/architecture review (Codex VM101, jeśli dostępny), poprawki specu, następnie obowiązkowy owner-review design gate. Dopiero po akceptacji: writing-plan -> TDD.
- Fresh revalidation 2026-09-15: branch `feature/m5b-live-control-plane`, HEAD i `origin/main` nadal exact `aaca47e17f4abb0f7d9299ad72864d1e376eecee`; feature nie jest pushowany; zmiany ograniczone do HANDOFF + nowego specu. Jednorazowy `safe.directory` był użyty wyłącznie per-command, bez globalnej zmiany Git.
- Próba niezależnego Codex VM101 review przez istniejący bootstrap SSH została zablokowana przez warstwę bezpieczeństwa przed wykonaniem; nie obchodzono blokady i nie odczytywano credential stores.
- Bezpieczny self-review specu doprecyzował race contract: jedna istniejąca reconnect grace, existing durable `queued` + jawne reconnect metadata, transactional/CAS claim i timeout, generation-aware disconnect/dispatch, queue bounds przed create, audit transition events z redaction, oraz wyraźny brak obietnicy exactly-once dla zdalnych side effects. `git diff --check` po zmianie PASS.
- CURRENT GATE: obowiązkowy owner-review M5B-0 design. Nie pisać implementation code przed akceptacją designu; przy braku akceptacji można wykonywać tylko dalsze read-only/review/docs przygotowanie.

---

# NOWY CZAT — START HERE — Sentinel_BS CTO / M5A Web Panel — 2026-09-14

## Tryb pracy

- Język: wyłącznie polski.
- Użytkownik deleguje rolę CTO/Tech Lead. Domyślny tryb: `/cto /loop /minimal /handoff`.
- Działaj autonomicznie przez kolejne GREEN gate'y; nie pytaj o drobne decyzje techniczne.
- STOP tylko przy realnym ryzyku awarii/utraty danych, nieodwracalnej zmianie, braku autoryzacji albo decyzji biznesowej/kosztowej właściciela.
- Workflow: izolowany worktree -> RED TDD -> minimalny fix -> target GREEN -> pełny regression -> review -> mały lokalny commit -> HANDOFF/continuity. GitHub push dopiero przy pełnym zielonym milestone; `main` zawsze ostatni stabilny milestone.
- Nie twierdź, że coś wykonano bez świeżego evidence. Nie ujawniaj sekretów, tokenów, prywatnych kluczy ani zawartości credential stores.
- Stała automatyzacja `Sentinel_BS Loop` jest ponownie WŁĄCZONA co godzinę (Europe/London); nie wyłączać jej samodzielnie.

## Source of truth / continuity

- Repo: `llipinsk82-rgb/Sentinel_BS` (private GitHub).
- Git remote na Proxmox używa aliasu SSH `github-sentinel-bs`; nie wkładać PAT/tokenów do shella.
- Continuity: `sentinelx_context_sxc_DH6PYTRD`, revision 18. Nowy czat może zacząć od `resume` tego contextu i potem zweryfikować live state.
- Stabilny GitHub `main`: `f669ee0c2bebd84006ea03bec504728070217679` (`docs: close M4B milestone`).
- M4B Auth/Public jest ZAKOŃCZONE i OPUBLIKOWANE.

## Aktualny milestone — M5A Web Panel

- Worktree: `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5a-web-panel`
- Branch: `feature/m5a-web-panel`
- Baza/stabilny GitHub `main`: `f669ee0c2bebd84006ea03bec504728070217679`
- Latest completed code commit: `baa846071bc64a4ae3d72805b2130bcdd36901d9` — `build: package web panel assets`
- Continuity: `sentinelx_context_sxc_DH6PYTRD`, revision 18.
- Spec: `docs/superpowers/specs/2026-09-14-m5a-web-panel-design.md`
- Plan: `docs/superpowers/plans/2026-09-14-m5a-web-panel.md`
- GitHub feature branch nie jest jeszcze pushowany; `main` ma pozostać ostatnim stabilnym milestone do pełnego M5A acceptance.

### Architektura M5A

- Ten sam `sentinel-bs-hub` FastAPI; żadnego drugiego backendu/SPA/Node.
- Jinja2 + lokalny HTMX 2.0.10 + minimalny JS/CSS.
- Publiczny cel: `https://hub.blackserv.eu`, osobna Cloudflare Access app/AUD od MCP.
- M5A jest wyłącznie READ-ONLY: Dashboard, Host detail, Jobs, Audit; zero browser mutation endpoints.
- Publiczny edge ma później proxyzować wyłącznie `/panel*`; MCP/API/health/agent/enrollment pozostają prywatne/oddzielne.

## M5A wykonane

### Task 1 — view models — DONE

- `4fac09d` — `feat: add panel view models`.
- Target `6 passed`; full regression `212 passed`.

### Task 2 — dedicated panel Cloudflare auth — DONE

- `3cac021` — `feat: add panel access auth`.
- `PanelAuthSettings` osobne od MCP; raw peer trust; dokładnie jeden `Cf-Access-Jwt-Assertion`; fail-closed fixed 403.
- Security RED dotyczący `invalid_signature` w logach został naprawiony bez zmiany testu; verifier reason/token nie są emitowane do body/logów.
- Target `22 passed`; full regression `234 passed`.

### Task 3 — read-only web panel — DONE

- `c74afeb` — `feat: add read-only web panel`.
- `474d372` — `fix: harden mounted panel rendering`.
- Dashboard/Host/Jobs/Audit + fragments, Jinja autoescape, lokalne assety, HTMX polling, compact responsive UI, styled errors, security headers.
- Brak CDN, brak `|safe`, brak POST/PUT/PATCH/DELETE panel routes.
- Mounted `/panel` static paths i security headers dla 4xx/5xx mają regresję testową.
- HTMX asset deklaruje `2.0.10`; SHA-256 lokalnego pliku: `71ea67185bfa8c98c39d31717c6fce5d852370fcdfd129db4543774d3145c0de`.

### Task 4 — Hub wiring — DONE

- `f9b21c6` — `feat: mount panel in hub`.
- Panel mount jest przed MCP catch-all; `/mcp`, `/healthz`, `/api`, `/agent/ws` zachowują dotychczasowy routing.
- Dedykowane env:
  - `SENTINEL_BS_PANEL_AUTH_MODE`
  - `SENTINEL_BS_PANEL_CF_TEAM_DOMAIN`
  - `SENTINEL_BS_PANEL_CF_ACCESS_AUD`
  - `SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS`
- Panel i MCP budują osobne settings/verifier instances i osobne AUD; `uvicorn(..., proxy_headers=False)` pozostaje bez zmian.
- Fresh focused integration/MCP gate: `13 passed`.
- Fresh full Python 3.12 regression: `249 passed`, 2 znane upstream warnings.
- `git diff --check`: PASS.

### Task 5 — installer / Nginx / release assets — DONE

- `baa8460` — `build: package web panel assets`.
- Installer zapisuje dedykowane `SENTINEL_BS_PANEL_*` do `hub.env` mode `0640`; default panel auth `off`.
- Panel Access AUD musi różnić się od MCP Access AUD; regresja testowa to wymusza.
- `deploy/nginx/hub.blackserv.eu.conf` jest zamknięty: HTTP ACME-only, HTTPS Cloudflare-only, `/` i `/panel` redirect do `/panel/`, proxy tylko `/panel/*`, reszta 404, Access assertion forwarding i browser security headers.
- Real wheel ze świeżego `git archive HEAD` zawiera templates/static/HTMX/CSS/JS.
- Deterministic release constraints exact-pin `Jinja2==3.1.6` i `MarkupSafe==3.0.3`.
- Focused Task 5 gate `53 passed`; full Python 3.12 regression `258 passed`, 2 znane upstream warnings; `git diff --check` PASS.

## Task 6 — source/release acceptance — DONE

- TDD review fixes: runtime odrzuca wspólny Cloudflare Access AUD dla MCP/panel; dynamiczne odpowiedzi panelu dostają `Cache-Control: no-store`, static assets pozostają poza tym nagłówkiem.
- RED: 2 oczekiwane FAIL; target GREEN: 2 PASS; panel suite: `46 passed`.
- Python 3.12 canonical gate: `259 passed`, `pip check` PASS, compileall PASS.
- Python 3.13 canonical `python -m pytest`: `259 passed`, `pip check` PASS, compileall PASS. Pierwsza próba przez entrypoint `pytest` miała wyłącznie błąd `sys.path` dla `tools.*`; poprawna kanoniczna forma nie wykazała regresji.
- Static/security gate + `git diff --check`: PASS; brak CDN, `|safe`, panel mutation routes i secret-bearing logów.
- Niezależny Codex VM101 review: oba pierwotne findings zamknięte. Początkowy zarzut wobec `panel_auth=off` został po uwzględnieniu zaakceptowanego private-first rollout contract z Task 7 sklasyfikowany jako rollout invariant, nie source blocker; finalny re-review nie zgłosił BLOCKER/IMPORTANT.
- Code commit: `4c686f6cfcabc3c42a835e1deb6ee661bb56f006` — `fix: harden panel release gate`.
- Deterministic build x2 z exact clean SHA i portable CPython 3.12.14: oba archiwa `53,374,381` B, SHA-256 `f7b4fd9ed15ae89197c654f2c68b8f40d8c9c70202175d4220e5a0b09903c910`; oba `manifest.json` SHA-256 `f7024a559544906983baa989db73b725d819374087aee9020d9f987601d616b2`.
- Fresh tar extract manifest verify: PASS (`5407` entries). Offline Hub install: PASS. Installed release verify z dozwolonym `venv/`: PASS.
- Real staging Hub `panel_auth=off` na `127.0.0.1:18780`: `/healthz` 200, `/panel/` 200 z CSP + `Cache-Control: no-store`, `/api/hosts` 200 `[]`, clean shutdown.
- Continuity checkpoint: revision 20. Produkcja/CT103/Nginx/Cloudflare nie były mutowane; `main` pozostaje M4B.

## Task 7 live rollout — Step 1-2 DONE (private-first)

- Fresh preflight: CT103 `running`, przed deployem M4B `6c91237ef59b2f8e8c4e47f474788833e0572f4c`, Hub active, `/healthz` PASS, 4/4 agents online; private MCP dokładnie 10/10 tools + `hosts_list` PASS; SentinelX active; Franek Bridge active; os2 `nginx -t` PASS i istniejące vhosty bez 5xx przy local-SNI smoke.
- Preflight backup CT103: `/var/backups/sentinel-bs-m5a-preflight-20260914T235851Z/ct103-hub.tgz`, mode 0600, SHA-256 `ba01ef35db7d3d9ba3fc9c1b73c2a995dced3a47e15a1696cbc7c1e62c236d7e`.
- Preflight backup os2: `/var/backups/sentinel-bs-m5a-preflight-20260914T235851Z/nginx.tgz`, mode 0600, SHA-256 `d18c57781e2a6c5845952aa5e7e0bdc5af9470d8077b297c9d231f8c3dfc190c`.
- Exact M5A artifact checksum po transferze do CT103 zgodny: `f7b4fd9ed15ae89197c654f2c68b8f40d8c9c70202175d4220e5a0b09903c910`.
- Private deploy M5A: CT103 current `4c686f6cfcabc3c42a835e1deb6ee661bb56f006`, Hub active; M4B env poza `SENTINEL_BS_PANEL_*` byte-equivalent hash PASS; `SENTINEL_BS_PANEL_AUTH_MODE=off` explicit.
- Private acceptance po deployu: `/healthz` 200, `/panel/` 200 + CSP + `Cache-Control: no-store`, 4/4 agents online, private MCP nadal 10/10 + `hosts_list` PASS, brak ERROR/Traceback/Exception/failed w świeżym journalu.
- Pierwszy deploy wrapper zwrócił FAIL wyłącznie dlatego, że CT103 nie ma `curl`; sam install i Hub były zdrowe. Próba rollback starym M4B installerem nie przełączyła `current`, ponieważ stary inactive release nie przechodził manifestu: zmieniony tracked runtime `.pyc`. Nie instalowano `curl` ani dodatkowych pakietów.
- Rollback target naprawiony z wcześniej zachowanych deterministic M4B artifacts A/B: oba SHA-256 `bceba0989884b9c3c12a45606209bcd893daed3e286182a951461089213640ab`; fresh manifest verify `5405` entries PASS; offline venv rebuilt pod finalnym release path; rollback target manifest+venv verify PASS. Uszkodzona kopia zachowana jako `/opt/sentinel-bs/releases/.6c91237ef59b2f8e8c4e47f474788833e0572f4c.invalid-20260915T000254Z`. Działający M5A nie był podczas naprawy przełączany.

## CURRENT NEXT ACTION — Task 7 Step 3

1. Read-only DNS/certbot/edge discovery dla `hub.blackserv.eu`.
2. Przygotować HTTP-only ACME vhost i cert, następnie HTTPS Cloudflare-source-only vhost, ale **bez upstream `/panel*`** dopóki dedykowana Access app/AUD nie istnieje i CT103 nie ma `panel_auth=cloudflare-access`.
3. `nginx -t` przed każdym reload; rollback z preflight `nginx.tgz` przy FAIL.
4. Push feature/main dopiero po pełnym M5A live acceptance i finalnych regression gates.

## Produkcja Sentinel_BS po M4B — nie regresować

- Hub: CT103 `hub.blackserv.eu`, private `192.168.1.200:8780`, Debian 12 unprivileged LXC.
- Live Hub M4B release: `6c91237ef59b2f8e8c4e47f474788833e0572f4c`.
- Public MCP: `https://mcp.blackserv.eu/mcp`.
- Cloudflare proxy + Access Managed OAuth działa end-to-end.
- MCP Access app: name `Sentinel_BS MCP`, app id `6140e845-35f1-469a-90a0-ee60e7c0a2f4`, AUD `946d918e6a88fc7025e9491b467594ae10741c4fd2c6c47b42e869716c86dd05` (AUD/app id nie są credentialami).
- Team Domain: `https://long-star-c310.cloudflareaccess.com`.
- Owner-only policy używa konta operatora; nie zmieniać na Everyone.
- Managed OAuth: ON; localhost clients ON; loopback clients ON; access token 15m; grant 2 tygodnie.
- Cert MCP na os2: `/etc/letsencrypt/live/mcp.blackserv.eu/fullchain.pem` + `privkey.pem`, ważny do 2026-12-13; certbot renewal task istnieje.
- Direct-origin MCP bypass jest blokowany Nginx 403; Hub missing/invalid Access JWT z proxy też 403.
- Codex public acceptance: OAuth PASS, dokładnie 10/10 Sentinel_BS tools, `hosts_list` + `host_capabilities` PASS.
- 4 host IDs live:
  - os1 `d7f253f3-08ff-4820-bb8e-7b35035c5a37`
  - os2 `ee353d60-999b-4835-8cbd-e16951e80237`
  - franek `7d92df56-dcda-4fd6-ad16-4d9f38bc4e13`
  - proxmox `8c805e93-a098-4805-8514-c341329ec7fa`
- Public MCP toolset MUSI pozostać dokładnie 10: `audit_recent`, `host_capabilities`, `host_edit`, `host_exec`, `host_git`, `host_read`, `host_script_run`, `host_service`, `hosts_list`, `job_get`.

## Infra / kanały dostępu

### SentinelX

- Aktywny connected host: `host_e174a7a41f23328d`, Proxmox `blackserv` / `blackserv.eu`, agent 0.11.18.
- SentinelX jest bootstrap/admin plane. Używaj jawnego host_id przy mutacjach, gdy istnieje niejednoznaczność.
- Bridge pozostaje fallbackiem; nie usuwać przed pełnym dowodem równoważności Sentinel_BS.

### SSH bootstrap fleet — NIE kopiować private key do czatu/repo

- Private bootstrap key istnieje TYLKO na Proxmox: `/root/.ssh/sentinel_bs_bootstrap_ed25519`.
- Public key comment: `sentinel-bs-bootstrap@blackserv`.
- Fingerprint: `SHA256:vQKfZ2k3szdcnop+j9U8RYUpSXTY8A6c6ETXFlPOI0U`.
- Known hosts: `/root/.ssh/sentinel_bs_known_hosts`.
- Logowanie na VM100/101/102: user `debian` + passwordless `sudo`; Sentinel_BS key został usunięty z root authorized_keys.
- VM100 os1: `192.168.0.100`, VM101 os2: `192.168.1.100`, VM102 franek: `192.168.2.100`.
- Nie potrzebujemy haseł do zwykłej pracy; preferuj SentinelX/QGA/SSH key. Nie zapisuj haseł do HANDOFF.

### Agent credentials / Hub secrets

- Per-host Sentinel_BS identity: `/etc/sentinel-bs/identity.json`, mode 0600; nie odczytywać/drukować credentialu bez krytycznej potrzeby.
- Hub config/secrets: CT103 `/etc/sentinel-bs/hub.env`, root-owned; nie kopiować wartości secret-bearing do chatu/repo.
- Hub DB: `/var/lib/sentinel-bs/hub.db`.
- Wszystkie enrollment credentials/tokeny traktować jako sekrety; generować one-shot przez CLI, nigdy wkładać do docs.

## Codex CLI na VM101/os2

- Codex CLI zainstalowany na VM101/os2 i pracuje jako root; wersja potwierdzona: `0.154.0`.
- Root Codex jest już zalogowany do OpenAI; nie ponawiać loginu bez potrzeby.
- Config: `/root/.codex/config.toml`.
- Credential stores są lokalne pod `/root/.codex/` i mają pozostać nieczytane/nieujawniane; nie wypisywać `auth.json`, `.credentials.json` ani tokenów.
- MCP `cloudflare` -> `https://mcp.cloudflare.com/mcp` jest `enabled OAuth`.
- MCP `sentinel-bs` -> `https://mcp.blackserv.eu/mcp` jest `enabled OAuth`.
- Sentinel_BS Codex tool approval policy: server default `prompt`; read-only `hosts_list`, `host_capabilities`, `job_get`, `audit_recent` = `approve`; mutating tools nadal `prompt`.
- Codex może być używany jako niezależny reviewer/worker i do Cloudflare read-only/config, ale nie obchodź client-side approval guardów i nie czytaj credential stores.
- Jeśli QEMU Guest Agent timeoutuje przy długim `codex exec`, użyj istniejącego SSH `debian -> sudo` albo uruchom job w tle; nie restartuj VM w ciemno.

## Cloudflare / os2 Nginx

- Public IP origin: `135.125.222.94`; public 80/443 trafiają na os2/Nginx `192.168.1.100`.
- `mcp.blackserv.eu` jest Cloudflare proxied i działa.
- `hub.blackserv.eu` jest live jako osobny Cloudflare Access-protected read-only Panel M5A; Nginx wystawia wyłącznie `/panel*`, a Hub API/MCP/agent/enrollment pozostają zamknięte na tym hostname.
- Nginx przed reload zawsze `nginx -t`, backup, rollback.
- Istniejące vhosty po M4B smoke: blackserv 200, app 200, admin 200, os1 401, os2 302, frank 200, search 401, upload 200, wg 200.
- `admin.blackserv.eu` został wcześniej naprawiony: aktywny upstream Proxmox używa prywatnego `https://192.168.1.254:8006`, nie publicznego hairpin `135.125.222.94:8006`.

## Znane infra ryzyko — osobny temat, nie mieszać z M5A bez potrzeby

- Proxmox ma ~31 GiB RAM + 2 GiB swap, a max VM allocations historycznie wynosiły 8+16+8 GiB plus CT/host.
- 2026-09-13 global OOM zabił VM101 KVM. Nie było to ręczne wyłączenie.
- Nie zmieniono jeszcze ballooningu/alokacji RAM. M5A nie powinno łączyć panel rollout z tuningiem pamięci; zrobić jako oddzielny kontrolowany temat.

## Fresh start command dla nowego czatu

Po połączeniu SentinelX:
1. Resume `sentinelx_context_sxc_DH6PYTRD` (rev 16).
2. Read ten `docs/HANDOFF.md`.
3. Zweryfikuj najnowszy `main`, live CT103/os2/Cloudflare i ten HANDOFF bez reset/clean.
4. M5A jest zakończone po publikacji; następny development milestone to M5B (mutacje/enrollment/CSRF/confirm/audit) dopiero według nowego spec/plan gate.
5. `/loop` pozostaje aktywny; nie wracaj do zamkniętych Tasków M5A bez świeżej regresji.

---

## M5A Web Panel — START 2026-09-14

- M4B opublikowane i zamknięte na GitHub `main=f669ee0c2bebd84006ea03bec504728070217679`.
- Nowy worktree: `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5a-web-panel`, branch `feature/m5a-web-panel`, baza `origin/main=f669ee0c2bebd84006ea03bec504728070217679`.
- Baseline Python 3.12: `206 passed`, 2 znane warningi upstream.
- Spec zaakceptowany przez ownera w trybie `/cto`: `docs/superpowers/specs/2026-09-14-m5a-web-panel-design.md`.
- Plan implementacyjny: `docs/superpowers/plans/2026-09-14-m5a-web-panel.md`.
- M5A scope: read-only Panel WWW (`/panel`) w tym samym Hubie FastAPI, Jinja2 + local HTMX + vanilla JS/CSS; Dashboard/Host details/Jobs/Audit; osobny Cloudflare Access/AUD dla `hub.blackserv.eu`; zero browser mutations. M5B później dodaje enrollment/disable/revoke/CSRF.
- Workflow: TDD, fresh review po taskach, pełny 3.12/3.13 gate, deterministic release, private-first CT103 deploy, closed Nginx edge, Cloudflare Access, live browser acceptance, dopiero potem `main`.

# Sentinel_BS — CURRENT STATUS 2026-09-14

## M4B Auth/Public — ZAKOŃCZONE / OPUBLIKOWANE

- GitHub `main` i `feature/m4b-auth-public` wskazują `5f170f340edd36fe63aa9647bf983ff18e8ca47a`.
- Publiczny MCP: `https://mcp.blackserv.eu/mcp` przez Cloudflare Access Managed OAuth.
- Codex VM101: `sentinel-bs` = `enabled OAuth`; publiczne 10/10 tools, `hosts_list` i `host_capabilities` PASS.
- CT103 Hub M4B live na release `6c91237ef59b2f8e8c4e47f474788833e0572f4c`; 4/4 hosty online.
- Missing/invalid JWT oraz direct-origin bypass = 403; publiczne inne ścieżki zamknięte.
- Finalny gate kodu: Python 3.12 `206 passed`; Python 3.13 `206 passed`; oba `pip check` PASS.
- Nginx/Cloudflare/Certbot live gate PASS; cert `mcp.blackserv.eu` ważny do 2026-12-13.
- Stary niezależny bug `admin.blackserv.eu` hairpin został naprawiony; smoke vhostów bez 5xx.
- Automatyczna mutacja przez publiczny Codex pozostaje celowo approval-gated; zabezpieczenia nie były obchodzone.

## Następny milestone

- Sentinel_BS Web Panel: dashboard hostów, host details, jobs/progress, audit, enrollment, disable/revoke; panel chroniony przez Cloudflare Access.
- `/cto /loop /minimal /handoff` pozostaje aktywne; `main` = ostatni stabilny milestone.

---

# Sentinel_BS — HANDOFF

Aktualizacja: 2026-09-13

## Stan bieżący

GitHub `main` wskazuje zamknięte M4A Internal Rollout: `fb30158e76b1c37968c10b00e346ee289a417932`.

### M4A — ZAKOŃCZONE

- Proxmox node: `blackserv`, FQDN `blackserv.eu`; rollback backup rename: `/var/backups/pve-rename-20260913T094629Z`.
- Hub: CT103 `hub.blackserv.eu`, `192.168.1.200:8780`, unprivileged Debian 12 LXC.
- Produkcyjne host IDs: os1 `d7f253f3-08ff-4820-bb8e-7b35035c5a37`; os2 `ee353d60-999b-4835-8cbd-e16951e80237`; franek `7d92df56-dcda-4fd6-ad16-4d9f38bc4e13`; proxmox `8c805e93-a098-4805-8514-c341329ec7fa`.
- Finalny wspólny live release Huba + 4 agentów: `6926930081a2e57bef049aad4746801ee6500529`.
- Realny prywatny MCP acceptance PASS: 10/10 tools, 4/4 hosty, Proxmox privileged `pvesh` PASS, destructive subcommand DENY, audit PASS.
- Reconnect PASS bez zmiany host_id/tool schema.
- Fallback plane PASS: SentinelX operational; Franek Bridge health `status=ok`, version `0.3`.
- Finalny code gate M4A: Python 3.12.14 `117 passed`; Python 3.13.5 `117 passed`.

### M4B Auth/Public — DESIGN GATE

- branch: `feature/m4b-auth-public`.
- worktree: `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m4b-auth-public`.
- baza: GitHub `main` `fb30158e76b1c37968c10b00e346ee289a417932`.
- baseline świeżego worktree: Python 3.12.14 `117 passed`, 2 znane warningi upstream.
- spec: `docs/superpowers/specs/2026-09-13-m4b-auth-public-design.md`.
- architektura: Cloudflare Access Managed OAuth -> os2/Nginx -> CT103 Hub; Hub weryfikuje `Cf-Access-Jwt-Assertion` (JWKS + issuer + AUD), a prywatny recovery MCP zostaje tylko dla loopback/Proxmox `192.168.1.254`.
- publiczny vhost ma proxy tylko `/mcp`; `/api`, `/healthz`, `/agent/ws` i enrollment nie są publicznie proxied.
- publiczny `mcp.blackserv.eu` NIE jest jeszcze uruchomiony jako Sentinel_BS MCP; M4B nie ma jeszcze implementacji/deployu.
- DNS `mcp.blackserv.eu` istnieje i obecnie wskazuje na publiczny origin `135.125.222.94`; publiczne 80/443 są DNAT do os2 `192.168.1.100`, gdzie działa istniejący Nginx.
- Cloudflare oficjalny plugin/MCP na Codex CLI VM101 został OAuth-autoryzowany; `codex mcp list` pokazuje `cloudflare https://mcp.cloudflare.com/mcp enabled OAuth`.
- Codex CLI VM101: `0.154.0`, `codex exec` zdalnie potwierdzony `CODEX_OK`; może być używany jako kontrolowany worker do Cloudflare inventory/config po spec gate.
- continuity: `sentinelx_context_sxc_DH6PYTRD`, revision 9.
- read-only Cloudflare inventory przez Codex/Cloudflare MCP PASS: account `BlackAngel`; zone `blackserv.eu`; `mcp.blackserv.eu` = A `135.125.222.94`, `proxied=false`; brak istniejącej Access app dla tego hostname; Team Domain `long-star-c310.cloudflareaccess.com`.
- niezależny security review specu przez Codex PASS po poprawkach: blocker dotyczący peer-IP usunięty przez jawne `uvicorn proxy_headers=False`; dopisano CT103 network allowlist, ordered public rollback, Managed OAuth/RFC8707 client acceptance i explicit JWT forwarding/validation.
- dodatkowy Cloudflare read-only inventory: brak istniejących publicznych Access applications; skonfigurowany domyślny IdP typu `cloudflare`.
- bieżące guest RAM podczas diagnozy: os1 ~0.6 GiB used / 7.8 GiB; os2 ~1.3 GiB / 15 GiB; franek ~1.4 GiB / 7.8 GiB. VM configs nie mają ustawionego dynamicznego minimum `balloon`, więc host ma ryzykowny statyczny max 32 GiB VM na ~31 GiB fizycznego RAM plus CT/host. Remediation wymaga osobnego review; nocą nie zmieniono pamięci.
- VM101 stop root cause ustalony: Proxmox global OOM 2026-09-13 21:42:18 zabił proces KVM VM101. Host ma ~31 GiB RAM + 2 GiB swap, podczas gdy statyczne max VM to 8+16+8 GiB plus CT103/host; swap był praktycznie wyczerpany. Nie zmieniono jeszcze alokacji/ballooningu bez osobnego review.

Spec M4B został zaakceptowany przez ownera (`GO`). Plan implementacyjny: `docs/superpowers/plans/2026-09-13-m4b-auth-public.md`; self-review PASS. Task 1 zakończony: immutable `PublicAuthSettings`, peer classifier, malformed/overlap CIDR guards; target `16 passed`, pełny regression Python 3.12 `133 passed`; niezależny Codex task review po fixie: BLOCKERS none / IMPORTANT none. Task 2 zakończony: jawne `PyJWT[crypto]`, RS256-only Cloudflare Access verifier, bare-HTTPS team-domain validation, issuer/AUD/exp + optional `nbf`, bounded JWKS cache i one-refresh unknown-kid fail-closed; target `24 passed`, pełny regression `157 passed`; finalny Codex review: BLOCKERS none / IMPORTANT none. Task 3 zakończony: MCP-only ASGI middleware ufa wyłącznie raw `scope["client"]`, internal recovery (loopback/Proxmox) przechodzi bez JWT, proxy os2 wymaga pojedynczego `Cf-Access-Jwt-Assertion`, untrusted peer i spoofed forwarding headers kończą się stałym 403 bez wycieku tokenu/reason; target `8 passed`, pełny gate przez `RUN_TESTS.sh` `165 passed`. Task 4 zakończony: `create_app()` owija wyłącznie catch-all MCP child app, explicit FastAPI routes pozostają poza public auth; Hub czyta M4B env, tworzy Cloudflare verifier tylko w `cloudflare-access`, `uvicorn.run(..., proxy_headers=False)` jest wymuszone; real MCP ASGI integration potwierdza internal recovery 10/10 tools, proxy bez JWT 403, proxy z JWT 10/10 tools i `/healthz` bez zmian. Target `4+4+2 passed`, pełny regression `172 passed`. Task 5 zakończony: installer i standalone CLI persistują M4B public-auth config do `hub.env` (mode, trusted internal/proxy CIDRs, Team Domain, AUD) z backward-compatible defaults `off` + loopback-only internal trust i bez bearer credentials; target `13 passed`, pełny regression `175 passed`. Task 6 zakończony: repo zawiera zamknięty dedykowany vhost `mcp.blackserv.eu` (HTTP tylko ACME + 404, HTTPS Cloudflare-source allowlist, proxy wyłącznie `/mcp`, explicit Access JWT forwarding, streaming/timeouts, reszta 404) oraz deterministyczny generator `tools/cloudflare_ip_allowlist.py`, który przyjmuje zapisane oficjalne IPv4/IPv6 ranges, odrzuca malformed/noncanonical/wrong-family input, deduplikuje i zawsze kończy `deny all;`; target `13 passed`, pełny regression `188 passed`, `git diff --check` PASS. Lokalnego `nginx -t` nie wykonano, bo host wykonawczy nie ma nginx; real syntax gate pozostaje na os2 przed jakimkolwiek reloadem. Task 7 code/release gate zakończony na source SHA `a967b4fb9db5d94dcee3ce6a233cc3a5f299bdd6`: Python 3.12 `188 passed`, Python 3.13.5 `188 passed`, compileall PASS, oba `pip check` PASS, placeholder scan clean, `git diff --check` PASS, clean source tree. Clean release z portable CPython 3.12.14 zbudowany jako `sentinel-bs-a967b4fb9db5-linux-x86_64.tar.gz`, size `53183718` bytes, SHA-256 `bffbab9890a7288b9969323d3a52d1488cf03d02dd7a551acb643522adffd534`; manifest verify PASS (`5133` files), offline staging Hub install PASS, packaged CLI smoke PASS, `public_auth=off` startup behavior PASS z `proxy_headers=False`, a `cloudflare-access` bez Team Domain/AUD fail-closed PASS. Pierwsza próba manifest smoke uruchomiona bundled Pythonem przed verify utworzyła `.pyc` w rozpakowanym runtime i słusznie wywołała hash mismatch; po świeżym extract verify wykonano z zewnętrznego venv, a bundled runtime uruchamiano z `PYTHONDONTWRITEBYTECODE=1` zgodnie z immutability contract. Następny krok: Task 8 controlled live rollout/acceptance.  Owner-gated pozostają live CT103 upgrade, Nginx/os2, Cloudflare Access/DNS i real public OAuth; nie wykonywać ich bez wymaganej zgody. Task 8 partial read-only preflight: CT103 jest `running`, current release `6926930081a2e57bef049aad4746801ee6500529`, `sentinel-bs-hub` active, `/healthz` i `/api/hosts` HTTP 200; cztery hosty `franek/proxmox/os1/os2` raportują `online`. CT103 `hub.env` ma obecnie tylko M4A keys (HUB host/port + MCP allowed hosts/origins), więc M4B auth env nie jest jeszcze live. VM101/os2 jest `running`, Nginx `1.22.1`, istniejąca konfiguracja `nginx -t` PASS; `mcp.blackserv.eu` site ani cert nie istnieją jeszcze, istniejące enabled vhosty pozostają nietknięte. VM102/franek `running`, `franek-bridge` active; SentinelX host `blackserv.eu` operational. Nie wykonano backupów ani żadnej mutacji live; Cloudflare read-back w tym przebiegu nie został wykonany.

## Source of truth

- repo: `llipinsk82-rgb/Sentinel_BS`
- design: `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`
- plany M0/M1/M2/M3A/M3B: `docs/superpowers/plans/`
- GitHub deploy przez alias SSH `github-sentinel-bs`
- continuity: `sentinelx_context_sxc_DH6PYTRD`

## Workflow CTO

Domyślnie `/cto /loop /minimal /handoff`. Praca w izolowanym worktree, małe lokalne commity, GitHub dopiero po pełnym zielonym milestone. `main` = ostatni stabilny milestone. Stop tylko przy krytycznym ryzyku, braku autoryzacji lub decyzji biznesowej.

## M0–M3A w skrócie

- M0: versioned Hub/Agent protocol + realny WebSocket handshake.
- M1: SQLite registry, enrollment, per-host identity, heartbeat/reconnect/grace, hot reload capabilities.
- M2: lokalna policy, exec/script/read/edit/service/git, persistent jobs, replay protection, audit/redaction, restrykcyjny Proxmox profile.
- M3A: dokładnie 10 stałych host-agnostycznych MCP tools, Streamable HTTP `/mcp`, realny MCP → Hub → Agent → job/audit oraz restart agenta bez utraty toolsetu.

## M3B wykonane

### Privilege separation

- agent pozostaje non-root (`sentinel-bs-agent`) i ma `NoNewPrivileges=yes`,
- root dostępny wyłącznie przez `sentinel-bs-privileged`,
- helper ma tylko lokalny Unix socket `/run/sentinel-bs/privileged.sock`, mode `0660`, group `sentinel-bs-agent`,
- helper ponownie ładuje root-owned config dla każdego requestu,
- tylko command/service rules z `privileged: true` mogą wejść w root context,
- root `script_run`, root files i root Git są DENY,
- Proxmox `pct/qm/pvesh/pvesm` są privileged i mają jawne subcommand allowlists,
- `pct destroy` i `qm destroy` nadal DENY.

### Enrollment i systemd

- `sentinel-bs-agent enroll` jest oddzielone od normalnego `run`,
- produkcyjny service nie przechowuje enrollment value,
- installer przyjmuje pierwszy enrollment wyłącznie przez stdin,
- identity `0600`, config `0640 root:sentinel-bs-agent`,
- `/etc/sentinel-bs` pozostaje root-owned bez prawa zapisu dla agenta,
- units: Hub, Agent, privileged `.socket` + `.service`,
- `PYTHONDONTWRITEBYTECODE=1` chroni bundled runtime przed modyfikacją `.pyc` przez root helper/installer.

### Portable release

- portable CPython 3.12.14, linux x86_64,
- runtime relokowalny; os1/franek nie muszą mieć systemowego Pythona 3.12,
- offline wheelhouse,
- manifest SHA-256 + modes + safe symlinks,
- absolute/escape symlinks DENY,
- tamper/unlisted file DENY,
- builder odmawia dirty Git tree albo `release_id != HEAD`,
- installer buduje venv dopiero pod finalnym `/opt/sentinel-bs/releases/<SHA>`, żeby shebangi nie wskazywały staging path,
- `current` przełączany atomowo dopiero po verify/install/layout success,
- rollback tylko do istniejącego release z poprawnym manifestem.

## M3B real smoke evidence

Wszystko wykonane wyłącznie w `/tmp`/staging na matce; żadnego rollout na VM ani produkcyjnych unitach:

- portable Python relocation/venv: PASS,
- final clean bundle tar.gz: ~50 MB, unpacked ~125 MB,
- manifest verify z tar.gz: PASS,
- offline install Huba z bundled Python/wheelhouse: PASS,
- CLI Hub/Agent/Privileged: PASS,
- installed release verify po venv: PASS,
- real staging Hub start: PASS,
- real jednorazowy enrollment staging Agenta: PASS,
- real Agent outbound connect i status `online`: PASS,
- identity mode `0600`: PASS,
- persistent env bez enrollment markerów: PASS,
- celowa modyfikacja wheel → tamper detected: PASS,
- systemd parser gate przeciw systemd matki: PASS.

Błędy złapane i naprawione podczas smoke przed rolloutem:

1. import bundled verifier tworzył nieujęty `__pycache__`,
2. rootowe tworzenie venv modyfikowało `.pyc` bundled runtime,
3. venv budowany w `.staging-*` miał martwe absolutne shebangi po rename.

## Bootstrap SSH floty

Dedykowany bootstrap key na `debian` + passwordless sudo:

- VM100 `os1.blackserv.eu` — `192.168.0.100`,
- VM101 `os2.blackserv.eu` — `192.168.1.100`,
- VM102 `franek.blackserv.eu` — `192.168.2.100`.

Inventory: wszystkie Debian 12/x86_64/systemd 252; os1 i franek mają systemowy Python 3.11, os2 dodatkowo 3.12. Portable bundle rozwiązuje tę różnicę.

## M4 status po M4A

M4A zrealizowało wcześniejsze punkty rolloutowe: dedykowany Hub LXC CT103 istnieje, Sentinel_BS jest wdrożony na VM100/101/102 i Proxmoxie, a prywatny MCP acceptance/reconnect zakończył się PASS. Szczegóły i exact SHA są w sekcji `M4A — ZAKOŃCZONE` powyżej.

Nadal NIE wykonano w M4B:

- nie zmieniono reverse proxy dla publicznego Sentinel_BS MCP,
- nie wystawiono publicznie `/mcp`,
- nie wdrożono publicznego auth/OAuth/Cloudflare Access,
- istniejące Bridge i SentinelX pozostają bez zmian.

## Następny etap — M4B Auth/Public

Kolejność CTO po zaakceptowanym specu:

1. `writing-plans` i TDD implementacji MCP-only auth middleware/JWT verifier,
2. pełny gate Python 3.12/3.13 i prywatny MCP regression,
3. release/upgrade CT103 z potwierdzonym private recovery,
4. dedykowany, zamknięty Nginx vhost `mcp.blackserv.eu` z rollbackiem,
5. osobna Cloudflare Access application + Managed OAuth zgodnie ze specem,
6. publiczny acceptance Codex/ChatGPT, 10/10 tools, audit i invalid-auth deny,
7. publikacja M4B do `main` dopiero po pełnym live gate.

## Narzędzia / continuity

SentinelX na matce pozostaje bootstrap/admin plane. GitHub jest source-of-truth. Superpowers prowadzi planning/TDD/debug/verification. Context7 służy do aktualnej dokumentacji. Automatyzacja `Sentinel_BS Loop` wraca co godzinę do aktualnego HANDOFF.

Znane nieblokujące warningi: FastAPI/Starlette TestClient emituje 2 upstream deprecation warnings (`httpx`/AnyIO); realne Uvicorn/MCP/WebSocket integration działa poza tą deprecated ścieżką.

### M4B Task 8 — fresh read-only revalidation 2026-09-14

- CT103 nadal `running` na release `6926930081a2e57bef049aad4746801ee6500529`; `sentinel-bs-hub` ma `ActiveState=active` / `SubState=running`.
- `/healthz` z Proxmoxa zwraca `ok=true`; `franek`, `proxmox`, `os1`, `os2` są `online`.
- `/etc/sentinel-bs/hub.env`: `0640 root:sentinel-bs-hub`; `/var/lib/sentinel-bs/hub.db`: `0640 sentinel-bs-hub:sentinel-bs-hub`.
- Live Hub nadal ma tylko M4A transport env; M4B auth nie jest wdrożone.
- Proxmox: ~31 GiB RAM, ~10 GiB available, swap 1.3/2.0 GiB użyte. Wcześniejszy globalny OOM pozostaje istotnym ryzykiem; M4B rollout nie może łączyć się ze zmianami pamięci VM ani dodatkowymi ciężkimi workloadami.
- Brak live mutacji w tym checkpointcie. Task 8 Step 1 pozostaje otwarty do czasu pełnych backupów + Cloudflare read-back; owner-gated rollout nie został rozpoczęty.

### M4B Task 8 — backup checkpoint 2026-09-14 02:37Z

- Step 1 wykonano częściowo w zakresie bezpiecznych lokalnych backupów: CT103 Hub config+DB oraz pełne `/etc/nginx` z os2 zostały skopiowane na Proxmox do `/var/backups/sentinel-bs-m4b-preflight-20260914T023756Z` przed jakąkolwiek mutacją live.
- CT103 backup: `ct103-hub.tgz`, SHA-256 `8e66bbf3f310985a890af116b92cbdbc6f26d77af271652ef8f79cc87543dbc8`.
- os2 Nginx backup: `os2-nginx.tgz`, SHA-256 `4e2c5ff9d65891fdffde51149a48539e48a4688b35f546ab11db5aeeb9a066eb`; świeże `nginx -t` przed backupem PASS.
- CT103 przed backupem: `running`, release `6926930081a2e57bef049aad4746801ee6500529`, Hub `active`.
- Po backupie Hub registry nadal raportuje `franek`, `proxmox`, `os1`, `os2` jako `online`; Franek Bridge na VM102 jest `active`. SentinelX pozostaje operacyjny przez bieżący connected tool plane; brak lokalnego unitu systemd `sentinelx`/`sentinelx-agent` na Proxmoxie nie jest traktowany jako health signal.
- Cloudflare read-back nadal pozostaje niewykonanym elementem Step 1. Żadnej mutacji CT103/Nginx/Cloudflare/DNS ani pamięci VM nie wykonano.

### M4B Task 8 — Cloudflare tool-plane discovery 2026-09-14 03:38Z

- SentinelX integration inventory wykonano read-only: `count=0`; w bieżącym tool plane nie ma zapisanej integracji Cloudflare, więc nie da się wykonać wiarygodnego API read-back DNS/Access bez owner-side credential/integration provisioning.
- Nie obchodzono gate'a przez scraping/dashboard ani przez sekrety z hostów. Istniejące backupy CT103/Nginx pozostają ważnym rollback checkpointem.
- Task 8 Step 1 jest obecnie zablokowany wyłącznie na Cloudflare read-back; żadnej mutacji CT103/Nginx/Cloudflare/DNS/pamięci VM nie wykonano.

### M4B Task 8 — release-integrity re-gate 2026-09-14

- Owner potwierdził stały `/loop`: projekt ma iść autonomicznie do końca; STOP tylko przy realnym ryzyku awarii/utraty danych/nieodwracalnej decyzji.
- Task 8 Step 1 preflight jest COMPLETE: backup CT103 + os2 Nginx istnieje; cztery hosty były online; Cloudflare read-back przez OAuth-autoryzowany Codex MCP potwierdził `mcp.blackserv.eu` A `135.125.222.94`, `proxied=false`, Team Domain `long-star-c310.cloudflareaccess.com` i brak istniejącej Access application dla tego hostname.
- Przed live rolloutem wykryto release-integrity drift: ten sam stary SHA rozwiązał `uvicorn 0.52.4 -> 0.53.0`, własny wheel miał zmienne ZIP timestamps, a gzip header był niedeterministyczny. Rollout został prawidłowo zatrzymany przed CT103.
- Fix TDD: exact runtime constraints, PEP503 duplicate guard, literal exact pins, `SOURCE_DATE_EPOCH` z exact Git SHA, source build wyłącznie z `git archive <SHA>`, deterministic gzip/tar, canonical regular manifest 0644, manifestowane pliki/symlinki/katalogi, special-file reject, snapshot reverify oraz tar emitowany wyłącznie z manifest entries; regular-file bytes są no-follow read + hash/size/mode verify i dokładnie te same bajty trafiają do tar.
- Gate po fixie: Python 3.12 `206 passed`, Python 3.13 `206 passed`, oba `pip check` PASS, `git diff --check` PASS. Finalny niezależny Codex review: BLOCKERS none / IMPORTANT none.
- Następny krok bez human gate: commit release-integrity fix -> dwa pełne byte-identyczne buildy exact SHA -> jeśli PASS, Task 8 Step 2 CT103 private-first rollout.

### M4B Task 8 — CT103 private-first rollout LIVE PASS 2026-09-14

- Release-integrity fix committed jako `6c91237ef59b2f8e8c4e47f474788833e0572f4c`.
- Dwa pełne niezależne buildy tego exact SHA są byte-for-byte identyczne: archive SHA-256 `bceba0989884b9c3c12a45606209bcd893daed3e286182a951461089213640ab`; manifest SHA-256 `2694bc3d53e66e4916dee2cfedb37eeda9531bfc53dc9f6b79763ff66bcb39c2`; oba wheelhouse zawierają `uvicorn-0.52.4`.
- Fresh backup bezpośrednio przed deployem: `/var/backups/sentinel-bs-m4b-pre-deploy-20260914T102022Z/ct103-live.tgz`, SHA-256 `707d1cbd1943cb3c3a91fa550339f556b3a6990ad44b00014f7c375b9186043b`.
- Pierwsza instalacja z rozpakowanego artefaktu została bezpiecznie odrzucona przez manifest, ponieważ uruchomienie bundled Pythona bez `PYTHONDONTWRITEBYTECODE=1` zmodyfikowało `.pyc`; aktywny M4A pozostał nietknięty. Fresh extract + `PYTHONDONTWRITEBYTECODE=1` rozwiązało problem bez zmiany artefaktu.
- CT103 current jest teraz `6c91237ef59b2f8e8c4e47f474788833e0572f4c`; `sentinel-bs-hub.service` active; `/healthz` PASS; `franek`, `blackserv.eu`, `os1`, `os2` są online.
- Hub M4B działa fail-closed z `cloudflare-access`, Team Domain `https://long-star-c310.cloudflareaccess.com`, trusted internal `127.0.0.0/8,::1/128,192.168.1.254/32`, trusted proxy `192.168.1.100/32`, public Host `mcp.blackserv.eu` i allowed Origin `https://mcp.blackserv.eu`. AUD pozostaje tymczasowy `PENDING-M4B-ACCESS-AUD` do momentu utworzenia dedykowanej Access app; publiczny vhost nadal nie istnieje.
- Real private MCP acceptance z Proxmoxa PASS: dokładnie 10 narzędzi, `hosts_list` zwraca 4 hosty online, `host_capabilities` PASS. Brak regresji prywatnego control plane.
- os2 preflight po deployu: Nginx 1.22.1, `nginx -t` PASS, certbot 2.1.0 obecny; brak certu/vhostu/snippetu dla `mcp.blackserv.eu`; `/var/www/letsencrypt` istnieje. Następny krok: backup os2 -> HTTP-only ACME vhost -> cert -> HTTPS closed edge -> Cloudflare Access/DNS -> final AUD -> public OAuth acceptance.

### M4B Task 8 — public edge proxied/fail-closed PASS 2026-09-14

- Owner wystawił poprawny Let's Encrypt cert dla `mcp.blackserv.eu`; cert path `/etc/letsencrypt/live/mcp.blackserv.eu/{fullchain.pem,privkey.pem}`, ważny do 2026-12-13.
- DNS `mcp.blackserv.eu` został przełączony na Cloudflare proxy (orange cloud). Publiczny resolver zwraca adresy Cloudflare (`188.114.96.3`, `188.114.97.3` oraz IPv6 Cloudflare), nie origin `135.125.222.94`.
- Na os2 zainstalowano wersjonowany HTTPS vhost oraz oficjalną Cloudflare IPv4/IPv6 allowlistę; `nginx -t` PASS i reload PASS.
- Direct-origin HTTPS z localhost do `mcp.blackserv.eu/mcp` jest odrzucany przez Nginx `403` — brak origin bypassu.
- Publiczne `https://mcp.blackserv.eu/mcp` bez Access app/JWT zwraca `HTTP 403`, `Server: cloudflare`, z body Hub `{"detail":"forbidden"}`; Cloudflare edge -> Nginx -> Hub fail-closed działa.
- CT103 nadal ma tymczasowy `SENTINEL_BS_CF_ACCESS_AUD=PENDING-M4B-ACCESS-AUD`; nie istnieje jeszcze dedykowana Access application. Następny human-only krok: utworzyć self-hosted Access app dla `mcp.blackserv.eu`, owner-only policy, włączyć Managed OAuth + localhost/loopback clients. Po utworzeniu CTO ma sam odczytać realny AUD przez Cloudflare MCP, podmienić Hub env przez wersjonowany installer/config, zrestartować Hub i wykonać public OAuth acceptance 10/10 tools.

### M4B Task 8 — public OAuth acceptance 2026-09-14

- Cloudflare Access application `Sentinel_BS MCP` exists for `mcp.blackserv.eu`: app id `6140e845-35f1-469a-90a0-ee60e7c0a2f4`, AUD `946d918e6a88fc7025e9491b467594ae10741c4fd2c6c47b42e869716c86dd05`, type `self_hosted`, session duration 24h.
- Policy `Sentinel_BS Owner`: action `Allow`, include email `lukasz.lipinski@interia.eu`.
- Managed OAuth read-back PASS: enabled; localhost clients ON; loopback clients ON; access token lifetime 15m; grant session 336h (2 weeks).
- DNS `mcp.blackserv.eu` is proxied through Cloudflare. Origin edge on os2 has Let’s Encrypt cert valid to 2026-12-13, official Cloudflare source allowlist, dedicated HTTPS vhost, `nginx -t` PASS, and direct-origin request is denied 403. Root `/` intentionally returns 404; MCP exists only under `/mcp`.
- CT103 Hub env now uses the real Access AUD; Hub restart PASS, service active, `/healthz` HTTP 200. Private MCP remains healthy.
- Codex VM101 `sentinel-bs` MCP OAuth login PASS; `codex mcp list` shows `sentinel-bs https://mcp.blackserv.eu/mcp enabled OAuth`.
- Codex per-tool policy hardened: server default `prompt`; read-only `hosts_list`, `host_capabilities`, `job_get`, `audit_recent` set to `approve`; mutating tools remain approval-gated.
- Public OAuth MCP acceptance PASS through Codex: exactly 10 tools exposed; `hosts_list` and `host_capabilities` completed successfully for `franek.blackserv.eu`; marker `SENTINEL_BS_PUBLIC_ACCEPTANCE_OK` returned.
- Final acceptance note: an automated mutating MCP call was intentionally not forced through Codex because mutating tools correctly remain approval-gated and platform safeguards blocked auto-approval/credential-store workarounds. This is treated as a client-side safety property, not a transport/auth failure. Do not bypass it. A human-approved bounded mutation can be run later if desired, but public OAuth/tool discovery/read-only calls are verified end-to-end.

### M4B Task 8 — negative/live safety gate + adjacent Nginx repair 2026-09-14

- Missing Access assertion from trusted proxy os2 -> Hub `/mcp`: `403 {"detail":"forbidden"}`; explicitly invalid `Cf-Access-Jwt-Assertion` also `403`.
- Public unrelated paths `/`, `/healthz`, `/api/hosts` on `mcp.blackserv.eu` are denied by Cloudflare (403); direct-origin MCP bypass remains denied by Nginx 403.
- CT103 registry: all four hosts (`franek`, `blackserv.eu`, `os1`, `os2`) online. SentinelX host is operational. `franek-bridge` active. os2 Nginx active and `nginx -t` PASS.
- Existing os2 vhost smoke after M4B: `blackserv.eu 200`, `app.blackserv.eu 200`, `admin.blackserv.eu 200`, `os1.blackserv.eu 401`, `os2.blackserv.eu 302`, `frank.blackserv.eu 200`, `search.blackserv.eu 401`, `upload.blackserv.eu 200`, `wg.blackserv.eu 200`.
- During this smoke an unrelated pre-existing `admin.blackserv.eu` 502 was found. Root cause: active `/etc/nginx/sites-enabled/blackserv-panels` is a regular file (not the `sites-available` copy) and still proxied Proxmox GUI to public hairpin `https://135.125.222.94:8006`, which is unreachable from os2; private `https://192.168.1.254:8006` is healthy 200. Active + available configs were corrected to `192.168.1.254:8006`; backups saved under `/var/backups/blackserv-panels*-pre-admin-upstream-*`; `nginx -t` PASS and admin smoke 200. This was not caused by M4B but was repaired before publication.
- Attempted live private `host_edit` acceptance to `/home/debian/.sentinel_bs_m4b_acceptance` was policy-accepted but failed at host filesystem permissions and was logged in audit as failed. No successful mutating public tool was forced. Client/platform approval safeguards remain intact and are explicitly not bypassed.


### M5A Web Panel — design gate 2026-09-14

- M4B is published on GitHub `main` and `feature/m4b-auth-public` at `f669ee0c2bebd84006ea03bec504728070217679`.
- New branch/worktree: `feature/m5a-web-panel` at `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5a-web-panel`, based on that exact main SHA.
- Fresh M5A baseline: Python 3.12.14 `206 passed`, 2 known upstream warnings.
- Owner approved panel direction: same FastAPI Hub, server-rendered Jinja2 + local HTMX + minimal JS/CSS, compact operations-first UI, separate `hub.blackserv.eu` Cloudflare Access app, no SPA/Node/second backend.
- M5A scope is read-only observability only: Dashboard, Host detail, Jobs, Audit. Enrollment and host mutations move to M5B with CSRF/confirmation/audit.
- Written spec: `docs/superpowers/specs/2026-09-14-m5a-web-panel-design.md`; self-review PASS (`git diff --check`, placeholder scan clean, scope explicitly split M5A/M5B).
- Architecture gate status: written spec awaits owner review before implementation plan/code, per Superpowers process. No M5A implementation code or live changes have been made yet.

### M5A Task 1 — view models PASS

- Pure panel view models/formatters implemented in `hub/sentinel_bs_hub/panel/views.py`.
- Target tests: `6 passed`; full Python 3.12 regression: `212 passed`, 2 known upstream warnings.
- No routes/auth/templates added yet; MCP/Agent behavior unchanged.

### M5A Task 7 — public edge prepared / Access app manual gate 2026-09-15

- Owner created DNS A `hub.blackserv.eu -> 135.125.222.94`, DNS-only, TTL Auto. Fresh live resolver check from Proxmox confirms the record resolves correctly.
- Fresh os2 Nginx backup: `/var/backups/sentinel-bs-m5a-nginx-pre-20260915T123436Z.tgz`, SHA-256 `b0a45663e55e05fc09a2e33b0dd3b816b538fe9e36a6fe9eb7af55cedead1658`.
- HTTP-only ACME vhost installed and `nginx -t` PASS. Local Host-header ACME probe PASS.
- Let's Encrypt certificate issued successfully for `hub.blackserv.eu`; paths `/etc/letsencrypt/live/hub.blackserv.eu/{fullchain.pem,privkey.pem}`, valid through 2026-12-14.
- HTTPS vhost is installed in CLOSED state with dedicated `/etc/nginx/snippets/cloudflare-panel-allow.conf` copied from the already verified official Cloudflare allowlist used by `mcp.blackserv.eu`; `nginx -t` and reload PASS. Upstream `/panel` is intentionally not open yet.
- Task 7 Step 3 is COMPLETE. Task 7 Step 4 remains the only current blocker: create dedicated self-hosted Cloudflare Access app `Sentinel_BS Panel` for `hub.blackserv.eu`, owner-only Allow policy for verified Super Administrator identity, standard browser Access only (no Managed OAuth), and switch only the `hub.blackserv.eu` A record to Proxied.
- Fresh Cloudflare MCP read-back before mutation: DNS A `135.125.222.94`, `proxied=false`; no existing Access app covers `hub.blackserv.eu`; Team Domain `long-star-c310.cloudflareaccess.com`; verified Super Administrator identity was confirmed.
- Automated Cloudflare mutation through remote Codex was blocked by the OpenAI tool safety layer. Do NOT bypass it. Once the Access app + proxied DNS exist, CTO loop should immediately read back App ID/AUD/policy/DNS, configure the real panel AUD on CT103, open only `/panel*`, and continue Steps 5-8 autonomously.

### M5A Task 7 — public edge/auth live checkpoint 2026-09-15

- Owner created DNS `hub.blackserv.eu` A -> `135.125.222.94` and later enabled Cloudflare proxy.
- Step 3 DONE: dedicated HTTP ACME vhost installed; Let's Encrypt cert for `hub.blackserv.eu` issued and valid through 2026-12-14; HTTPS vhost uses Cloudflare-only source allowlist. Closed mode was verified before upstream opening; `nginx -t` and reload PASS.
- Step 4 DONE: Cloudflare Access app `Sentinel_BS Panel`, app id `f6918b60-96b2-403a-955c-1a3da9d5115f`, AUD `5b0fbd786ac802ee65e551a9eb5953ad6dfc1c45cfdbd0954262452df2a77461`, self-hosted domain `hub.blackserv.eu`, session 24h. Attached policy `Sentinel_BS Owner` id `d104f86c-e18b-40e1-8a16-cc6b2151a164`, action allow, precedence 1, includes only owner email. DNS read-back: A `135.125.222.94`, proxied=true.
- Step 5 DONE: CT103 current release `4c686f6cfcabc3c42a835e1deb6ee661bb56f006`; panel auth switched atomically to `cloudflare-access`, trusted proxy `192.168.1.100/32`, Team Domain `https://long-star-c310.cloudflareaccess.com`, real panel AUD above. `hub.env` remains `root:sentinel-bs-hub 0640`; Hub restart PASS. Private `/healthz` 200, four agents online, private MCP exactly 10 tools PASS. Versioned open Nginx vhost installed; only `/`, `/panel`, `/panel/*` route to/redirect toward panel. Direct-origin `/panel/` is 403; `/mcp`, `/api/hosts`, `/healthz`, `/agent/ws`, `/api/enroll` are 404.
- Step 7 technical negative/regression gate DONE: trusted proxy with missing Access assertion -> 403 `forbidden`; invalid assertion -> 403; public unauthenticated requests are intercepted by Cloudflare; SentinelX active; Franek Bridge active; Nginx active and syntax PASS. Public Sentinel_BS MCP regression through Codex PASS when the unrelated expired Cloudflare MCP is disabled for that invocation: exactly 10 tools and 4/4 hosts online, marker `SENTINEL_BS_M5A_MCP_OK`.
- Existing os2 local-vhost smoke after opening panel: `blackserv.eu 200`, `app 200`, `admin 200`, `os1 401`, `os2 302`, `frank 200`, `search 401`, `upload 200`, `wg 200`; no regression.
- Remaining gate before publication: Step 6 browser live acceptance through normal Cloudflare Access login: Dashboard, one Host detail, Jobs, Audit, HTMX refresh and mobile-width rendering; confirm no mutation controls/endpoints. After PASS run final publication Step 8.

### M5A Task 7 — browser acceptance + publication gate PASS 2026-09-15

- Owner browser acceptance przez normalną sesję Cloudflare Access PASS na telefonie: Dashboard renderuje 4 hosty / 4 online / Attention 0 / Running jobs 0; lista hostów pokazuje `franek`, `os1`, `os2`, `proxmox` jako online.
- Host detail PASS: live `Last seen`, config rev, capabilities oraz Recent jobs renderują się poprawnie.
- Jobs PASS: filtry Host/Status/Limit oraz tabela jobów z `success`/`failed` i rozwijanym Output są widoczne.
- Audit PASS: filtry Host/Operation/Limit i tabela audytu renderują actor/host/operation.
- Mobile-width rendering PASS na realnym telefonie. Brak browser mutation controls; M5A pozostaje read-only.
- Final fresh source gate na publication HEAD: Python 3.12 `259 passed`, Python 3.13 `259 passed`, oba `pip check` PASS, `git diff --check` PASS.
- Live release CT103: `4c686f6cfcabc3c42a835e1deb6ee661bb56f006`; deterministic artifact SHA-256 `f7b4fd9ed15ae89197c654f2c68b8f40d8c9c70202175d4220e5a0b09903c910`; manifest SHA-256 `f7024a559544906983baa989db73b725d819374087aee9020d9f987601d616b2`.
- Rollback backups: CT103 `/var/backups/sentinel-bs-m5a-preflight-20260914T235851Z/ct103-hub.tgz` SHA-256 `ba01ef35db7d3d9ba3fc9c1b73c2a995dced3a47e15a1696cbc7c1e62c236d7e`; os2 preflight `/var/backups/sentinel-bs-m5a-preflight-20260914T235851Z/nginx.tgz` SHA-256 `d18c57781e2a6c5845952aa5e7e0bdc5af9470d8077b297c9d231f8c3dfc190c`; fresh edge backup `/var/backups/sentinel-bs-m5a-nginx-pre-20260915T123436Z.tgz` SHA-256 `b0a45663e55e05fc09a2e33b0dd3b816b538fe9e36a6fe9eb7af55cedead1658`.
- Cloudflare Access `Sentinel_BS Panel`: app id `f6918b60-96b2-403a-955c-1a3da9d5115f`, AUD `5b0fbd786ac802ee65e551a9eb5953ad6dfc1c45cfdbd0954262452df2a77461`, owner-only allow policy `Sentinel_BS Owner`; `hub.blackserv.eu` proxied.
- Negative/regression live gate PASS: missing/invalid panel assertion 403; direct-origin panel 403; `/mcp`, `/api/hosts`, `/healthz`, `/agent/ws`, `/api/enroll` not proxied by hub vhost; public MCP still exactly 10 tools with 4/4 hosts online; SentinelX, Franek Bridge and Nginx healthy; existing os2 vhosts unchanged.
- Publication policy: push feature, then fast-forward `main` without force only while remote `main` remains ancestor of feature. `/loop` stays enabled.

## M5B-0 CTO ruling — 2026-09-15

- Independent Codex architecture/security review of the first reconnect-queue draft returned 2 BLOCKER + 5 IMPORTANT findings: crash/delivery ambiguity, stale-generation execution, audit atomicity, insufficient queue DoS bounds, agent backward-compatibility ambiguity, weak restart-continuity proof and reconnect ordering gaps.
- CTO ruling: remove the durable reconnect queue from M5B-0. The owner requirement is stable chat/tool/host continuity, not transparent execution during an unavailable interval. Reconnecting now fails fast with stable retryable `host_reconnecting`; offline fails `host_offline`; no job row is created and nothing is automatically replayed.
- Revised M5B-0 spec keeps stable 10-tool MCP surface, durable `host_id`, hot config reload/LKG, single-active-session + opaque session handle for stale-disconnect safety, deterministic `dispatch_failed`, and crash-atomic Hub startup terminalization of pre-existing non-final jobs as `hub_restart_outcome_unknown` with no replay.
- M5B-1 Policy Manager remains the next owner-facing slice after M5B-0 GREEN. Frontend Design Premium is working independently as UX Lead; its UX contract will be reviewed and consumed before M5B-1 frontend implementation. It is not allowed to own backend architecture or production deployment.

### M5B-1 Policy Manager — architecture design gate 2026-09-15

- Fresh worktree: `feature/m5b-policy-manager`, HEAD `9128e898519db4084879a0cff8851878278e4026`, based on stable `origin/main=8165195f4e6fe072238a8fb27ff5a328ad2a2650` (M5B-0 published). Main untouched.
- UX/spec input is committed at `9128e89`; architecture/security draft is `docs/superpowers/specs/2026-09-15-m5b-policy-manager-architecture.md` and remains uncommitted pending independent review.
- Architecture direction: local `/etc/sentinel-bs/config.yaml` remains authority; browser never edits raw YAML; strict policy document only. Hub signs short-lived host-bound Ed25519 policy authorizations; root helper verifies pinned Hub public key + host id + expiry + exact config-hash CAS before atomic merge/write. Agent merely relays and hot-reloads in process. No blind retry/replay; timeout/disconnect after send = unknown.
- Browser mutations require verified Cloudflare Access JWT subject, exact HTTPS Origin, double-submit CSRF, server-side diff/risk classification and confirmation token bound to actor/host/base+desired hash/risk. MCP remains exactly 10 tools and cannot broaden policy.
- Fresh baseline after draft: `git diff --check` PASS; Python 3.12 `RUN_TESTS.sh` = `273 passed`, 2 known upstream warnings.
- Codex VM101 independent review was attempted through the approved bootstrap path but the remote execution call was blocked by the OpenAI safety layer before execution; do not bypass. Independent review therefore remains open.
- NEXT: obtain independent security/architecture review when Codex path is available; fix any findings in spec; then writing-plan. Do not write M5B-1 implementation code before that design gate closes.

- M5B-1 first independent security review found 4 BLOCKER + 10 IMPORTANT; implementation remains gated. Architecture spec section 18 now normatively requires root-attested baseline, distinct host/Hub Ed25519 trust directions, explicit owner `sub` allowlist, complete semantic config digest, shared versioned canonical bytes, root-held CAS lock + durable replay ledger, hardened root filesystem invariants, coherent runtime publication lock/live limits, feature negotiation, uncertain-apply reconciliation, config-preserving upgrades and staged key rotation. Second independent review is the current gate; no implementation starts until `DESIGN_READY=yes`.

## M5B-1 implementation checkpoint — 2026-09-15 late
- Revalidated worktree before mutation: `feature/m5b-policy-manager`; design/plan approval commit `99212b4`; `origin/main=8165195` untouched.
- Task 1 TDD completed. Fresh RED: `tests/test_policy_control_models.py` = 6 FAIL / 1 PASS because only lexical path helper existed. Minimal implementation added strict frozen Pydantic models, exact six feature keys/six limits, lexical POSIX normalization, command/service/path duplicate rejection, strict bool/int handling, NFC canonical JSON bytes and SHA-256 helper.
- Focused GREEN/regression: `19 passed` across `test_policy_control_models.py`, `test_policy.py`, `test_agent_config.py`; `git diff --check` PASS.
- Task 1 commit: `31ccb92` (`feat: add strict policy control models`). No production mutation; no push; stable main unchanged.
- NEXT: Task 2 RED for exact signed-object Ed25519 crypto + policy-control protocol envelopes. Before larger security-sensitive integration, use independent reviewer when VM101/Codex path is available; do not bypass access controls.

### M5B-1 implementation checkpoint — Tasks 3-5 GREEN 2026-09-15 night
- Task 3 managed-config compatibility completed in `ba31dc1` (`feat: expose trusted managed config digest`). Legacy runtime parsing remains backward-compatible; strict `AgentConfigV1` projection is separate. Exact managed configs expose `managed_config`, `config_digest` and `policy_manager_compatible=true`; unknown legacy features remain runnable but Policy Manager read-only. Focused config/profile regression: `22 passed`; all four production profiles are managed-compatible.
- Task 4 config-preserving upgrades completed in `bb35f91` (`fix: preserve agent policy across upgrades`). Existing `/etc/sentinel-bs/config.yaml` is preserved byte-for-byte when `config_source` is omitted on upgrade; unsolicited replacement config on an existing installation is rejected before `current` switch. Focused: `20 passed`; packaging gate: `39 passed`; `git diff --check` PASS.
- Task 5 live runner limit publication completed in `deb51f2` (`feat: publish policy and limits atomically`). Added resizable admission gate: decrease does not cancel admitted jobs, new admissions wait until active count is below the new limit; increase releases waiters immediately; cache shrink retains newest terminal results. Runtime now publishes policy + limits + AgentClient snapshot + telemetry snapshot under one config publication lock. Real WebSocket hot-reload `max_parallel_jobs 1 -> 3` proves three ACKs before first RESULT without Agent restart. Focused job/runtime/executor regression: `22 passed`; `git diff --check` PASS.
- Stable `origin/main` / live M5B-0 remain untouched by M5B-1 implementation.
- NEXT: Task 6 root trust bootstrap + root-attested state. Start with RED tests: enrollment token atomically binds attestation public key; Agent credential alone cannot bind/replace it; consumed token cannot be reused with another key; root helper validates strict trust-file ownership/type/mode and signs exact `PolicyStateAttestationSignedV1` challenge under the shared root lock. Then minimal implementation, auth/privileged regression, independent Codex security review, small commit, and immediately Task 7.


### M5B-1 Task 14 R2 review fixes checkpoint — active incident gating
- Codex R2 BLOCKER `Runtime-compatible unrestricted command round-trip` fixed in `eff50b9`; fresh focused verification `17 passed` across policy/config tests.
- Codex R2 BLOCKER `Chown Policy Manager security files to Hub group` fixed in `f428cd8`; fresh installer/security verification `26 passed`.
- Current R2 IMPORTANT `Panel blocks editing while active unknown/ACK incident exists`: TDD RED reproduced as 2 failures; minimal implementation now exposes durable active apply state through storage/backend and rejects forged review/apply POSTs while unresolved.
- Fresh focused regression for this slice: `22 passed` across `tests/test_policy_panel_routes.py`, `tests/test_storage.py`, `tests/test_policy_control_service.py`; `git diff --check` PASS.
- No production mutation; public MCP surface remains unchanged at exactly 10 tools.
- NEXT: commit this active-incident gating slice, update Asana, re-read Asana, then continue to the next incomplete R2 finding without waiting for owner GO.


### M5B-1 FINAL source-gate checkpoint — 2026-09-16 new-chat continuation
- Handoff continuity resumed from `sxc_DH6PYTRD` revision 46; Asana CURRENT remains task `1218542197852509` (`FINAL: Full source gates + Codex re-review`). Stable `origin/main` / M5B-0 production remain untouched.
- Portability root cause was reproduced before mutation: the second symlink-loop runtime-invalid installer fixture passed on Python 3.12 but failed on Python 3.13 with `DID NOT RAISE`. Both fixtures now use the deterministic YAML path `"/tmp/\\0bad"`, which remains strict-model-valid while the real runtime `ConfigManager` rejects it on both interpreters.
- Focused GREEN after the fixture-only change: Python 3.12 `2 passed`; Python 3.13 `2 passed`; `git diff --check` PASS. Portability commit: `46a3184eda95391aa1cbaca40a125a94bf3b4f48` (`test: make runtime-invalid fixtures portable`).
- Fresh full source gate on that code state: Python 3.12.14 `393 passed` + `pip check` PASS + `compileall` PASS; Python 3.13.5 `393 passed` + `pip check` PASS + `compileall` PASS; only the two known upstream Starlette/httpx + anyio deprecation warnings remain. Worktree clean after the gate.
- Live public MCP regression revalidated through the existing OAuth-enabled Codex client on VM101: `sentinel-bs https://mcp.blackserv.eu/mcp enabled OAuth`; read-only discovery returned exactly 10 tools: `audit_recent`, `host_capabilities`, `host_edit`, `host_exec`, `host_git`, `host_read`, `host_script_run`, `host_service`, `hosts_list`, `job_get`. An unrelated configured Cloudflare MCP connector reported `AuthRequired` during Codex startup; Sentinel_BS discovery itself completed successfully.
- NEXT: commit this HANDOFF checkpoint, push exact `feature/m5b-policy-manager` HEAD, update Draft PR #1 to that exact head/body, request a fresh independent whole-branch `@codex review`, and keep Release Gate CLOSED until `BLOCKER=0`, `IMPORTANT=0`, `RELEASE_READY=yes`.

### M5B-1 existing-agent trust migration operator flow

- Existing enrolled hosts MUST NOT use installer `--policy-trust-bootstrap`; that path remains new-host-only.
- Root/operator on Hub mints a short-lived host-scoped single-use token with:
  `sentinel-bs-hub token trust-migrate --host-id <HOST_ID> --ttl 600`
  (`--db` and `--signing-key-file` may override their normal Hub defaults when operating an offline/staged root).
- Deliver the returned token only through the root administration channel; never place it in Agent identity/config, logs, Git or shell history where avoidable.
- Root on the target existing Agent consumes it with:
  `sentinel-bs-agent trust-migrate --hub-http-url <VERIFIED_HTTPS_HUB_URL> --host-id <HOST_ID> --token-stdin`
- The Hub command derives the authority public key from the existing Policy Manager signing seed and delegates TTL/host validation to `EnrollmentService.create_trust_migration_token`; the Agent command generates/binds root trust and the token is single-use.
- After migration, verify fresh root-signed attestation before enabling any Policy Manager mutation for that host.

### M5B-1 R3 Codex fixes + FINAL gate — 2026-09-16

- Fresh whole-branch Codex review on exact PR head `9b5ab8d85e0564f7040a40d6e114682457cd2a88` returned `BLOCKER=0`, `IMPORTANT=3`, `RELEASE_READY=no`.
- R3 IMPORTANT trust migration tooling fixed in `7cc6a864355f2d88cc31bacf6a4a8b0328f3fcb9` (`feat: add trust migration token CLI`). New supported Hub root flow: `sentinel-bs-hub token trust-migrate --host-id <HOST_ID> --ttl 600`; focused CLI/enrollment/agent regression: Python 3.12 `22 passed`, Python 3.13 `22 passed`.
- R3 IMPORTANT policy helper containment fixed in `0879f38adde58b5e68897d3c724b47be16c337ef` (`fix: contain policy helper failures`). `PolicyControlError` from attestation/apply no longer escapes `receiver_loop()` and no longer cancels already ACKed unrelated jobs; focused runtime/helper regression: Python 3.12 `18 passed`, Python 3.13 `18 passed`.
- R3 IMPORTANT rollback command syntax fixed in `548b2a9bba4c9f3da838745888d7b8d5c48db22d` (`fix: preserve rollback command syntax`). Unrestricted non-privileged command rules are written to runtime YAML in legacy string form while canonical AgentConfigV1/digest/signature semantics remain unchanged. Focused regression: Python 3.12 `15 passed`, Python 3.13 `15 passed`; one-off exact `origin/main` ConfigManager probe returned `LEGACY_PARSE=PASS` for the rendered shape.
- Fresh post-R3 full FINAL source gate on code HEAD `548b2a9...`: Python 3.12.14 `397 passed` + `pip check` PASS + `compileall` PASS; Python 3.13.5 `397 passed` + `pip check` PASS + `compileall` PASS; `git diff --check` PASS; worktree clean. Only the two known upstream Starlette/httpx + anyio deprecation warnings remain.
- Public Sentinel_BS MCP was revalidated through the existing VM101 OAuth client. Real read-only `hosts_list` completed with 4/4 hosts online, then loaded-schema enumeration returned exactly 10 tools: `audit_recent`, `host_capabilities`, `host_edit`, `host_exec`, `host_git`, `host_read`, `host_script_run`, `host_service`, `hosts_list`, `job_get`. Unrelated Cloudflare MCP `AuthRequired` is separate and non-blocking.
- NEXT: commit this HANDOFF checkpoint, push exact feature HEAD, update Draft PR #1 body/head, request a fresh independent whole-branch Codex review. Release Gate stays CLOSED until the new exact-head review returns `BLOCKER=0`, `IMPORTANT=0`, `RELEASE_READY=yes`.


### M5B-1 R4 Codex fixes + FINAL gate — 2026-09-16

- Fresh whole-branch Codex review on exact PR head `a7ed907d77ba7ed6b3671c4a40a39752b970e466` returned `BLOCKER=0`, `IMPORTANT=4`, `RELEASE_READY=no`, plus one P2/MINOR.
- R4 correlated policy-apply helper failure was fixed in `ec42613abc1f30d82a375274a3b6f0edd1e6d153` (`fix: correlate policy apply helper failures`): helper failures now produce a bounded correlated terminal result instead of silently leaving the Hub to time out into durable unknown while the same session stays alive.
- R4 privileged-unrestricted rollback compatibility was fixed in `b2916100cae58c2e85924cf3ab1b3eab864b77b1` (`fix: enforce rollback-compatible privileged commands`): while the supported pre-M5B rollback target exists, review/apply fail closed for privileged unrestricted command rules that the rollback parser cannot load; focused policy/panel/apply gate passed `27 passed` on both Python 3.12 and 3.13.
- R4 trust-migration recovery was fixed in `092e1a2f0d56d6ba05124d37f35aa83c60ce4f60` (`fix: recover committed trust migration retries`): a consumed migration token can only idempotently confirm the exact same host + attestation key + authority binding already committed; a different key remains rejected. Focused enrollment/agent/hub CLI gate passed `24 passed` on both Python 3.12 and 3.13.
- R4 privileged service unit risk classification was fixed in `34690bd9045da60102dd9d85f3e90274d5fa76e0` (`fix: classify privileged service unit changes high risk`): changing the service unit is now an expansion and privileged unit changes are `high_risk`; focused policy/model/panel gate passed `30 passed` on both Python 3.12 and 3.13.
- R4 P2 path-risk hardening was fixed in `749c743040e3395c55d6e4c5d37acd92d7eb49cd` (`fix: harden write expansion risk classification`): every existing `r -> rw` path transition is `high_risk`, and `/boot` is a sensitive root for new `rw` rules. Focused policy/model/panel gate passed `31 passed` on both Python 3.12 and 3.13.
- Fresh post-R4 full FINAL source gate on exact code HEAD `749c743...`: Python 3.12.14 `404 passed` + `pip check` PASS + `compileall` PASS; Python 3.13.5 `404 passed` + `pip check` PASS + `compileall` PASS; `git diff --check` PASS; worktree clean. Only the two known upstream Starlette/httpx + anyio deprecation warnings remain.
- Public MCP note: the VM101 environment no longer has the previous OAuth-enabled `codex` CLI/config, so no fresh OAuth enumeration was claimed. The public endpoint remains reachable and fail-closed behind Cloudflare (unauthenticated HTTP 403 challenge). Exact-head source MCP regression (`tests/test_m3a_mcp_integration.py` + `tests/test_mcp_server.py`) is `3 passed`; M5B-0 production was not changed or redeployed by R4, and the last live OAuth enumeration before R4 remained exactly 10 tools.
- NEXT: commit this HANDOFF checkpoint, push exact feature HEAD, update Draft PR #1 to that exact head/evidence, and request a fresh independent whole-branch Codex review. Release Gate stays CLOSED until exact-head review returns `BLOCKER=0`, `IMPORTANT=0`, `RELEASE_READY=yes`.


### M5B-1 R5 CTO self-review fix + FINAL gate — 2026-09-16

- While the exact-head Codex review request for `264c0a1b84f59de230953dd5f14dc0a96a822135` was stalled on `eyes`, CTO self-review found a real post-write state-classification bug and intentionally invalidated that pending review rather than waiting on a known defect.
- R5 task: `R5 IMPORTANT: report post-write policy helper uncertainty as unknown` (Asana `1218563895524003`).
- Root cause: `apply_signed_policy()` atomically replaced `config.yaml` before writing `.policy-apply-replay.json`. A replay-ledger write failure therefore left desired config committed while raising `PolicyTrustError`; helper/client/Agent could report `failed` even though disk state had changed. The helper also reloaded trust and re-verified the signed authorization after `apply_signed_policy()` only to recover `request_id`, introducing another fallible post-write step that could misclassify a successful write as failed.
- Fix commit `592048c34bde504668bf240f101ed7c683e080fa` (`fix: preserve unknown after post-write policy failure`): replay-ledger finalization failure after config replacement raises explicit `PolicyApplyStateUnknownError`; root helper emits safe `policy_apply_state_unknown`; Unix client preserves that code; Agent returns the correlated `POLICY_APPLY_RESULT(status=unknown)` without killing the session or unrelated jobs. Trust lookup/signature verification needed for `request_id` now occurs before the config write, leaving no fallible trust step after successful apply.
- TDD evidence: RED reproduced both classes of misclassification (ledger failure after config commit, and post-write trust lookup failure). Focused root/Agent/helper gate: Python 3.12 `31 passed`; Python 3.13 `31 passed`; `git diff --check` PASS.
- Fresh post-R5 full FINAL source gate on exact code HEAD `592048c...`: Python 3.12.14 `409 passed` + `pip check` PASS + `compileall` PASS; Python 3.13.5 `409 passed` + `pip check` PASS + `compileall` PASS; `git diff --check` PASS; worktree clean. Only the two known upstream Starlette/httpx + anyio deprecation warnings remain.
- NEXT: commit this HANDOFF checkpoint, push exact feature HEAD, update Draft PR #1 to the new exact head/evidence, and request a fresh independent whole-branch Codex review. All Codex requests targeting `264c0a1...` are stale and must not close FINAL. Release Gate remains CLOSED until the new exact-head review returns `BLOCKER=0`, `IMPORTANT=0`, `RELEASE_READY=yes`.


### M5B-1 R6 Codex fixes + FINAL gate — 2026-09-16

- Fresh independent whole-branch Codex review on exact R5 PR head `9e154536c190aa10ced52312d3f73dcefbcff9e3` returned `BLOCKER=0`, `IMPORTANT=3`, `RELEASE_READY=no`.
- R6 post-rename durability uncertainty was fixed in `abd494eade31ce6599fde0888f6f10f018e427bc` (`fix: preserve unknown after config rename`): `_atomic_write_at()` now distinguishes pre-rename deterministic failures from post-rename directory-fsync failures. Once `config.yaml` has been renamed into place, any subsequent durability-confirmation OSError raises `PolicyApplyStateUnknownError`, never deterministic `failed`. Focused root/helper gate passed `18 passed` on both Python 3.12 and 3.13.
- R6 durable post-write uncertainty was fixed in `5d38c88960932b3eaa47ae7a52dacd7c7308ecc1` (`fix: retain post-write uncertainty through reconcile`): `policy_apply_state_unknown` is preserved from Agent safe error through `PolicyApplyOutcome` into durable SQLite `policy_applies.uncertainty_reason`; only that bounded reason is accepted, and reconnect reconciliation leaves such incidents active `unknown` instead of converting them to applied/not-applied/conflict. Focused storage/coordinator/service/end-to-end gate passed `25 passed` on both Python 3.12 and 3.13.
- R6 clock-skew contract was fixed in `a5cb92c6e64df57b642d9edbb53407c81f4c237e` (`fix: honor policy clock skew contract`): Agent accepts Hub challenge expiry up to the 30-second challenge TTL plus 30 seconds permitted positive skew while never extending absolute expiry; apply authorization permits `issued_at` up to +30 seconds while absolute `expires_at` remains strict; Hub normal and post-apply attestation validation accept signed `issued_at` within ±30 seconds. Focused skew RED/GREEN cases passed `6 passed` on both runtimes; broader policy-clock suite passed `33 passed` on both runtimes.
- Fresh post-R6 full FINAL source gate on exact code HEAD `a5cb92c...`: Python 3.12.14 `419 passed` + `pip check` PASS + `compileall` PASS; Python 3.13.5 `419 passed` + `pip check` PASS + `compileall` PASS; `git diff --check` PASS; worktree clean. Only the two known upstream Starlette/httpx + anyio deprecation warnings remain.
- `origin/main` and M5B-0 production remain untouched. Public MCP surface was not changed by R6; the full source regression includes the MCP boundary tests.
- NEXT: commit this HANDOFF checkpoint, fetch/verify remote refs, push exact feature HEAD only, update Draft PR #1 to exact R6 head/evidence, and request a fresh independent whole-branch Codex review. Release Gate stays CLOSED until that exact-head review returns `BLOCKER=0`, `IMPORTANT=0`, `RELEASE_READY=yes`.


### M5B-1 R7 CTO self-review + FINAL gate — 2026-09-16

- While the exact R6 Codex review request for `fd4ce9ac57dbbc8409a0c38f49875f0254725921` was in progress, CTO self-review rechecked architecture §7 and a prior Codex finding from old head `264c0a1...` and confirmed one remaining same-live-session reconciliation gap. The old review request was intentionally invalidated rather than waiting on a known correctness defect.
- R7 commit `9b4c2fb9e3ac76a48485e6d5827950297d745247` (`fix: reconcile generic unknown on live session`): deterministic `failed`/`conflict` hints remain terminal; bounded `policy_apply_state_unknown` remains durable `unknown` and is never auto-promoted; other generic Agent `unknown` hints now continue to the mandatory fresh root-attestation path on the existing healthy session. Only a verified desired `config_digest` becomes authoritative `applied`; otherwise the outcome remains `unknown`.
- TDD evidence: RED reproduced `invalid_helper_response -> status=unknown` being returned immediately even though the same WebSocket session could provide a fresh desired-state root attestation. Focused coordinator/service/end-to-end gate passed `17 passed` on both Python 3.12 and Python 3.13; `git diff --check` PASS.
- Fresh post-R7 full FINAL source gate on exact code HEAD `9b4c2fb...`: Python 3.12.14 `420 passed` + `pip check` PASS + `compileall` PASS; Python 3.13.5 `420 passed` + `pip check` PASS + `compileall` PASS; `git diff --check` PASS; worktree clean. Only the two known upstream Starlette/httpx + anyio deprecation warnings remain.
- NEXT: commit this HANDOFF checkpoint, fetch/verify remote refs, push exact feature HEAD only, update Draft PR #1 to exact R7 head/evidence, and request a fresh independent whole-branch Codex review. The review request targeting `fd4ce9a...` is stale and must not close FINAL. Release Gate remains CLOSED until the new exact-head review returns `BLOCKER=0`, `IMPORTANT=0`, `RELEASE_READY=yes`.


### M5B-1 R8 Codex fixes + FINAL gate — 2026-09-16

- Fresh independent whole-branch Codex review on exact R7 PR head `20d192f267b6a84cb4a83bdefdb7e0039878e999` returned `BLOCKER=1`, `IMPORTANT=1`, `RELEASE_READY=no`.
- R8 BLOCKER runtime-unloadable managed paths fixed in `493237e61d3ec5e6c524528a79c557c96a9a2537` (`fix: reject runtime-unloadable policy paths`): the shared signed-policy path normalizer now rejects embedded NULs and UTF-8 path components longer than 255 bytes before a policy can be signed or written, closing the gap with runtime `ConfigManager`/`pathlib` loading. TDD RED reproduced both invalid classes on the exact reviewed head; focused `policy_control_models + agent_config` gate passed `17 passed` on Python 3.12 and `17 passed` on Python 3.13.
- R8 IMPORTANT replay-ledger hard limit fixed in `5b5d9805b698b4633b74844b395b59bddee58431` (`fix: bound policy replay ledger`): the ledger is migrated to versioned `request_id -> replay_until` metadata, expired entries are pruned before capacity accounting, live replay IDs are retained through signed authorization expiry plus the 30-second skew safety margin, legacy list ledgers are conservatively migrated using file mtime + 60-second maximum authorization TTL + 30-second skew, and count/serialized-size bounds are checked before `config.yaml` commit. TDD RED reproduced a 10,000-entry ledger being written as 10,001 entries and bricking the next apply; focused root/integration/helper gate passed `26 passed` on both Python runtimes.
- Fresh post-R8 full FINAL source gate on exact code HEAD `5b5d9805b698b4633b74844b395b59bddee58431`: Python 3.12.14 `422 passed` + `pip check` PASS + `compileall` PASS; Python 3.13.5 `422 passed` + `pip check` PASS + `compileall` PASS; `git diff --check` PASS; worktree clean. Only the two known upstream Starlette/httpx + anyio deprecation warnings remain.
- `origin/main` and M5B-0 production remain untouched. Release Gate remains CLOSED.
- NEXT: commit this HANDOFF checkpoint, fetch/verify remote refs, push exact feature HEAD only, refresh Draft PR #1 to that exact head/evidence, request a fresh independent whole-branch `@codex review`, and continue the CTO loop from Asana without waiting for owner GO.


### M5B-1 R9 Codex fixes + FINAL gate — 2026-09-17

- Fresh independent whole-branch Codex review on exact R8 PR head `366a3a0002638bff0ec34130452217cd7002990f` returned `BLOCKER=1`, `IMPORTANT=2`, `RELEASE_READY=no`.
- R9 BLOCKER effective runtime path semantics fixed in `83b28604e9c9589c0841e9b22b3cc96544602a9d` (`fix: keep file policy paths lexical`), refined in `8648573542a21242f2fc76de258e24937841b276`: configured file-rule roots now use the same shared lexical `normalize_posix_path()` semantics as signed/attested policy bytes, while runtime candidate paths still resolve symlinks before authorization. A configured `/tmp/link` can therefore no longer silently become an `/etc` rule; symlink aliases escaping a lexical root fail closed. Shared normalization continues to reject NUL/overlong invalid paths. Focused Agent policy/config gate passed `16 passed` on both Python 3.12 and 3.13.
- R9 IMPORTANT runtime-valid legacy upgrade compatibility fixed in `8648573542a21242f2fc76de258e24937841b276` (`fix: preserve legacy agent configs on upgrade`): first installs/new config sources still require strict `AgentConfigV1` plus runtime `ConfigManager` validation, while an existing preserved config must only remain loadable by the new release runtime. This keeps legacy/unknown-feature configs upgradeable but read-only for Policy Manager. Focused installer/config/policy gate passed `41 passed` on both runtimes.
- R9 IMPORTANT active-apply insert race fixed in `d22b9e812ceccc8c8089cecd1f3fefbd280a28d8` (`fix: bound active policy apply races`): the SQLite partial-index collision on `policy_applies.host_id` is translated only for that exact invariant into `ActivePolicyApplyConflict`; `PolicyControlService` returns bounded `conflict` with the fresh attested digest and never dispatches a second mutation. Other integrity failures remain errors. Deterministic concurrent RED/GREEN plus storage/service regression passed `21 passed` on both runtimes.
- Fresh post-R9 full FINAL source gate on exact code HEAD `d22b9e812ceccc8c8089cecd1f3fefbd280a28d8`: Python 3.12 `424 passed` + `pip check` PASS + `compileall` PASS; Python 3.13 `424 passed` + `pip check` PASS + `compileall` PASS; `git diff --check` PASS; worktree clean. Only the two known upstream Starlette/httpx + anyio deprecation warnings remain.
- `origin/main` and M5B-0 production remain untouched. Release Gate remains CLOSED.
- NEXT: commit this HANDOFF checkpoint, fetch/verify refs, push exact feature HEAD only, refresh Draft PR #1, request fresh exact-head whole-branch Codex review, then return to Asana immediately.


### M5B-1 R10 Codex fixes + FINAL gate — 2026-09-17

- Fresh independent whole-branch Codex review on exact R9 PR head `9de198905acc00e32a1d48e7359a03efb4e40326` returned `BLOCKER=0`, `IMPORTANT=3`, `RELEASE_READY=no`.
- R10 rollback path-authorization compatibility fixed in `bfd757334ac94c722bbae8e2a619fe1cadcdb359` (`fix: fail closed on unsafe agent rollback paths`): before Agent rollback switches the release pointer, the current release validates the preserved config and rejects any configured file-rule root whose filesystem-resolved path differs from its lexical root. This prevents the supported pre-M5B parser from silently widening a lexical symlink-root rule after rollback. Full installer-layout gate passed `26 passed` on both Python 3.12 and 3.13.
- R10 same-live-session generic unknown reconciliation fixed in `dbf5539aa673593f24d33545d2060b0d58baae16` (`fix: resolve live unknown expected state`), refined in `16c795d3b0598bfa6487880ac64b8aa6d0c16bc2` (`fix: scope live not-applied reconciliation`): after a generic Agent `unknown`, a fresh valid root attestation of `desired_config_digest` becomes `applied`, exact `expected_config_digest` becomes terminal `not_applied`, and any third digest remains `unknown`. A conflicting/forged `helper_success` with expected root state intentionally remains `unknown`; only the generic-unknown path receives the new not-applied reconciliation. Focused coordinator/service/storage gate passed `28 passed` on both runtimes; compromised-Agent + coordinator/service regression passed `19 passed` on both runtimes.
- R10 dormant mutation capability activation risk fixed in `4a01cba9f1464e39fc4150b1d899c9c707c7f086` (`fix: escalate dormant mutation activation risk`): enabling `exec` over a privileged command, `services` over a privileged service, or `files`/`git` over any existing `rw` path is now `high_risk` and requires the danger-framed confirmation flow. Focused policy service/panel/model gate passed `36 passed` on both Python 3.12 and 3.13.
- Fresh post-R10 full FINAL source gate on exact code HEAD `16c795d3b0598bfa6487880ac64b8aa6d0c16bc2`: Python 3.12 `428 passed` + `pip check` PASS + `compileall` PASS; Python 3.13 `428 passed` + `pip check` PASS + `compileall` PASS; `git diff --check` PASS; worktree clean. Only the two known upstream Starlette/httpx + anyio deprecation warnings remain.
- `origin/main` and M5B-0 production remain untouched. Release Gate remains CLOSED.
- NEXT: commit this HANDOFF checkpoint, fetch/verify refs, push exact feature HEAD only, refresh Draft PR #1 to exact R10 head/evidence, request fresh exact-head whole-branch Codex review, then return immediately to Asana.

### 2026-09-17 — R12 trusted enrollment pre-commit recovery
- R12 BLOCKER reproduced: a trusted enrollment committed by Hub could not be retried after a lost HTTPS response because the one-time token was already consumed before the Agent could persist its local pending receipt.
- Hub enrollment is now idempotent only for trusted enrollment with the exact same consumed token, hostname, agent version, attestation public key and attestation key id. Legacy enrollment remains one-shot.
- Recovery credential is stored only as AES-GCM ciphertext keyed from the original enrollment token; plaintext token/credential are not persisted in recovery columns. A mismatched attestation binding or metadata fails closed.
- Agent `pending-enrollment.json` publication now writes/fsyncs a private temporary file and atomically renames/fsyncs the directory, so a crash during receipt write cannot expose a partial final receipt.
- TDD evidence: original retry test RED with `EnrollmentError: invalid enrollment token`; GREEN after fix. Python 3.12 + 3.13 focused enrollment/trust/CLI/storage regression: 43 passed on each interpreter. Atomic write-failure injection leaves no final pending receipt. Production untouched.

### 2026-09-17 — R12 installer owner-subject contract
- Added the specified repeatable `--panel-owner-subject` installer flag and threaded it through `install_release`.
- First Policy Manager enable now validates owner subjects with runtime-compatible constraints (NFC, non-empty, <=256 chars, 1..32 unique subjects) and writes deterministic canonical JSON. Legacy `--panel-owner-subjects-source` remains supported but is parsed/validated and canonicalized instead of copied blindly; mixing source + repeatable flags is rejected.
- Python 3.12 + 3.13 full installer layout regression: 29 passed on each interpreter. Production untouched.

### 2026-09-17 — R12 unknown-reconciliation audit evidence
- Every successful `unknown` policy-apply reconciliation now appends a durable `policy_reconcile_unknown` AuditLog event using the original actor subject, host/apply/review correlation, terminal reconciliation status, and only the observed config digest in args summary.
- TDD covers all three outcomes: `applied_after_unknown_awaiting_owner_ack`, `not_applied`, and `conflict`; audit args do not echo owner subject or policy payload.
- Python 3.12 + 3.13 focused policy service/storage/authenticated-WS regression: 29 passed on each interpreter. Production untouched.

### 2026-09-17 — R13 atomic unknown-reconciliation audit
- Fresh Codex review on exact R12 head `19994584926a08757c15f246d2dbf317829c6580` found two linked reconciliation-audit gaps: the policy transition committed before the audit row, and unresolved `policy_apply_state_unknown` reconnects emitted repeated no-op audit events.
- Unknown reconciliation now executes the state transition, transition-history insert, and `policy_reconcile_unknown` audit insert in one SQLite transaction. Any audit insert failure rolls the policy state and transition history back to `unknown`, preserving retryability and required evidence.
- `policy_apply_state_unknown` remains intentionally unresolved and now reports `transitioned=False`; reconnects still return the durable `unknown` state but emit no reconciliation audit row and do not grow transition history.
- TDD RED reproduced both defects. Python 3.12 + 3.13 focused audit/policy/storage/integration gate: 34 passed on each interpreter; pip check PASS, Hub compileall PASS, `git diff --check` PASS. Production untouched.


## 2026-09-17 R14 audit atomicity + panel filters

- Exact base: `0acc63cf687a3cdb756f24aced842e13a6624040` on `feature/m5b-policy-manager`.
- Ordinary Policy Manager terminal apply status and its required redacted `policy_apply` audit row now commit in one SQLite transaction when AuditLog is enabled. Audit insertion failure rolls the status back to `applying`, so startup recovery can durably convert it to `unknown` instead of losing evidence after a remote mutation.
- Audit panel now accepts and exposes both `policy_apply` and `policy_reconcile_unknown` filters.
- TDD RED reproduced both findings before implementation. Focused service/panel gate: 25/25 PASS on Python 3.12 and 25/25 on Python 3.13. Full source gate: 441/441 PASS on Python 3.12.14 and 441/441 on Python 3.13.5; `git diff --check` PASS.
- Production remains untouched. Fresh independent exact-head review is still required before FINAL can close.


## 2026-09-18 — R16 Codex exact-head audit-recovery fixes

Fresh Codex review of exact PR head `bb1c951d2db4c12029fa1f148507c9aeb6c05bc4` found four IMPORTANT audit-recovery gaps. Fixed together: live terminal-audit recovery now preserves bounded `policy_apply_state_unknown`, atomically writes the initiating redacted `policy_apply` audit event with immutable review scope/risk, and the coordinator-exception path uses the same live recovery when terminal audit persistence fails. Startup `applying -> unknown` recovery now joins immutable `policy_reviews` so its audit event retains `changed_domains` and `risk` instead of empty/unknown placeholders. Recovery transition + audit remain one SQLite transaction and roll back together on persistence failure.

Evidence before commit: focused storage/policy-service gate 31/31 PASS on Python 3.12 and 3.13; full source gate 444/444 PASS on Python 3.12 and 444/444 PASS on Python 3.13; `pip check` PASS both; `compileall` PASS both; `git diff --check` PASS. Production untouched. Next mandatory step after commit/push is fresh exact-head Codex whole-branch review; Release Gate stays closed until BLOCKER=0, IMPORTANT=0, RELEASE_READY=yes.


### 2026-09-18 — R19 partial closure checkpoint
- Exact base: `3ba30aafff2f40633bc905eb91dbb4287b76e8be` on `feature/m5b-policy-manager`.
- Fixed trusted-enrollment recovery lifetime: consumed-token credential recovery now fails closed after the original enrollment token `expires_at`; dedicated expiry regression added.
- Fixed confirmation timing: production apply refreshes the authorization clock after fresh root attestation, before confirmation verification and authorization issuance, so a confirmation cannot remain accepted merely because attestation consumed its validity window.
- Focused enrollment + policy-control gate: 31/31 PASS on Python 3.12 and 31/31 PASS on Python 3.13.
- Full source gate: 445/445 PASS on Python 3.12 and 445/445 PASS on Python 3.13; `pip check` PASS x2; `git diff --check` PASS.
- Remaining R19 blocker before FINAL re-review: rollback file-rule safety after rollback activation (mutable path/symlink widening on the supported pre-M5B rollback target).
- Production untouched.

### 2026-09-18 R19 rollback path stability
- Fixed rollback TOCTOU widening: Agent rollback now rejects managed file roots whose parent chain is not root-owned/non-replaceable, while allowing root-owned sticky ancestors such as `/tmp` only when the managed entry itself sits below a protected parent.
- Existing lexical/symlink rejection remains in force; a mutable parent (e.g. mode 0777) is now a hard rollback failure before the release pointer changes.
- Regression: `test_agent_rollback_rejects_file_rule_under_replaceable_parent` proves a path that can be swapped after preflight cannot enter the legacy rollback path.
- Full source gate: Python 3.12 446/446 PASS; Python 3.13 446/446 PASS; `pip check` PASS x2; `git diff --check` PASS. Production untouched.

### 2026-09-18 — R20 rollback target compatibility hardening
- Fresh independent Codex review of exact `6f18a9c082582504b606a0b71fa8268d4888fb4c` returned BLOCKER=0, IMPORTANT=2, RELEASE_READY=no. Both findings were reproduced with RED integration tests before implementation.
- Sticky-parent entry safety: rollback validation now tracks the child entry beneath each root-owned sticky ancestor. A managed root under `/tmp`-style sticky storage is accepted only when that child entry already exists, is not a symlink, and is root-owned; Agent-owned or missing entries fail closed because they can be replaced/created later and widened by the legacy resolver.
- Complete target-runtime compatibility: before switching an Agent rollback release pointer, the preserved config is now loaded by the rollback target release's own `ConfigManager`; syntax/features accepted only by the current runtime therefore fail closed before activation. Existing current-runtime lexical/path stability checks still run afterward.
- TDD evidence: the new sticky-root and target-runtime compatibility tests both failed on exact R19 head and pass after the fix. `tests/test_installer_layout.py`: 32/32 PASS on Python 3.12 and 32/32 on 3.13. Full source gate: 448/448 PASS on Python 3.12 and 448/448 on Python 3.13; `pip check` PASS x2; `compileall` PASS x2; `git diff --check` PASS. Production untouched.
- NEXT: commit/push exact feature head, resolve the two R20 Codex threads with evidence, refresh Draft PR #1 and request a fresh independent whole-branch exact-head Codex review. Release Gate remains CLOSED until BLOCKER=0, IMPORTANT=0, RELEASE_READY=yes.

### 2026-09-18 — R21 Policy Manager activation preflight hardening
- Fresh independent Codex review of exact `e754bdf32052528d3784d0e14c463f3e2e1e2adb` returned BLOCKER=0, IMPORTANT=2, RELEASE_READY=no. Both installer findings were reproduced RED before implementation.
- Public-origin preflight now validates the exact HTTPS-origin contract before release staging or persistent configuration mutation; explicit ports, credentials, paths, query/fragment, non-HTTPS, and malformed origins fail closed before `hub.env` or `current` can change.
- Existing Policy Manager security material is preflight-validated before upgrade activation. Existing owner/CSRF/signing files must be regular non-symlink files with mode 0640; CSRF/signing material must be exactly 32 bytes; owner configuration must parse/canonicalize. On the live root, root ownership and `sentinel-bs-hub` group plus a root-owned non-writable security parent are required. Incompatible material fails before release activation.
- TDD evidence: invalid explicit-port origin and invalid owner mode / CSRF size / signing symlink were all RED on exact R20 head and GREEN after the fix. Installer layout: 36/36 PASS on Python 3.12 and 36/36 on Python 3.13. Full source gate: 452/452 PASS on Python 3.12 and 452/452 on Python 3.13; `pip check` PASS x2; `compileall` PASS x2; `git diff --check` PASS. Production untouched.
- NEXT: commit/push exact feature head, close the two R21 review threads with evidence, refresh Draft PR #1 and request a fresh independent exact-head whole-branch Codex review. Release Gate remains CLOSED until BLOCKER=0, IMPORTANT=0, RELEASE_READY=yes.

### 2026-09-18 — R22 concurrency, reconnect recovery, and identity durability
- Fresh independent whole-branch Codex review of exact `a6112f9754cfa8cb4e0bfed2ec6ec8e950f7f5ba` returned BLOCKER=0, IMPORTANT=3, RELEASE_READY=no. All three findings were reproduced RED before implementation.
- Rollback serialization: Agent rollback now acquires the same trusted `.policy-control.lock` used by root policy writes and holds it across rollback-target config validation, current-runtime path-stability validation, and `_atomic_current()` activation. A concurrent signed apply can no longer invalidate rollback preflight between validation and release-pointer switch.
- Reconnect recovery: unknown-apply reconciliation now retries transient reconnect failures on the same healthy Policy Manager session with bounded delays (0.5s/2s/5s). Retries are generation-bound to the original session handle, stop on stale/replaced sessions, and propagate cancellation.
- Trusted-enrollment durability: `save_identity()` now fsyncs the containing directory after atomic identity replacement/chmod. The pending enrollment receipt is therefore not durably deleted before the identity rename itself is durable, including when identity and trust directories differ.
- TDD/focused evidence: rollback lock 37/37 PASS x2; authenticated/session/policy-control recovery 24/24 PASS x2; identity+agent CLI 14/14 PASS x2. Full source gate on code head `3553d6435fc0f728bc8cbe3085466438ad0a3084`: 455/455 PASS on Python 3.12 and 455/455 PASS on Python 3.13; `pip check` PASS x2; `compileall` PASS x2; `git diff --check` PASS. Production untouched.
- NEXT: checkpoint this HANDOFF, resolve the three R22 Codex threads with evidence, refresh Draft PR #1 to the exact final checkpoint head, rerun exact-head source gates, and request a fresh independent whole-branch Codex review. Release Gate remains CLOSED until that exact head returns BLOCKER=0, IMPORTANT=0, RELEASE_READY=yes.

### 2026-09-18 — R23 live same-session reconciliation after post-apply attestation failure
- Fresh independent whole-branch review of exact `788e0a20cea0ad7ea0c90c492e2c8ada9ad07d61` returned BLOCKER=0, IMPORTANT=3, RELEASE_READY=no. This checkpoint closes the first R23 finding.
- Coordinator now marks only generic unknown outcomes caused by a failed post-apply root attestation as eligible for immediate live reconciliation; deliberate helper `policy_apply_state_unknown` remains bounded/unreconciled and is never retried through this path.
- After the generic unknown is durably persisted, PolicyControlService performs bounded same-session reconciliation attempts (immediate, then 0.5s/2s/5s delays) and retries only transient policy/session/timeout failures. Unexpected programming/storage/audit exceptions are not swallowed.
- TDD evidence: dedicated same-live-session regression was RED before implementation and GREEN after; coordinator tagging regression added. Full source gate: 457/457 PASS on Python 3.12 and 457/457 PASS on Python 3.13; `pip check` PASS x2; `compileall` PASS x2; `git diff --check` PASS. Production untouched.
- NEXT R23 findings remain: atomic owner-ack actor audit and prototype/duplicate-safe service draft serialization. Release Gate remains CLOSED.

### 2026-09-18 — R23 atomic owner acknowledgement audit
- Owner acknowledgement of `applied_after_unknown_awaiting_owner_ack` now preserves the verified panel actor and writes a redacted `policy_acknowledge_reconciled` audit event in the same SQLite transaction as the status transition and transition-history row.
- Audit failure rolls the acknowledgement status and transition history back together, preserving the safety hold. The panel audit operation allowlist/filter exposes the new acknowledgement operation.
- Regression verifies exact acknowledgement actor/evidence and injected audit-write rollback. Full source gate: 459/459 PASS on Python 3.12 and 459/459 PASS on Python 3.13; `pip check` PASS x2; `compileall` PASS x2; `git diff --check` PASS. Production untouched.
- NEXT: R23 prototype/duplicate-safe service draft serialization, then fresh exact-head independent whole-branch review. Release Gate remains CLOSED.

### 2026-09-18 — R23 prototype-safe and duplicate-safe service draft serialization
- Policy Manager service draft serialization no longer uses a normal JavaScript object with assignment. It builds a null-prototype service map, rejects duplicate service names before serialization, and defines each key explicitly so valid prototype-looking names such as `__proto__` remain own enumerable JSON keys instead of mutating/disappearing through the object prototype setter.
- Regression asserts the duplicate guard and prototype-safe construction are present in the shipped panel JS. Full source gate remains 459/459 PASS on Python 3.12 and 459/459 PASS on Python 3.13; `pip check` PASS x2; `compileall` PASS x2; `git diff --check` PASS. Production untouched.
- All three R23 IMPORTANT findings are now implemented; NEXT is exact-head commit/push, thread closure, PR refresh and fresh independent whole-branch review. Release Gate remains CLOSED pending BLOCKER=0 IMPORTANT=0 RELEASE_READY=yes.


### 2026-09-18 — R24 divergent reconciliation conflict safety hold
- Fresh independent whole-branch Codex review of exact `9acecb71eff3b1e052020a3f29d67ef0a829bf3e` returned BLOCKER=0, IMPORTANT=2, RELEASE_READY=no. This checkpoint closes the reconciliation finding.
- An unknown apply whose fresh root attestation matches neither expected nor desired digest now enters active `conflict_after_unknown_awaiting_owner_resolution` instead of terminal `conflict`. The active-host uniqueness gate and panel snapshot remain read-only, so unexplained third-state authority cannot be followed by another mutation.
- The owner-only CSRF/origin-protected reconciliation action explicitly resolves that hold to terminal `conflict`. The resolving actor, divergent observed digest, status transition, and `policy_resolve_reconciled_conflict` audit event commit atomically; audit failure rolls back and preserves the safety hold.
- TDD RED reproduced the premature unlock before implementation. Focused storage/service/panel regressions pass on Python 3.12 and 3.13, including injected audit-write rollback. Full source gate: 465/465 PASS on Python 3.12 and 465/465 PASS on Python 3.13; `pip check` PASS x2; `compileall` PASS x2; `git diff --check` PASS. Production untouched.
- NEXT R24 finding: reject empty-port Policy Manager public origins before activation. Release Gate remains CLOSED.


### 2026-09-18 — R24 empty-port public-origin preflight
- Closed the second R24 IMPORTANT finding from exact `9acecb71eff3b1e052020a3f29d67ef0a829bf3e`: installer Policy Manager public-origin preflight now rejects an authority whose netloc ends in `:`, matching the panel-auth exact-Origin validator and preventing activation with browser-canonicalization mismatch.
- TDD RED reproduced `https://hub.blackserv.eu:` being accepted while explicit `:443` was already rejected. The regression parametrizes both invalid origins and verifies `current` plus `hub.env` remain unchanged.
- Installer layout gate: 38/38 PASS on Python 3.12 and 38/38 on Python 3.13; `pip check` PASS x2. Full source gate: 466/466 PASS on Python 3.12 and 466/466 on Python 3.13; `compileall` PASS x2; `git diff --check` PASS. Production untouched.
- Both R24 IMPORTANT findings are implemented. NEXT: commit/push exact feature head, resolve R24 Codex threads, refresh Draft PR #1, and request a fresh independent exact-head whole-branch review. Release Gate remains CLOSED until BLOCKER=0, IMPORTANT=0, RELEASE_READY=yes.

### R25 independent review fixes — 2026-09-18
- Fixed rollback race: Agent rollback now keeps the shared policy transaction lock through `current` activation and the Agent/privileged service handoff, so a queued policy mutation cannot invalidate rollback validation between pointer switch and runtime takeover.
- Policy editor now fails closed when service-name serialization detects a duplicate: submit is cancelled, duplicate input receives validity feedback, and stale hidden `desired_policy_json` is not sent by HTMX.
- Panel public origin validation now rejects browser-noncanonical host spellings (uppercase host/netloc and raw non-ASCII/IDNA input) consistently in installer and runtime security loading; existing empty-port rejection remains.
- Evidence: focused security/installer/panel bundle 67/67 PASS on Python 3.12 and 3.13; full source 471/471 PASS on both; pip check, compileall, git diff --check PASS. Production untouched.

### 2026-09-18 — R26–R30 exact-head review hardening

- R26 (`18cf993793f099d7790c59b503c0eba9b489bcfd`, `36e15b05522391c6d03fe47c11f24e6e36cdea8d`, plus test-alignment checkpoint `87ae40d7b1ec0d1059bc18c6a9583912c55462de`): normal Agent upgrade now stops any resident old-release `sentinel-bs-privileged.service` after enabling the socket and before restarting the Agent, so the next helper activation executes the new `current` release. Generic live unknown reconciliation also retries bounded transient SQLite/audit persistence errors instead of leaving a healthy-session host indefinitely read-only.
- R27 (`ac319b4`, `6292123f966cf785346cf3326548c888b1a7a81a`): Policy Manager public-origin validation fails closed on browser-noncanonical numeric/percent-encoded IPv4 forms, and service-name custom validity is cleared when the owner corrects the input while duplicate detection still blocks stale hidden draft submission.
- R28 (`b232cda39e59c2e788c85b08ba3fd61b6a299bec`): installer and runtime reject expanded/noncanonical IPv6 public-origin spellings that browsers would compress before sending `Origin`.
- R29 (`0eea81fd422515be978b63ba7d5c49b954eb52e9`): installer and runtime reject remaining reviewed browser-canonicalized origin forms, including hex-numeric IPv4 and raw backslash URL spellings.
- Fresh independent review of exact R29 head returned `BLOCKER=0`, `IMPORTANT=2`, `RELEASE_READY=no`. R30 closes both findings with TDD:
  - `79ce10b12e697c635f24ed1a29cc413c63b9ee16` (`fix(policy): reconcile transport-unknown outcomes`): initial apply waiter `SessionUnavailable`/`TimeoutError` is now tagged for bounded live reconciliation. The service first persists terminal `unknown` plus audit atomically and only then reconciles against the current/replacement healthy Agent session, closing the reconnect-before-timeout race without changing bounded `policy_apply_state_unknown` semantics.
  - `4a25f89283edb64a4a8e7e3ee0bf1ba3f30852c7` (`fix(policy): reject noncanonical origin schemes`): both runtime and installer require the canonical raw lowercase `https://` prefix in addition to parsed HTTPS semantics, so uppercase/mixed-case scheme spellings cannot be persisted and later disagree with browser Origin serialization.
- R30 RED evidence: transport timeout and `SessionUnavailable` both produced `retry_reconciliation=False` before the fix; uppercase `HTTPS://...` was accepted by both runtime and installer validators before the fix. GREEN focused verification on exact code head `4a25f89283edb64a4a8e7e3ee0bf1ba3f30852c7`: policy-apply integration `9/9` PASS on Python 3.12 and 3.13; policy-security + installer `67/67` PASS on both.
- Fresh full FINAL source gate on exact code head `4a25f89283edb64a4a8e7e3ee0bf1ba3f30852c7`: Python 3.12 `493/493` PASS, `pip check` PASS, `compileall` PASS; Python 3.13 `493/493` PASS, `pip check` PASS, `compileall` PASS; `git diff --check` PASS; worktree clean. Only the two known upstream Starlette/httpx + anyio deprecation warnings remain.
- `origin/main` remains exactly `8165195f4e6fe072238a8fb27ff5a328ad2a2650`; production remains untouched. Both R30 review threads are evidence-replied and resolved.
- NEXT: commit this HANDOFF-only checkpoint, fetch/verify/push the exact feature head, rerun the exact-head verification, refresh Draft PR #1, and request a fresh independent whole-branch Codex review. Release Gate remains CLOSED until that exact head explicitly returns `BLOCKER=0`, `IMPORTANT=0`, `RELEASE_READY=yes`.

### 2026-09-18 — R31 IPv4-embedded IPv6 Origin canonicalization

- Fresh independent whole-branch Codex review of exact R30 checkpoint `3dd093d6e8be9eb7f5f30d11ee64c46afaa648d6` returned `BLOCKER=0`, `IMPORTANT=1`, `RELEASE_READY=no`. The remaining finding was browser canonicalization of IPv4-embedded IPv6 Policy Manager origins.
- Root cause was independently reproduced: Python `urlsplit()` and `IPv6Address.compressed` preserve dotted IPv4 embedding such as `::ffff:127.0.0.1`, while browser/WHATWG Origin serialization canonicalizes that address to pure hexadecimal. Exact configured-vs-browser Origin comparison could therefore reject every owner mutation after activation.
- R31 commit `175d83621bab86c470acbdc75d75463d3007dfcc` (`fix(policy): reject embedded IPv4 origins`) makes both installer preflight and runtime Policy Manager origin validation fail closed on IPv6 host spellings that contain dotted IPv4.
- TDD RED was replayed against exact R30 head with only the new tests applied: both runtime and installer accepted `https://[::ffff:127.0.0.1]`. GREEN focused verification on exact R31 head: `24/24` PASS on Python 3.12 and `24/24` on Python 3.13; `pip check` PASS x2; `git diff --check` PASS. The Codex R31 thread is evidence-replied and resolved.
- Fresh full source gate on exact code head `175d83621bab86c470acbdc75d75463d3007dfcc`: Python 3.12 `495/495` PASS + `pip check` PASS + `compileall` PASS; Python 3.13 `495/495` PASS + `pip check` PASS + `compileall` PASS; `git diff --check` PASS; worktree clean. Only the two known upstream Starlette/httpx + anyio deprecation warnings remain.
- `origin/main` remains exactly `8165195f4e6fe072238a8fb27ff5a328ad2a2650`; production remains untouched.
- NEXT: commit this HANDOFF-only checkpoint, fetch/verify/push the exact feature head, rerun exact-head source gates, refresh Draft PR #1, and request a fresh independent whole-branch Codex review. Release Gate remains CLOSED until that exact head explicitly returns `BLOCKER=0`, `IMPORTANT=0`, `RELEASE_READY=yes`.

### 2026-09-18 — R32 ASCII-control Origin canonicalization

- Fresh independent Codex review of R31 code head `175d83621bab86c470acbdc75d75463d3007dfcc` returned `BLOCKER=0`, `IMPORTANT=1`, `RELEASE_READY=no`: embedded TAB/CR/LF in Policy Manager public origins were silently stripped by `urlsplit()` while the raw configured spelling was retained, causing exact browser Origin comparison to fail after activation.
- Root cause was reproduced on both Python 3.12 and 3.13. Runtime and installer each accepted all three embedded control forms before implementation.
- R32 commit `3f65c50d42b1e8d21525e627140f39024b8fdfe8` (`fix(policy): reject control characters in origins`) makes both runtime and installer fail closed on any raw ASCII C0 control or DEL before URL parsing. TDD RED produced 6 failing cases per runtime; GREEN focused policy-security + installer gate is `75/75` PASS on Python 3.12 and `75/75` on Python 3.13.
- Fresh full source gate on exact code head `3f65c50d42b1e8d21525e627140f39024b8fdfe8`: Python 3.12 `501/501` PASS + `pip check` PASS + `compileall` PASS; Python 3.13 `501/501` PASS + `pip check` PASS + `compileall` PASS; `git diff --check` PASS; worktree clean. Only the two known upstream Starlette/httpx + anyio deprecation warnings remain.
- Codex R32 thread `PRRT_kwDOUYQbj86j1rre` is evidence-replied and resolved. `origin/main` remains exactly `8165195f4e6fe072238a8fb27ff5a328ad2a2650`; production remains untouched.
- NEXT: commit this HANDOFF-only checkpoint, fetch/verify/push the exact feature head, rerun exact-head source gates, refresh Draft PR #1, and request a fresh independent whole-branch Codex review. Release Gate remains CLOSED until that exact head explicitly returns `BLOCKER=0`, `IMPORTANT=0`, `RELEASE_READY=yes`.

### 2026-09-18 — R33 live reconciliation after terminal audit recovery

- Fresh Codex finding `PRRT_kwDOUYQbj86j16mf` identified a retained-session deadlock after transient terminal status/audit persistence failure: storage recovered `applying -> unknown`, but the service re-raised without running the existing bounded same-session reconciliation.
- R33 commit `9afdff91ecd539c043d6bffc20eb06a9f574ced2` (`fix(policy): reconcile recovered audit unknowns`) now triggers `_retry_generic_unknown_reconciliation(host_id)` immediately after a successful generic terminal-audit recovery. Durable `uncertainty_reason=policy_apply_state_unknown` remains intentionally unreconciled.
- TDD RED reproduced the missing retry after audit recovery; an additional regression proves bounded replay-ledger uncertainty is not auto-reconciled. Focused R33 gate is `4/4` PASS on Python 3.12 and `4/4` on Python 3.13; policy-control service suite is `25/25` PASS on both.
- Fresh full source gate on exact implementation head `9afdff91ecd539c043d6bffc20eb06a9f574ced2`: Python 3.12 `502/502` PASS + `pip check` PASS + `compileall` PASS; Python 3.13 `502/502` PASS + `pip check` PASS + `compileall` PASS; `git diff --check` PASS; worktree clean. Only the two known upstream Starlette/httpx + anyio deprecation warnings remain.
- The R33 Codex thread is evidence-replied and resolved. `origin/main` remains exactly `8165195f4e6fe072238a8fb27ff5a328ad2a2650`; production remains untouched.
- NEXT: commit this HANDOFF-only checkpoint, fetch/verify/push exact feature head, rerun exact-head source gates, refresh Draft PR #1, and request a fresh independent whole-branch Codex review. Release Gate remains CLOSED until that exact head explicitly returns `BLOCKER=0`, `IMPORTANT=0`, `RELEASE_READY=yes`.


### 2026-09-18 — Release Gate RC checkpoint after R33

- Owner override removed exhausted Codex quota as a release blocker; independent CTO whole-branch review plus exact-head verification is now authoritative for this gate.
- Exact release-candidate head: `c0df6587856dfe861bc1744f7edfcac96ef39160` on `feature/m5b-policy-manager`; `origin/main` remains `8165195f4e6fe072238a8fb27ff5a328ad2a2650`; production untouched.
- Release artifact fix `c0df658` strips mutable `runtime/**/__pycache__`, `*.pyc`, and `*.pyo` before manifest creation while preserving strict manifest verification. Deterministic A/B rebuild is byte-identical; extracted manifest has 4,774 entries and zero bundled runtime bytecode.
- Config-preserving packaged upgrade from verified release `63fae919b13f176d9dcf7edd5d0d856a8d0669e0` to `c0df658...` PASS; exact config bytes preserved; verified rollback to old target PASS. Packaged Hub smoke PASS with `/healthz`, panel CSP/no-store, Policy Manager default OFF, packaged CLIs, exact 10 public MCP tools, clean Hub log, and post-runtime manifest verification under the documented `-B`/`PYTHONDONTWRITEBYTECODE=1` contract.
- Fresh static/security exact-head gate: full source suite 503/503 PASS on Python 3.12.14 and 503/503 PASS on Python 3.13.5; `pip check` PASS x2; `compileall` PASS x2; `git diff --check` PASS. Focused owner/origin/CSRF/panel/MCP/crypto/trust suite 86/86 PASS x2. No production TODO/FIXME/PLACEHOLDER markers; no external CDN assets; AST confirms exactly 10 public MCP tools and no policy mutation MCP tool.
- Release artifact invariants and static/security Release Gate tasks are closed. NEXT: commit/push this HANDOFF RC checkpoint, refresh Draft PR #1 metadata to exact head, then execute Controlled Rollout starting with private-first preflight/backups/verified rollback target. No production mutation until that preflight is GREEN.

### 2026-09-18 — Chat-limit continuity / Controlled Rollout resume

- Release Gate jest kompletnie GREEN. Exact release implementation/artifact head `c0df6587856dfe861bc1744f7edfcac96ef39160`; docs RC checkpoint `90b6f70c9a85733979a581fc540f43fa329bab61`; `origin/main` nadal `8165195f4e6fe072238a8fb27ff5a328ad2a2650`.
- Fresh RC evidence: source 503/503 PASS na Python 3.12 i 503/503 PASS na 3.13; deterministic archive A/B SHA-256 `2cc35cc015de37d762d01b0b16db5b97c93e6d48c5343c164a47c2565a473190`; manifest SHA-256 `71a34ae546ab806920f55d3f98dfd3d29ec6a399843344ffa4f2a80cf53b3305`; 4,774 entries; bundled runtime bytecode=0; strict verify + offline Hub smoke + exact 10 MCP + config-preserving temp upgrade/rollback PASS.
- Controlled Rollout rozpoczęty taskiem Asana `1218541907992144` (`Private-first preflight + backups + rollback target`). Read-only CT103 preflight: current production release `6926930081a2e57bef049aad4746801ee6500529`, Hub health PASS protocol v1, Agent+privileged helper active, current release verify PASS z installed `venv` extras. Alternate release `f083c04fbbfac4360c6689b117dd3430decc1e88` **nie jest rollback-safe**: strict manifest verify FAIL przez zmieniony `runtime/.../__pycache__/__future__.cpython-312.pyc`. Z tego powodu nie wykonano żadnego switch/deploy.
- NEXT fail-closed: fresh re-read Asana/Git/PR/automations, dokończyć read-only fleet/pilot preflight, wykonać config/trust/current backups bez ujawniania sekretów i ustanowić verified live rollback target. Dopiero potem Hub/shared deploy z Policy Manager mutations OFF, następnie pilot trust + attestation-only, dopiero potem reversible mutation + rollback drill.
- Owner override: exhausted GitHub Codex quota nie jest blockerem; własny whole-branch CTO review + fresh gates są autorytatywne. Nie spamować `@codex review`.
- Cztery Sentinel_BS CTO/watchdog automations pozostają enabled (:00/:15/:30/:45) aż do completion lub jawnego `wyłącz CTO Loop`; przed mutacją sprawdzać concurrent activity.
- Pełny start packet dla nowego czatu: `docs/SENTINEL_BS_START_DLA_NOWEGO_CHATU_2026-09-18.md`. Zawiera Asana IDs, tool workflow, exact evidence, security invariants, czego nie zrobiono i jednoznaczny resume point. Nie zawiera plaintext secrets/tokens/private keys.

### 2026-09-18 — Controlled Rollout owner-auth gate after pilot attestation

- Controlled Rollout preflight is GREEN and Asana task `1218541907992144` is complete. Verified CT103 rollback target: `6c91237ef59b2f8e8c4e47f474788833e0572f4c`, strict current-verifier PASS `5405/5405`; CT103 and os1 preflight backups are verified `0600` archives. No blind retries remain.
- Hub/shared support task `1218542038973780` is GREEN live on exact `c0df6587856dfe861bc1744f7edfcac96ef39160` with `SENTINEL_BS_POLICY_MANAGER_MODE=off`; Hub active, 4/4 hosts online, private MCP exact 10/10, live manifest PASS `4774/4774`, rollback verifier PASS.
- Pilot trust/attestation task `1218542197518161` is GREEN on os1/VM100: exact `c0df658...`, config+identity preserved, root trust binding established, fresh signed state attestation PASS, same host_id online, no policy mutation performed. Attested canonical config digest: `070d211d2eb86cd02b6eaeccbf5f0b758bca716d1edda0c110bbb9409a11e56d`.
- CURRENT is Asana `1218541828318140` (`Pilot reversible restrictive mutation + rollback drill`). Harmless candidate is fixed read-only as `max_timeout_seconds 120 -> 119`; desired canonical digest `0575bf82b7b0660c1f2f3e3c15fe5c3dc293b0a8b7fab787291de7c914f5e464`. No write has been performed.
- REAL SECURITY GATE: live Hub intentionally remains Policy Manager `off`; panel auth is `cloudflare-access`, but public origin is empty and owner-subject + CSRF security files do not yet exist. Repo/live inspection confirms there is no policy-mutation MCP tool, no private mutation API/CLI, and no localhost/auth-off owner bypass. The supported mutation path requires verified Cloudflare Access owner `sub`, exact Origin and CSRF. Current toolchain has no authenticated Cloudflare browser/API integration, so CTO must not fabricate identity, sniff JWT/cookie, inject into process, expose a debug endpoint or directly write policy config to bypass the reviewed boundary.
- Minimal owner unblock: while already authenticated to `hub.blackserv.eu`, open `/cdn-cgi/access/get-identity` and provide only `user_uuid` (Cloudflare Access user ID; maps to JWT `sub`). Never copy `CF_Authorization`, JWT, cookie or token into chat. After exact `user_uuid` is available, bootstrap owner allowlist/CSRF via the reviewed installer, enable Policy Manager, perform the prepared restrictive apply through the supported owner-authenticated path, verify matching root attestation/no reconnect/10 MCP tools, restore exact backed-up policy and attest again. Only then continue fleet rollout + owner UI enable + main publication.

### 2026-09-18 — Rollout compatibility fix / RC `5d8fa0d`

- During owner-gated rollout preparation, a real rollback compatibility defect was found before further live mutation: historical schema-v1 release `6926930081a2e57bef049aad4746801ee6500529` legitimately tracks files/symlinks only, while later schema-v1 manifests also track directories. The newer verifier therefore rejected the old verified rollback target as `unlisted release file: runtime` despite the release passing its own verifier.
- Bounded TDD fix committed/pushed as exact release implementation head `5d8fa0dba17c12f7bf279e63c8e5397f7e036c98` (`fix(release): accept legacy v1 manifests`). New strict manifests are unchanged: if any directory entry exists, every directory remains tracked and unlisted directories fail. Legacy-v1 manifests with zero directory entries compare all files/symlinks exactly while ignoring only directory entries. Rogue files/symlinks and hash/mode/target tamper still fail. Builder continues to emit strict directory-tracking manifests only.
- RED reproduced the exact legacy failure. GREEN evidence: release-bundle 18/18 PASS; focused release+installer 73/73 PASS; full Python 3.12 504/504 PASS + pip check/compileall/diff-check PASS; full Python 3.13 504/504 PASS + pip check/compileall PASS. Exact-diff self-review: BLOCKER=0, IMPORTANT=0.
- Fresh live read-only preflight with the fixed verifier accepts exact legacy `692693...` (`5132` manifest entries); legacy target config validation PASS and current c0df file-path rollback widening guard PASS. Experimental stripped `692693` compatibility artifacts are NOT rollout inputs: stripping historical runtime bytecode removed modules needed by that old portable runtime. Use the exact historical verified release/venv plus backward-compatible verifier instead.
- Fresh deterministic RC A/B from exact implementation head `5d8fa0d...`: archive SHA-256 `6a328f77218a5b9928fb80b0d7af56eff2617f1bbcc2b823b011c789f0906d9e`; manifest SHA-256 `0db7311f8692e1eff67d8d867c31f67471893e6860d2251fedaf2b0bb3c32f99`; A/B byte-identical; 4,774 manifest entries; bundled runtime bytecode=0; both strict verify PASS.
- Packaged fresh Hub install/startup smoke for `5d8fa0d...` PASS: installed manifest + `venv/`, exact MCP 10/10, `/healthz` 200, read-only panel 200 with CSP/no-store, Policy Manager default OFF, post-runtime manifest verify PASS.
- CURRENT rollout task remains Asana `1218541828318140` (pilot reversible restrictive mutation + rollback drill). Pilot candidate remains `max_timeout_seconds 120 -> 119` with expected digest `070d211d2eb86cd02b6eaeccbf5f0b758bca716d1edda0c110bbb9409a11e56d` and desired digest `0575bf82b7b0660c1f2f3e3c15fe5c3dc293b0a8b7fab787291de7c914f5e464`. Owner Cloudflare Access `user_uuid/sub` remains the only authorization gate for live browser mutation; no JWT/cookie/token is required or permitted in chat.
- NEXT: controlled redeploy Hub/shared to exact RC `5d8fa0d...` with Policy Manager still OFF, verify live health/hosts/MCP/panel/manifest, then upgrade os1 pilot to the same RC with config/trust/identity preservation and fresh attestation-only acceptance. Do not enable browser mutation or execute 120->119 until the real owner `user_uuid/sub` is available.

### 2026-09-18 — Live RC re-acceptance / registry diagnostic side-effect

- Live Hub CT103 was upgraded from `c0df6587856dfe861bc1744f7edfcac96ef39160` to exact release implementation `5d8fa0dba17c12f7bf279e63c8e5397f7e036c98` using deterministic archive SHA-256 `6a328f77218a5b9928fb80b0d7af56eff2617f1bbcc2b823b011c789f0906d9e`. Predeploy backup: `/var/backups/sentinel-bs-5d8fa0d-predeploy-20260918T225112Z`. Acceptance: Hub active, `NRestarts=0`, `/healthz` 200, Policy Manager still OFF, live manifest PASS 4,774 entries, recent error scan 0.
- os1 pilot was upgraded from `c0df658...` to exact `5d8fa0d...`; preupgrade backup: `/var/backups/sentinel-bs-5d8fa0d-preupgrade-20260918T225353Z`. Entire `/etc/sentinel-bs` remained byte-identical, Agent + privileged socket active, `NRestarts=0`, `max_timeout_seconds` remains 120, current manifest PASS 4,774 and prepared rollback `692693...` PASS 5,404.
- Fresh privileged Unix-socket root attestation after os1 upgrade PASS: signature, host, challenge, nonce and key ID verified; attestation key remains `ed25519-sha256:5314bbd869cccccfaf746978c67794798688d333b5c1e5586e617eb06860f53c`; authority key remains `ed25519-sha256:e55b08a5557bbfe76fd113cc7d0ba8d495c7ad1740cd2e85665c6ab20be713c8`; canonical config digest remains `070d211d2eb86cd02b6eaeccbf5f0b758bca716d1edda0c110bbb9409a11e56d`.
- A transient 1/4-online anomaly was root-caused as a diagnostic side-effect, not a WebSocket/protocol failure. Three hosts still had ESTABLISHED TCP/WebSocket sessions and `last_seen_at` heartbeats advancing every second, but persisted status was OFFLINE. Cause: an acceptance probe constructed a secondary `HostRegistry/create_app` against the live Hub DB; `HostRegistry.__init__` intentionally resets persisted ONLINE/RECONNECTING states to OFFLINE for startup recovery, while heartbeat only updates `last_seen_at`. Recovery changed only those three statuses back to ONLINE via `SQLiteStorage.set_host_status()` after requiring heartbeat age <5 s. No Hub/Agent restart was used. Fresh `/api/hosts` is 4/4 ONLINE and live `/mcp` transport exposes exact 10/10 tools.
- Operational invariant: never instantiate a secondary app/HostRegistry against `/var/lib/sentinel-bs/hub.db` for diagnostics. Use the running API/MCP transport or a copied SQLite DB.
- CURRENT remains Asana `1218541828318140`: pilot reversible restrictive mutation + rollback drill. No policy mutation has occurred. The sole remaining live gate is the verified Cloudflare Access owner `user_uuid/sub`; Policy Manager remains OFF and auth/Origin/CSRF must not be bypassed.

### 2026-09-18 — Proxmox OOM remediation during rollout hold

- At `23:08:25 UTC` Proxmox hit a global OOM and the kernel killed VM101/os2 KVM (`task_memcg=/qemu.slice/101.scope`, anon RSS ~10.6 GiB). This reproduced the previously documented oversubscription risk: ~31 GiB physical RAM vs VM maxima 8+16+8 GiB plus CT103/host, while both 1 GiB host swap devices were fully used and none of the VMs had a configured balloon minimum.
- Root-cause investigation confirmed this was infrastructure pressure, not Sentinel_BS: VM101 was stopped; VM100/VM102 remained running; prior guest checks showed ~7.1 GiB / ~6.4 GiB available respectively and `virtio_balloon` loaded. After VM101 restart it used <1 GiB with ~14 GiB available and also had `virtio_balloon` loaded.
- Backed up all VM configs before mutation to `/var/backups/proxmox-balloon-20260918T231143Z`. Persistent balloon minima now: VM100 `4096 MiB` (max 8192), VM101 `8192 MiB` (max 16384), VM102 `4096 MiB` (max 8192). Local `pvestatd` source verifies default auto-balloon target is 80% host RAM usage, with runtime reclaim toward configured minima.
- VM101 restarted successfully. Host swap was then cleared sequentially with `MemAvailable` guards and re-enabled; final swap is `0/2 GiB`, host `MemAvailable` ~6.5 GiB. Fresh verification after remediation: VM100/101/102 all running; no new OOM entries; os2 Sentinel_BS Agent active; os2 Nginx active; Hub exact `5d8fa0d...` active with `NRestarts=0`, health true, fleet 4/4 ONLINE, Policy Manager OFF; os1 remains exact `5d8fa0d...` with `max_timeout_seconds: 120`.
- No policy mutation occurred during the incident/remediation. Controlled Rollout remains blocked only on the verified Cloudflare Access owner `user_uuid/sub` for the supported owner-authenticated `120 -> 119 -> 120` drill.

### 2026-09-18 — Remaining-fleet preflight/backups while owner gate remains closed

- Fresh live gate remained unchanged: Hub exact `5d8fa0dba17c12f7bf279e63c8e5397f7e036c98`, Policy Manager OFF, `/healthz` true, fleet 4/4 ONLINE, os1 exact `5d8fa0d...` with `max_timeout_seconds: 120`; `panel-owner-subjects.json` and `panel-csrf.secret` still absent and no SentinelX integrations are configured.
- Step 8 was re-read from the canonical plan: remaining current hosts must migrate **one at a time** with attestation-only acceptance first; browser mutations stay disabled until every trust binding and Hub owner setting is verified.
- Remaining hosts Proxmox, os2/VM101 and Franek/VM102 are all on exact legacy release `6926930081a2e57bef049aad4746801ee6500529`, Agent active and `NRestarts=0`. Each live legacy release passes its own `manifest.json` verifier when using only the installer-allowed runtime extra prefix `venv/`. Proxmox legacy manifest has 5,132 entries and zero directory entries, matching the backward-compatibility case fixed by release implementation `5d8fa0d...`.
- None of the three remaining hosts has `policy-authority.pub` or `attestation.key`, confirming that fleet rollout is a real trust migration, not only an Agent package upgrade.
- Pre-migration backups created locally on each host at `/var/backups/sentinel-bs-m5b1-fleet-preflight-20260918T232244Z/`, metadata + `/etc/sentinel-bs` archive mode `0600`. Archive SHA-256: Proxmox `dc0fb7a2aa5210fdf89aa0b7a1b1141a241dcab440e218b080432ca868a1b8a4`; os2 `d3077baf4cada9cd3e402dfe795d6812a40f17558c0e6db5ad7a98904acfbd50`; Franek `c4ad9ea3a368610335c67e390c63c9d01586a0d769533bb06a116cb73683bbe6`. Metadata records current release, service state/restarts, config+identity hashes and trust-file absence without exposing file contents.
- Operational verifier invariant: always use `PYTHONDONTWRITEBYTECODE=1` / `python -B` when importing a verifier from an immutable legacy release. A first Proxmox preflight import generated one fresh `__pycache__/sentinel_bs_release.cpython-313.pyc`; the legacy verifier detected it as unlisted, the timestamp proved it was our diagnostic side-effect, it was removed immediately, the empty `__pycache__` directory removed, and legacy verification then passed without recreating bytecode.
- No remaining-host Agent upgrade, trust migration, PM enable or policy mutation was performed. CURRENT remains pilot task `1218541828318140`; owner Cloudflare Access `user_uuid/sub` is still the sole live authorization gate for the supported `120 -> 119 -> 120` drill.

### 2026-09-18 — RC pre-staged on remaining fleet

- Fresh guard before staging: Hub exact `5d8fa0dba17c12f7bf279e63c8e5397f7e036c98`, Policy Manager OFF, owner/CSRF files still absent, fleet 4/4 ONLINE, os1 exact `5d8fa0d...` with `max_timeout_seconds: 120`; no Cloudflare integration exists.
- Deterministic RC archive `sentinel-bs-5d8fa0dba17c-linux-x86_64.tar.gz` was copied only to `/var/tmp` on Proxmox, os2/VM101 and Franek/VM102, mode `0600`. Source and all staged copies match SHA-256 `6a328f77218a5b9928fb80b0d7af56eff2617f1bbcc2b823b011c789f0906d9e`.
- VM101/VM102 transfer used a temporary Proxmox HTTP staging listener; it was terminated immediately after transfer and staging log cleanup verified. No archive extraction, installer execution, Agent restart, trust migration, PM enable or policy mutation occurred.
- Host memory remained under auto-balloon management with no new OOM entries; swap remains unused. Do not expand infrastructure changes while owner-auth gate is closed.
- CURRENT remains pilot task `1218541828318140`; the sole authorization gate remains the verified Cloudflare Access owner `user_uuid/sub` required for the supported `120 -> 119 -> 120` drill.

### 2026-09-19 — Owner-step exact UI + current-RC enable rehearsal

- Current code path was re-read to remove all ambiguity from the owner step. Exact browser flow for the pilot is: Host -> Policy -> Limits -> change `Max timeout (s)` -> `Review changes` -> `Apply policy`. Mutation routes `/policy/{host_id}/review`, `/apply`, `/ack` are registered only when Policy Manager mode is enabled and enforce verified owner subject + exact Origin + CSRF.
- Real os1 config was parsed read-only through the exact `5d8fa0d...` models. Candidate `max_timeout_seconds 120 -> 119` classifies exactly `no_expansion`, yields exactly one semantic diff, base digest `070d211d2eb86cd02b6eaeccbf5f0b758bca716d1edda0c110bbb9409a11e56d`, desired digest `0575bf82b7b0660c1f2f3e3c15fe5c3dc293b0a8b7fab787291de7c914f5e464`. Therefore the pilot uses the normal Review -> Apply path and does not require the extra expansion/high-risk confirmation dialog.
- A fresh offline Policy Manager enable rehearsal was run from the **clean deterministic RC archive** SHA-256 `6a328f77218a5b9928fb80b0d7af56eff2617f1bbcc2b823b011c789f0906d9e`, using current live Hub transport/auth parameters but a deliberate non-live placeholder owner UUID. PASS: generated `hub.env` mode 0640, owner allowlist 0640, CSRF secret 0640/32 bytes, signing seed 0640/32 bytes, Policy Manager enabled, public origin exact `https://hub.blackserv.eu`. Rehearsal used only a temporary root and all temporary material on CT103 was removed.
- An earlier rehearsal attempt correctly failed when pointed at the installed live release tree because its runtime `venv/` means it is no longer a clean release source. This is expected verifier behavior; use only the clean deterministic archive/extracted artifact as installer `--source` for future rehearsal/deploy operations.
- Fresh post-rehearsal live verification: CT103 remains exact `5d8fa0d...`, Policy Manager OFF, owner allowlist/CSRF absent, Hub active `NRestarts=0`, health true, fleet 4/4 ONLINE. No live policy/security mutation occurred.
- REAL_BLOCKER remains the verified Cloudflare Access owner `user_uuid/sub`; after it is supplied, preserve all existing `hub.env` transport/auth values 1:1 while adding exact owner allowlist, CSRF, public origin and enabling Policy Manager, then execute the prepared `120 -> 119 -> 120` drill through the authenticated owner UI.

### 2026-09-19 — Pilot restore path preflighted

- Fresh live guard before preparation remained exact: CT103 Hub `5d8fa0dba17c12f7bf279e63c8e5397f7e036c98`, Policy Manager OFF, owner allowlist/CSRF absent, Hub active `NRestarts=0`, health true, fleet 4/4 ONLINE; os1 exact same release with `max_timeout_seconds: 120`, Agent and privileged helper socket active; Git clean and feature branch synchronized at docs HEAD `0ee76619746e7fb235d8ee587e601837f52ac326`.
- The **restore** half of the pilot was classified on the exact real os1 configuration model by constructing the hypothetical post-apply base `119` and desired restore `120`. Result: risk `expands_access`, exactly one semantic diff in `limits` for `max_timeout_seconds 119 -> 120`; base119 digest `0575bf82b7b0660c1f2f3e3c15fe5c3dc293b0a8b7fab787291de7c914f5e464`; restored120 digest `070d211d2eb86cd02b6eaeccbf5f0b758bca716d1edda0c110bbb9409a11e56d`.
- Therefore exact restore browser flow is: Host -> Policy -> Limits -> set Max timeout to 120 -> Review changes -> `Permission expansion` dialog -> `Apply policy`. Unlike restrictive 120 -> 119, restore requires the expansion confirmation step.
- Expansion confirmation is authority-signed and bound to review_id, host_id, owner subject, expected/base config digest, desired config digest and risk class, with a 300-second expiry. Apply performs fresh attestation before mutation; if the current digest no longer matches the review base, the operation returns `conflict` before policy write. A stale review therefore cannot silently restore against an unexpected state.
- Fresh targeted regression gate for this path: **5/5 PASS** on Python 3.13 covering limit-increase classification, owner+Origin+CSRF enforcement, expansion confirmation rendering, stale/apply conflict with no false `Applied`, and immutable stale-review ledger.
- No live PM enable or policy mutation occurred. REAL_BLOCKER remains exact verified Cloudflare Access owner `user_uuid/sub`; once available, perform supported apply `120 -> 119`, verify matching root attestation, then supported restore `119 -> 120` with expansion confirmation and verify attestation back to digest `070d211d...`.

### 2026-09-19 — VM101 concurrency incident + automation hardening

- During the owner-gated wait, a second Sentinel_BS continuity run overlapped with the interactive CTO. Timeline evidence on Proxmox: Watchdog B started at `23:44:48`; SentinelX-root activity then issued `qmshutdown 101` at `23:45:25`, changed VM101 `memory` from the backed-up 16384 MiB to 8192 MiB at `23:47:44`, and attempted `qmstart 101` at `23:48:06`. That start failed with transient `unknown cgroup mode`. This timing strongly correlates the incident with the overlapping watchdog run; it was not caused by Sentinel_BS policy code.
- Interactive recovery did not blind-retry. The previous VM config backup `/var/backups/proxmox-balloon-20260918T231143Z/101.conf` proves intended VM101 max memory was 16384 MiB. Current config was restored to `memory: 16384` with `balloon: 8192`. Before restart, cgroup2 was freshly verified healthy. A concurrent start raced with the recovery attempt; state was re-read before further action instead of retrying.
- Fresh recovery state: VM101/os2 running, runtime maxmem 16 GiB with balloon minimum 8 GiB, os2 Sentinel_BS Agent active `NRestarts=0`, Nginx active, WebSocket ESTABLISHED, Hub fleet 4/4 ONLINE, host swap 0/2 GiB, no new OOM observed.
- Automation governance was hardened. Enabled Sentinel_BS CTO Loop A, Watchdog A and CTO Loop B now have an explicit critical rule: while canonical CURRENT is blocked on verified Cloudflare Access owner `user_uuid/sub`, they may perform **READ-ONLY verification only** and must not mutate PM/trust/policy/Hub security files/PVE/VM power or memory/network/services/releases. Disabled Watchdog B was updated to the same rule as a future-safety measure and remains disabled.
- Canonical owner-only blocker is unchanged. Until the exact verified Cloudflare Access owner `user_uuid/sub` is supplied, no live Policy Manager enable, trust rollout, policy drill or infrastructure optimization should occur from automated continuity loops.

### 2026-09-19 — M6 CUTOVER_READY: Sentinel_BS direct ChatGPT control plane

- New primary M6 objective was to make Sentinel_BS the normal ChatGPT server-control plane and remove SentinelX from the daily path. Previous Policy Manager browser mutation/rollback milestone remains owner-deferred and is not treated as a technical PASS.
- Final M6 implementation source is `54f6ae02860a1bc6170fb9b37da2ca5f6de4105c` on `feature/m5b-policy-manager`. Final source gate immediately before release: Python 3.12 `551/551` PASS, Python 3.13 `551/551` PASS, `pip check` PASS x2, `compileall` PASS x2, `git diff --check` PASS. Public MCP remains exactly 10 tools: `audit_recent`, `host_capabilities`, `host_edit`, `host_exec`, `host_git`, `host_read`, `host_script_run`, `host_service`, `hosts_list`, `job_get`.
- M6 delivered: standards-compatible OAuth resource boundary and metadata/challenge path; read/write scopes; bounded actor/session attribution; durable mutation idempotency; root-only local break-glass with no arbitrary shell/network listener; deterministic direct-MCP acceptance harness; production parity profiles; root-helper-backed `host_edit` preserving ownership; exact authorized Git repositories passed via per-invocation `git -c safe.directory=<canonical_repo>` without global Git config or wildcard trust.
- Final deterministic release A/B from exact source `54f6ae0...` is byte-identical. Archive SHA-256 `a231f866fe722eea9d5d2a00343701a7830de73f0588396f022d28bb4b1a2d28`; manifest SHA-256 `5bc10488cd4f907e212c6df18fdda288020f714947a4bee49ce1dbadcc1bd0fe`; 4,775 manifest entries; bundled runtime bytecode=0.
- Live rollout complete: CT103 Hub + Proxmox + os1 + os2 + Franek are all on exact `54f6ae0...`. Fresh fleet state is 4/4 ONLINE. Agent + privileged socket active on all four hosts, Agent `NRestarts=0` on each verified host; Hub active with `NRestarts=0`.
- Hub pre-upgrade backup: `/var/backups/sentinel-bs-m6-hub-pre-54f6-20260919T152100Z`; SQLite was copied with Python `sqlite3.Connection.backup()` and `/etc/sentinel-bs` was backed up before the switch. Existing Hub transport/auth values were preserved internally 1:1; no auth secret values were emitted.
- Final live daily matrix was executed through the updated CT103 Sentinel_BS MCP request path (SentinelX only launched the harness and did not carry MCP requests): exact 10 tools PASS, 4/4 hosts PASS, `host_capabilities`, `host_read`, `host_exec`, `host_script_run`, `host_edit` with readback, `host_service`, real `host_git` against the Franek repo, `job_get`, and `audit_recent` all PASS.
- Break-glass verification is PASS on all four agents and Hub. Break-glass remains root-only; non-root invocation correctly fails. Hub post-matrix release verification PASS.
- Operational invariant: when running ad-hoc Python directly from an installed immutable release runtime/venv, always use `PYTHONDONTWRITEBYTECODE=1` and/or `python -B`. A first final harness invocation created Python `__pycache__/*.pyc` under the Hub portable runtime and made strict release verification fail; only those generated bytecode/cache artifacts were removed, verify-release returned PASS, the final matrix was rerun with `-B`, and post-matrix runtime bytecode remained 0.
- Infrastructure housekeeping: old generated build/verify/offline directories were removed from `/opt/bs-sandbox` after root filesystem reached 100%; repository, persistent artifacts, final `54f6ae0...` release A, and required historical reference were retained. Root filesystem recovered to ~5.5 GiB free before final acceptance.
- SERVER_READY and CUTOVER_READY are GREEN. Do **not** remove SentinelX yet solely because server-side M6 is complete: final `CHATGPT_NATIVE_READY`/SentinelX-off acceptance still depends on a ChatGPT surface/account entitlement that can attach a custom MCP with the required write actions. Current account is Plus; at this checkpoint that product entitlement remains the external cutover gate. No auth weakening or private bypass is allowed to work around it.
- NEXT: when an eligible native ChatGPT custom-MCP write surface is available, connect fresh ChatGPT directly to `hub.blackserv.eu` using the supported OAuth/Cloudflare path, run the same representative read/write/service/git/job/audit matrix with SentinelX unavailable for the test window, then retire SentinelX and archive its continuity context. Until that final client-side gate, SentinelX is fallback only and must not be considered part of the normal Sentinel_BS request path.

### 2026-09-19 — M6 native ChatGPT product gate reverified

- Official OpenAI documentation was rechecked on 2026-09-19. Full custom MCP support with write/modify actions is available for ChatGPT Business, Enterprise and Edu on web; the minimum eligible tier for this project is therefore Business.
- Plus does not expose the required full custom MCP write surface. Pro can use developer mode only for read/fetch MCP, so Pro is also insufficient for Sentinel_BS daily admin parity.
- Sentinel_BS itself remains CUTOVER_READY. No auth bypass, token bridge, second proxy, or read-only downgrade will be introduced to work around the product entitlement gate.
- Exact native cutover procedure is committed in `docs/superpowers/plans/2026-09-19-m6-native-chatgpt-cutover.md`: connect `https://hub.blackserv.eu/mcp`, scan exact 10 tools, run the daily matrix, stop SentinelX for the acceptance window, repeat the matrix, verify local break-glass, then retire SentinelX only after full PASS.

## M6 Plus/Work cutover path — Operations Console (2026-09-19)

A supported fallback path now exists for ChatGPT Plus without native custom-MCP write entitlement:

`ChatGPT Work / Cloud Browser -> https://hub.blackserv.eu/panel/operations -> Sentinel_BS Hub -> existing MCPToolService/broker -> Agent`

Implementation/deploy checkpoint:
- feature commit `f7428c79f8e404682bc4c0c86b8148b77d228619`
- deterministic A/B release archive SHA256 `5bdf1d92e4fe30c3f9b1276e69c85b59a141cab63141f6986773baf038c59c45`
- CT103 Hub deployed on exact release `f7428c79f8e404682bc4c0c86b8148b77d228619`
- `hub.env` SHA256 unchanged across rollout: `47f11a0ebc68a99df85c6bf0ed7bc93c70b28ba4c5e2e550886ba17e3fd382ca`
- Hub active, `NRestarts=0`, fleet `4/4 ONLINE`
- break-glass `check` and exact `verify-release` PASS
- release runtime bytecode count remains zero
- `/panel/operations` is fail-closed behind Cloudflare Access; unauthenticated public request returns HTTP 403
- Policy Manager remains OFF/read-only and is not required by Operations Console
- panel Operations reuses the same `MCPToolService`, broker, Agent policy and audit path; it does not add a root shell or bypass Agent policy
- mutation requests require authenticated panel subject + HMAC CSRF + explicit `CONFIRM`; audit actor is `panel:<subject>`
- Operations surface covers the existing daily matrix: hosts_list, host_capabilities, host_read, host_exec, host_script_run, host_edit, host_service, host_git, job_get, audit_recent

Final SentinelX retirement criterion may now be satisfied either by native ChatGPT full custom MCP, or by a successful ChatGPT Work Cloud Browser acceptance using this Operations Console with SentinelX unavailable for the test window.


### 2026-09-20 — SESSION HANDOFF: exact a32543a / review pending / os2 OOM hold

- Repo `llipinsk82-rgb/Sentinel_BS`; branch `feature/m5b-policy-manager`; exact implementation/source HEAD at capture `a32543a15960e773c26e9c08808bf923da782f5f` (pushed). A docs-only HANDOFF commit follows; new chat must verify the branch tip before work.
- Latest source gates for `a32543a...`: Python 3.12 `663/663 PASS`; Python 3.13 `663/663 PASS`; pip check x2, forced compileall x2, systemd verify, diff-check PASS.
- Release-builder TDD fix: wheelhouse now uses bundled portable Python 3.12, not host 3.13. Deterministic A/B release PASS: archive SHA-256 `910e1127d088d61ba2c00b474d316aff372597db42e432258c9b208233f8ed87`, size `49440913`, manifest SHA-256 `f6ff932b25b228f0fff8c68f325f8a959c811878494379512d1215f40031cbb7`, 4,775 entries, bytecode 0, 9 cp312 ABI wheels and no cp313 wheels. Strict verify PASS; disposable offline `e151397... -> a32543a... -> e151397...` rollback PASS with hub.env preserved byte-for-byte.
- Fresh exact-head Codex whole-branch review for `a32543a...` was requested but had NOT returned at session end. `RELEASE_READY=NOT_VERIFIED`; silence is not approval.
- Production final guard: CT103 remains exact `e1513975c3657707d6e998835d7eba01b90201a8`; Policy Manager OFF; Hub active/running, NRestarts=0; correct bind `0.0.0.0:8780`; fresh /healthz on 8780 PASS. Rootfs ~7.8 GiB total / ~6.4 GiB used / ~1011 MiB free (87%), inodes 46%. Historical SQLite disk-full errors were around 12:27 UTC; no recent repetition in the final recent-error window.
- Fleet final guard: franek ONLINE, blackserv ONLINE, os1 ONLINE, os2 OFFLINE => 3/4 ONLINE.
- RED FLAG root cause: Proxmox hit global OOM at 2026-09-20 15:02 UTC and kernel killed VM101/os2 KVM (anon RSS ~8.9 GiB). VM101 is stopped; config remains memory=16384 MiB, balloon=8192 MiB, onboot=1. Host final memory snapshot ~31 GiB total, ~14 GiB available; swap ~1.7/2.0 GiB used. VM101 was intentionally NOT restarted in this session.
- os1 final read-only guard: exact e151397..., Agent active, NRestarts=0, privileged socket/service active; canonical config is `/etc/sentinel-bs/config.yaml`, SHA-256 `6da5233201d05a51aba024a71120893ec52739f2c70c87af8df73b1ee588874b`. Do not use stale filename agent.yaml.
- Exact stop point: source/release gates GREEN, production rollout HOLD because exact-a32543a Codex review is pending/NOT_VERIFIED and production fleet is 3/4 after VM101 OOM. Policy Manager remains OFF.
- NOT_VERIFIED/UNKNOWN: exact-a32543a Codex verdict; safe VM101 restart under current memory/swap pressure; persistence/location of temporary A/B build artifacts after cleanup.
- FIRST UNEXECUTED STEP: check PR #1 for a fresh Codex whole-branch review explicitly anchored to `a32543a15960e773c26e9c08808bf923da782f5f` and inspect every inline thread. Do not deploy or restart VM101 before that review is classified and the OOM/fleet RED FLAG is deliberately dispositioned.

- Exact uncommitted status at handoff capture (all are intentionally preserved recovery/backups; tracked files clean):

```text
 M docs/HANDOFF.md
?? .sentinel-edit-backups/
?? agent/sentinel_bs_agent/executor.py.bak.20260919-213951-200116
?? agent/sentinel_bs_agent/executor.py.bak.20260919-214002-774627
?? agent/sentinel_bs_agent/executor.py.bak.20260919-220026-779288
?? agent/sentinel_bs_agent/executor.py.bak.20260919-220036-380174
?? agent/sentinel_bs_agent/executor.py.bak.20260919-220046-653648
?? deploy/systemd/sentinel-bs-privileged.service.bak.20260919-213923-961756
?? deploy/systemd/sentinel-bs-privileged.service.bak.20260919-220057-093583
?? deploy/systemd/sentinel-bs-privileged.service.bak.20260919-220240-176179
?? docs/HANDOFF.md.bak.20260919-185542-908173
?? docs/HANDOFF.md.bak.20260920-44b5694
?? docs/HANDOFF.md.bak.20260920-7e9c569
?? hub/sentinel_bs_hub/mcp_oauth.py.bak.20260920-review4
?? hub/sentinel_bs_hub/mcp_oauth.py.bak.20260920-review5
?? hub/sentinel_bs_hub/mcp_oauth.py.bak.20260920-review6
?? hub/sentinel_bs_hub/panel/policy_backend.py.bak.20260919-185838-336955
?? hub/sentinel_bs_hub/panel/policy_views.py.bak.20260919-185749-860882
?? hub/sentinel_bs_hub/panel/policy_views.py.bak.20260919-185813-530710
?? hub/sentinel_bs_hub/policy_control.py.bak.20260920-review3
?? hub/sentinel_bs_hub/policy_control.py.bak.20260920-review6
?? hub/sentinel_bs_hub/policy_control.py.bak.20260920-review7
?? hub/sentinel_bs_hub/public_auth.py.bak.20260920-141335
?? hub/sentinel_bs_hub/public_auth.py.bak.20260920-oauth-canonical
?? hub/sentinel_bs_hub/public_auth.py.bak.20260920-review3
?? shared/sentinel_bs_shared/policy_crypto.py.bak.20260919-190931-312052
?? tests/test_build_release_source.py.bak.20260920-runtime-wheel
?? tests/test_executor.py.bak.20260919-213738-108929
?? tests/test_executor.py.bak.20260919-215938-213333
?? tests/test_executor.py.bak.20260919-215949-512442
?? tests/test_executor.py.bak.20260919-220552-388541
?? tests/test_executor.py.bak.20260919-220605-859720
?? tests/test_installer_layout.py.bak.20260919-213749-251991
?? tests/test_installer_layout.py.bak.20260919-213905-004025
?? tests/test_installer_layout.py.bak.20260919-220001-196335
?? tests/test_installer_layout.py.bak.20260919-220217-837739
?? tests/test_installer_layout.py.bak.20260920-135419
?? tests/test_installer_layout.py.bak.20260920-141256
?? tests/test_installer_layout.py.bak.20260920-oauth-canonical
?? tests/test_installer_layout.py.bak.20260920-review3
?? tests/test_mcp_oauth.py.bak.20260920-review4-red
?? tests/test_mcp_oauth.py.bak.20260920-review5-red
?? tests/test_mcp_oauth.py.bak.20260920-review6-red
?? tests/test_policy_apply_integration.py.bak.20260920-review3
?? tests/test_policy_apply_integration.py.bak.20260920-review6-red
?? tests/test_policy_apply_root.py.bak.20260919-190806-103538
?? tests/test_policy_control_service.py.bak.20260920-review6-red
?? tests/test_policy_control_service.py.bak.20260920-review7-red
?? tests/test_policy_crypto.py.bak.20260919-190739-504995
?? tests/test_policy_panel_routes.py.bak.20260919-185656-271064
?? tests/test_public_auth.py.bak.20260920-141256
?? tests/test_public_auth.py.bak.20260920-oauth-canonical
?? tests/test_public_auth.py.bak.20260920-review3
?? tools/build_release.py.bak.20260920-runtime-wheel
?? tools/install.py.bak.20260920-135538
?? tools/install.py.bak.20260920-141335
?? tools/install.py.bak.20260920-oauth-canonical
?? tools/install.py.bak.20260920-review3
```
