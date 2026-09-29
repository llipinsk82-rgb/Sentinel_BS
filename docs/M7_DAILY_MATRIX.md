## 2026-09-30 source/release checkpoint — 9040766 self-stop-safe lifecycle handoff ready; live remains a819254

- Exact source candidate: `9040766dd654a4c991f5368e2219c42ad2ce3bcf`. Exact live production remains `a819254cbd6ab8e1b9e5833127a33e790d6ad363` on CT103 Hub + Proxmox + os1 + os2 + Franek; strict-verified rollback remains `c82802ccfefd84acc4d6d4934286895525c2b707`. Policy Manager remains ENABLED; genuine owner-browser pilot+rollback are already PASS and are not to be repeated.
- Current P1 closure: helper self-stop can no longer preempt bootstrap marker durability. Agent restart is accepted first; an existing exact-release `.lifecycle-handoff.pending` marker is validated, unlinked and parent-fsynced; only then is `sentinel-bs-privileged.service` self-stop queued as the final action. The no-marker handoff path still self-stops. Exact thread `PRRT_kwDOUYQbj86nUpGK` is replied-to/resolved.
- Verification: focused helper `5/5 PASS` x2 + runtime `2/2 PASS` x2; affected lifecycle/helper/Agent/installer/break-glass `180/180 PASS` x2; full `1016/1016 PASS` on Python 3.12 + `1016/1016 PASS` on Python 3.13; pip/compileall/systemd/diff hygiene PASS.
- Deterministic A/B RC `/opt/bs-sandbox/sentinel-bs-9040766dd654-linux-x86_64.tar.gz`: SHA-256 `21f9a961e74aa3621a75351af7245725515e4ca62998dfab5df4f535065e7695`; size `49,510,491`; manifest SHA-256 `789e22971dfe812b3868b1c4cd8bdcfd137785f771b6f10288c23e810c0f760a`; 4,775 entries; 1,048 safe symlinks; bytecode 0; mode 0600 root:root. Fresh lifecycle-safe extraction + strict manifest + offline Hub install + installed-manifest + packaged Hub/Agent CLI + PM-default-OFF + post-smoke source/installed manifest + non-venv-bytecode + unchanged archive hash gate PASS.
- `b61dee...` and all earlier RCs are superseded. `538686e...` was staged 5/5 only and never activated; do not deploy any superseded artifact.
- OPEN release gate: exactly one fresh whole-branch review of the final docs/source HEAD. Clean review opens fresh live/current+rollback/concurrency + backup guard -> exact `9040766...` staging -> controlled `os1 -> os2 -> Franek -> Proxmox -> Hub` rollout -> current+rollback break-glass and 4/4 reconnect acceptance. Config migrations remain frozen until binary acceptance; afterward recalculate authoritative per-host diffs/digests and migrate one host at a time only through the genuine owner browser with required high-risk confirmation and fresh attestation.

## 2026-09-29 source/release checkpoint — b61dee first-upgrade handoff ready; live remains a819254

- Exact source candidate: `b61dee8365c2531bbc87d42417bfe6331596a9cb`. Exact live production remains `a819254cbd6ab8e1b9e5833127a33e790d6ad363` on CT103 Hub + Proxmox + os1 + os2 + Franek; strict-verified rollback remains `c82802ccfefd84acc4d6d4934286895525c2b707`. Policy Manager remains ENABLED; genuine owner-browser pilot+rollback are already PASS and are not to be repeated.
- Current release P1 closure: the first upgrade from the already-running `a819254` Agent no longer depends on a new in-memory callback it cannot know about. Candidate install writes a root-controlled exact-release pending handoff marker before cutover; new Agent startup consumes it and requests privileged systemd handoff before identity/WebSocket startup. The helper clears/fsyncs the marker only after Agent restart + old-helper stop were accepted, and an uncleared marker makes startup fail closed for retry. GitHub discussions `4138660853` and `4138660865` are replied-to with `b61dee...` evidence.
- Verification: final bootstrap/post-reconcile `6/6 PASS` x2; affected Agent/runtime/helper/lifecycle/installer/break-glass `188/188 PASS` x2; full `1015/1015 PASS` on Python 3.12 + `1015/1015 PASS` on Python 3.13; pip/compileall/systemd/diff hygiene PASS.
- Deterministic canonical RC `/opt/bs-sandbox/sentinel-bs-b61dee8365c2-linux-x86_64.tar.gz`: SHA-256 `009012ad5aaefe946877ee3b954fc644c6597f46fc713a9ecfe45fda75bb1f6e`; size `49,510,290`; manifest SHA-256 `a542d19c7b88532ef190f5e59bc2f2012ec5f8ff872f834db6d784fa04b40f82`; 4,775 entries; 1,048 safe symlinks; bytecode 0; archive mode 0600 root:root. Fresh lifecycle-safe extraction + strict manifest + offline Hub install + installed-manifest + packaged Hub/Agent CLI + PM-default-OFF + post-smoke manifest/non-venv-bytecode + unchanged archive hash gate PASS. Independent clean-clone build B is byte-identical to canonical.
- `ff71103...` and all earlier RCs are superseded. `538686e...` was staged 5/5 only and never activated; do not deploy any superseded artifact.
- Fresh live guard: CT103 `/healthz=200`, 4/4 Agents online, nonfinal jobs 0, Hub and Proxmox Agent active; live release remains unchanged. OPEN release gate: exactly one fresh whole-branch review of the final docs/source HEAD. Clean review opens fresh backup/current+rollback guard -> exact `b61dee...` staging -> controlled `os1 -> os2 -> Franek -> Proxmox -> Hub` rollout -> current+rollback break-glass and 4/4 reconnect acceptance. Config migrations remain frozen until binary acceptance; afterward recalculate authoritative per-host diffs/digests and migrate one host at a time only through genuine owner browser with required high-risk confirmation and fresh attestation.

## 2026-09-29 source/release checkpoint — ff71103 lifecycle systemd handoff ready; live remains a819254

- Exact source candidate: `ff71103ff7c991729ef812cea750a5e330a5f523`. Exact live production remains `a819254cbd6ab8e1b9e5833127a33e790d6ad363` on CT103 Hub + Proxmox + os1 + os2 + Franek; strict-verified rollback remains `c82802ccfefd84acc4d6d4934286895525c2b707`. Policy Manager remains ENABLED; genuine owner-browser pilot+rollback are already PASS and are not to be repeated.
- Current P1 closure: lifecycle cutover now has an internal capability-gated exact-SHA systemd handoff after Hub `JOB_RESULT`: daemon-reload + socket/Agent enable happen before the response; Agent restart and old helper stop are queued only after response drain. This ensures the accepted binary release is actually running under the new loaded unit definitions. Exact Codex thread is replied-to/resolved; no public MCP/tool surface was added.
- Verification: focused `3/3 PASS` x2; affected runtime/helper/lifecycle/installer/break-glass `173/173 PASS` x2; full `1009/1009 PASS` on Python 3.12 + `1009/1009 PASS` on Python 3.13; pip/compileall/systemd/diff hygiene PASS.
- Deterministic A/B RC `/opt/bs-sandbox/sentinel-bs-ff71103ff7c9-linux-x86_64.tar.gz`: SHA-256 `b2cfda15fd0bbeb476673a7ccecfdc2f25ebf2ca9f7599f7261b9738fbdb7240`; size `49,509,060`; manifest SHA-256 `55f9f166537e0b5017e287f5ac281c8b69e6fb1f94c7a4ee3f5718326773a1c5`; 4,775 entries; 1,048 safe symlinks; bytecode 0; lifecycle safe extraction + strict manifest + offline Hub install + installed-manifest + packaged Hub/Agent CLI + PM-default-OFF + post-smoke manifest/non-venv-bytecode + unchanged archive hash gate PASS.
- `1797044...` and all earlier RCs are superseded. `538686e...` was staged 5/5 only and never activated; do not deploy it. Production was not mutated by this source/release slice.
- OPEN release gate: exactly one fresh independent whole-branch review of the final docs/source HEAD. Clean review opens fresh live/current+rollback/concurrency + backup guard -> exact `ff71103...` staging -> controlled binary rollout -> current+rollback break-glass and 4/4 reconnect acceptance. Config migrations remain frozen until binary acceptance; afterward recalculate authoritative per-host diffs/digests and migrate one host at a time only through the genuine owner browser with required high-risk confirmation and fresh attestation.

## 2026-09-29 source/release checkpoint — 1797044 lifecycle unit transaction hardening ready; live remains a819254

- Exact source candidate: `17970443b45a6767701ba4e117c269b797bf329e`. Exact live production remains `a819254cbd6ab8e1b9e5833127a33e790d6ad363` on CT103 Hub + Proxmox + os1 + os2 + Franek; strict-verified rollback remains `c82802ccfefd84acc4d6d4934286895525c2b707`. Policy Manager remains ENABLED; genuine owner-browser pilot+rollback are already PASS and are not to be repeated.
- Current release P1 closure: parent-owned Agent unit snapshots survive installer process-group timeout/crash and are restored when target cutover did not occur; exact unselected partial release cleanup is current+manifest fenced. Lifecycle executes the verified candidate installer. Explicit rollback installs the verified target release's units and keeps Agent policy locking through unit/pointer/service handoff. Exact Codex threads for timeout-unit restore and rollback-unit restore are replied-to/resolved.
- Verification: focused final release regressions `5/5 PASS` x2; break-glass `9/9 PASS` x2; full `1006/1006 PASS` on Python 3.12 + `1006/1006 PASS` on Python 3.13; pip/compileall/systemd/diff hygiene PASS.
- Deterministic A/B RC `/opt/bs-sandbox/sentinel-bs-17970443b45a-linux-x86_64.tar.gz`: SHA-256 `29281ea16234fc0f092793ad84617ab9c7ab09dbcb956197e6cf4526f8c7fee3`; size `49,508,703`; manifest SHA-256 `8aa5584a1c6799b90a5adf2d8364fd353461fdfdfb3db4432ca6d8c6d1f4bd27`; 4,775 manifest entries; bytecode 0; fresh safe extraction + strict manifest + offline Hub install + installed-manifest + packaged Hub/Agent CLI + PM-default-OFF + post-smoke manifest/non-venv-bytecode + unchanged archive hash gate PASS.
- `9c225ce...`, `4256bc9...`, `1854851...`, `538686e...` and earlier RCs are superseded. `538686e...` was staged 5/5 only and never activated; do not deploy it. Production was not mutated by this source/release slice.
- OPEN release gate: exactly one fresh independent whole-branch review of the final docs/source HEAD. Clean review opens fresh live/current+rollback/concurrency + backup guard -> exact `1797044...` staging -> controlled binary rollout -> current+rollback break-glass and 4/4 reconnect acceptance. Config migrations remain frozen until binary acceptance; afterward recalculate authoritative per-host diffs/digests and migrate one host at a time only through the genuine owner browser with required high-risk confirmation and fresh attestation.

## 2026-09-29 source/release checkpoint — 9c225ce release-safety hardening ready; live remains a819254

- Exact source candidate: `9c225ceed12e966fa93aa21198b87216f9e825a0`; it retains the script interpreter path hardening from `4256bc97745b6f5d4f440db3df9148a12b95d2f5`. Exact live production remains `a819254cbd6ab8e1b9e5833127a33e790d6ad363` on CT103 Hub + Proxmox + os1 + os2 + Franek; strict-verified rollback remains `c82802ccfefd84acc4d6d4934286895525c2b707`. Policy Manager remains ENABLED; genuine owner-browser pilot+rollback are already PASS.
- Release self-audit closure: Agent upgrade snapshots/restores relevant systemd units on pre-cutover failure so candidate unit installation cannot leave old `current` paired with new units; candidate cleanup remains limited to an unselected release. Owner mutations outside the policy editor (lifecycle revoke/update and mutating Operations) now require exactly one configured browser Origin in addition to existing owner/CSRF/confirmation controls.
- Verification: targeted policy/executor `76/76 PASS` x2; full `1001/1001 PASS` on Python 3.12 + `1001/1001 PASS` on Python 3.13; pip/compileall/systemd/diff hygiene PASS.
- Deterministic A/B RC `/opt/bs-sandbox/sentinel-bs-9c225ceed12e-linux-x86_64.tar.gz`: SHA-256 `ad339c9ab97f30ebae4e65bad3b628070b860e586b0250b5f411766b3cf99f92`; size `49,507,677`; manifest SHA-256 `0b5d695f4a80cdf967c97dbfeb9ebab49069136be0cef136b82b6b07f2798375`; 4,775 manifest entries; bytecode 0; safe extraction + strict manifest + offline Hub install + installed-manifest + packaged Hub/Agent CLI + PM-default-OFF + post-install non-venv-bytecode gate PASS.
- `4256bc9...`, `1854851...`, `538686e...` and earlier RCs are superseded. `538686e...` was staged 5/5 only and never activated; do not deploy it. Replace/retire staged superseded artifacts only after exact `9c225ce...` staging verifies 5/5.
- OPEN release gate: source changed after the prior whole-branch review, so exactly one fresh independent review of the final docs/source HEAD is required. Clean review opens fresh live/current+rollback/concurrency + backup guard -> exact `9c225ce...` staging -> controlled binary rollout -> break-glass current/rollback and 4/4 reconnect acceptance. Config migrations remain frozen until binary acceptance; afterward recalculate authoritative per-host diffs/digests and migrate one host at a time only through the genuine owner browser with required high-risk confirmation and fresh attestation.

## 2026-09-29 source/release checkpoint — 4256bc9 script interpreter hardening ready; live remains a819254

- Exact source candidate: `4256bc97745b6f5d4f440db3df9148a12b95d2f5`. Exact live production remains `a819254cbd6ab8e1b9e5833127a33e790d6ad363` on CT103 Hub + Proxmox + os1 + os2 + Franek; immediate rollback `c82802ccfefd84acc4d6d4934286895525c2b707` remains strict-verified. Policy Manager remains ENABLED; genuine owner-browser policy pilot + rollback are already PASS and are not to be repeated.
- Current P1 closure: `script_run` now rejects caller-selected absolute/relative interpreter paths even when their basename matches an allowlisted interpreter. Only the exact configured bare non-privileged command name is accepted, matching hardened `exec`. Exact Codex thread is replied-to/resolved.
- Verification: security regression `3/3 PASS` x2; affected policy/executor/runtime/MCP/Operations/audit/acceptance `158/158 PASS` x2; full `997/997 PASS` on Python 3.12 + `997/997 PASS` on Python 3.13; pip/compileall/systemd/diff hygiene PASS; compatibility scan confirms product paths use bare interpreter names.
- Deterministic A/B RC `/opt/bs-sandbox/sentinel-bs-4256bc97745b-linux-x86_64.tar.gz`: SHA-256 `3e3b0595fb30909b9dc00e95ca6f03574839342912166d2ef01999c229f341e9`; size `49,507,551`; manifest SHA-256 `b13303ec1ad041a413bd35a99a5220e22a6c9199352a516a34891303f481459a`; 4,775 manifest entries; bytecode 0; fresh canonical-archive safe extraction + strict manifest + offline Hub install + installed-manifest + packaged Hub/Agent CLI + PM-default-OFF + post-smoke manifest gate PASS.
- `1854851...`, `538686e...` and all earlier RCs are superseded. `538686e...` is staged 5/5 only and was never activated; retire it only after exact `4256bc9...` staging verifies after the release gate.
- OPEN release gate: because source changed after the prior whole-branch review, exactly one fresh review of the final docs/source HEAD is required. Clean review opens fresh live/current+rollback/concurrency guard -> exact `4256bc9...` staging -> controlled binary rollout. Config migrations remain frozen until binary acceptance; afterward recalculate authoritative per-host diffs/digests and migrate one host at a time only through the genuine owner browser with required high-risk confirmation and fresh attestation.

## 2026-09-29 source/release checkpoint — 1854851 pre-dispatch recovery ready; live remains a819254

- Exact source candidate: `18548513e40a586c394a416585efc252c075f517`. Exact live production remains `a819254cbd6ab8e1b9e5833127a33e790d6ad363` on CT103 Hub + Proxmox + os1 + os2 + Franek; immediate rollback `c82802ccfefd84acc4d6d4934286895525c2b707` remains strict-verified. Policy Manager remains ENABLED; genuine owner-browser policy pilot + rollback are already PASS and are not to be repeated.
- Current P1 closure: transient SQLite/OSError during pre-send `QUEUED -> DISPATCHED` can no longer strand an idempotent job. The guarded pre-send failure is durably finalized as `FAILED/dispatch_not_sent` before any socket frame; lifecycle ONLINE restoration is allowed only for this proven-not-sent code. Real send failures retain ambiguous `dispatch_failed` behavior. Exact Codex thread is replied-to/resolved.
- Verification: focused `2/2 PASS` x2; nearby dispatch/disconnect `8/8 PASS` x2; affected `200/200 PASS` x2; full `995/995 PASS` on Python 3.12 + `995/995 PASS` on Python 3.13; pip/compileall/systemd/diff hygiene PASS.
- Deterministic A/B RC `/opt/bs-sandbox/sentinel-bs-18548513e40a-linux-x86_64.tar.gz`: SHA-256 `1779eb27c3f78af0d5d50f3a873f3a2f64f359f51a95d9fe52ccbaed0cb142dd`; size `49,507,301`; manifest SHA-256 `659d9dc9963261a614fc8ce7fe6ea6cab03e7ba0acfe93b6cde678de8b9ccad4`; 4,775 manifest entries; bytecode 0; fresh canonical-archive safe extraction + strict manifest + offline Hub install + installed-manifest + packaged Hub/Agent CLI + PM-default-OFF + post-smoke manifest gate PASS.
- Superseded `538686e...` was staged 5/5 only; it was never activated. Fresh root-only config backups from that safe prep exist with timestamp `20260929T155759Z`. Do not deploy `538686e...`; replace its staged copies only after exact `1854851...` staging verifies 5/5.
- OPEN release gate: exactly one fresh whole-branch review of the final docs/source HEAD. Clean review opens controlled binary rollout of exact `1854851...`; config migrations remain frozen until that rollout is accepted. After binary acceptance, recalculate authoritative per-host profile diffs/digests and migrate one host at a time only through the genuine owner browser with high-risk confirmation and fresh attestation.

## 2026-09-29 source/release checkpoint — 538686e queued-send fence ready; live remains a819254

- Exact source candidate: `538686e969327a75bbb97747dda6e7faafcf5fd5`. Exact live production remains `a819254cbd6ab8e1b9e5833127a33e790d6ad363` on CT103 Hub + Proxmox + os1 + os2 + Franek; rollback `c82802ccfefd84acc4d6d4934286895525c2b707` remains strict-verified. Policy Manager remains ENABLED. No production mutation occurred in this source slice.
- Current P1 closure: idempotent jobs now become `DISPATCHED` in one SQLite transaction before the first socket await. Exact-session removal during an in-flight send therefore sees the job and can atomically finalize it as `FAILED/agent_disconnected_outcome_unknown` + audit; a later successful return from the old socket cannot strand an active job. A terminal callback outcome wins over `dispatch_failed`; ordinary non-session send failures retain existing semantics. Exact P1 thread is resolved.
- Verification: focused `6/6 PASS` x2; affected `132/132 PASS` x2; full `993/993 PASS` on Python 3.12 + `993/993 PASS` on Python 3.13; pip/compileall/systemd/diff hygiene PASS.
- Deterministic A/B RC `/opt/bs-sandbox/sentinel-bs-538686e96932-linux-x86_64.tar.gz`: SHA-256 `c045a6e7bda3ffb25eaee51426e04da4328bed6058b9e0d24393f9aec41d4a35`; size `49,507,425`; manifest SHA-256 `2f014a2a28a99a4c43dbe8b2b6ca2d7f93f10ee549f0e0324cb0bce8d60b9099`; 4,775 entries; 1,048 safe symlinks; bytecode 0; fresh canonical-archive safe extraction + strict manifest + offline Hub install + installed-manifest + packaged Hub/Agent CLI + PM-default-OFF package gate PASS. `4a039eb...` and all earlier RCs are superseded.
- OPEN release gate: exactly one fresh whole-branch review of the final docs/source HEAD against base `8165195f4e6fe072238a8fb27ff5a328ad2a2650`. A clean result opens fresh backup/current+rollback guard -> exact RC staging -> controlled binary rollout -> current+rollback break-glass and 4/4 reconnect acceptance. Config migrations remain frozen until that rollout is accepted.
- Post-rollout config plan: recalculate exact current digests/diffs on `538686e...`; prior analysis found exactly 5 semantic changes per host and `high_risk`, but those values are not authority for Apply. Use genuine owner browser only, one host at a time with fresh attestation and high-risk confirmation; never direct-overwrite config or bypass owner/CSRF/Cloudflare Access. Then complete remaining reversible Operations/browser matrix; only afterward Task 9 SentinelX-OFF.

## 2026-09-29 live acceptance — a819254 aligned; policy pilot + fresh-review rollback PASS

- Exact source/live release: `a819254cbd6ab8e1b9e5833127a33e790d6ad363` on CT103 Hub + Proxmox + os1 + os2 + Franek. Immediate strict-verified rollback: `c82802ccfefd84acc4d6d4934286895525c2b707` on all five nodes.
- Security closure: delegated privileged directory `list/search/project_snapshot` now pin roots and recursive traversal by descriptors (`O_DIRECTORY|O_NOFOLLOW`); directory→symlink TOCTOU regression is RED→GREEN in executor + real Unix helper. Full exact-source gate `991/991 PASS` on Python 3.12 and 3.13; pip check/compileall/systemd/diff-check PASS.
- Deterministic RC SHA-256 `ec3f22dfd2fa6e0162f4a6114daf543491c409b382d9cdab470cf4c64acef494`; size `49,507,143`; manifest SHA-256 `f6483a6392b7108600e5e8f49acc1311c544871cec1677c985fde948d10a9133`; 4775 entries, bytecode 0; A/B byte-identical and package/offline-install gate PASS.
- Fresh backup `/var/backups/sentinel-bs-pre-a819-20260929T130302Z` verified; CT103 SQLite integrity `ok`. Controlled rollout `os1 -> os2 -> Franek -> Proxmox -> Hub` PASS; Hub `/healthz=200`, PM ENABLED/security state preserved, 4/4 Agents online exact release, Agent/socket active, only terminal jobs remain. Break-glass current + rollback PASS 5/5. Staged RCs/listeners removed.
- Current-release bytecode contamination encountered during rollout was limited exactly to generated `runtime/lib/python3.12/**/__pycache__/*.pyc` on CT103 (71) and os1 (57); inventory saved, only those extras removed, strict manifest PASS afterward. Never run live immutable release Python without bytecode disabled.
- Genuine browser owner policy drill: os1 `120 -> 119` Review/Apply PASS with fresh root attestation + hot publication; fresh-review rollback `119 -> 120` PASS, uncertainty none, current digest restored to `387b1eb88e48b2e45a2a53f4035f86d41631c78dda076ed92c67fefb1eec036d`. This gate is CLOSED and must not be repeated.
- Verified release cleanup retained only `a819254...` + `c82802c...` on constrained CT103/os1. Headroom now CT103 ~4.6 GiB free / 39% used, os1 ~1.8 GiB / 80%, Proxmox ~1.9 GiB / 90%, os2 ~41 GiB / 56%, Franek ~27 GiB / 65%.
- OPEN Task-8 gate: deliberate owner-browser migration of the four preserved legacy Agent configs to current source profiles. Recalculate exact `a819254` semantic diffs/digests first. Each prior full profile migration classified `high_risk` because it combines authority reduction (`python3` OUT, `script_run=false`) with addition of privileged read-only `is-enabled`; do not bypass high-risk confirmation. Require fresh attestation after every host. Then complete remaining reversible Operations/browser matrix and only afterward Task 9 SentinelX-OFF.

## 2026-09-29 live acceptance — c82802c aligned

- Exact source/live release: `c82802ccfefd84acc4d6d4934286895525c2b707` on CT103 Hub + Proxmox + os1 + os2 + Franek.
- Source gate: `985/985 PASS` on Python 3.12 and Python 3.13; pip check, compileall, systemd verify and diff-check PASS.
- Deterministic RC SHA-256 `094a926ddfd3d394053dd228966a5e38b16db8e4bbd4b94bdb8b0a227696b30e`; size `49,506,101`; manifest SHA-256 `3dbab81410b88a927a91ab0905ba00a4e70c110c0b622f1c7758fa8fd296f248`; 4775 entries; 1048 safe symlinks; bytecode 0; clean rebuild byte-identical PASS; final-archive offline install/CLI/default-PM-OFF package gate PASS.
- Pre-cutover backup `sntl-pre-c828-20260929T112801Z` verified; CT103 SQLite backup integrity `ok`. Immediate rollback `ab7d949...` strict-verifies on Hub + all four Agents.
- Live runtime gate: Hub `/healthz=200`, `NRestarts=0`, PM ENABLED with owner/CSRF/signing state preserved; 4/4 Agents online exact release; Agent/socket active; `NRestarts=0`; nonfinal jobs=0; policy reviews=0; policy applies=0; break-glass current+rollback PASS 5/5.
- Staging RCs and this rollout's temporary HTTP listeners are removed. The unrelated OpenWrt dashboard listener on `192.168.1.254:18080` is not Sentinel_BS staging and remains intentionally untouched.
- OPEN human-authenticated gate: real Cloudflare Access owner browser os1 Limits `max_timeout_seconds 120 -> 119`, Review -> Apply. After apply: root-attested desired digest/hot publication -> fresh-review rollback to 120 -> remaining restrictive config migration -> complete browser/Operations matrix -> Task 9 SentinelX-OFF.

## 2026-09-24 live acceptance — ab7d949 aligned

- Exact current source/live release: `ab7d9491b2eb159af05b8a9c84090d2ab1252bc7` on CT103 Hub + Proxmox + os1 + os2 + Franek.
- Source gate: `983/983 PASS` on Python 3.12 and Python 3.13.
- Deterministic RC SHA-256 `2143dc5a664f45427442e98cd5d246669ad1869e8584683ba25277e26a9071e3`; one clean rebuild byte-identical PASS; final-archive manifest/package/offline install/CLI/default-PM-OFF gate PASS.
- Live runtime gate: Hub `/healthz=200`, Hub `NRestarts=0`, PM ENABLED, 4/4 Agents online exact release, nonfinal jobs=0, policy applies=0, strict break-glass PASS Hub + 4 Agents.
- Harmless Operations read/audit gate remains PASS from live MCP path; no owner policy mutation has occurred yet.
- OPEN human-authenticated gate: real Cloudflare Access owner browser os1 Limits `max_timeout_seconds 120 -> 119`, Review -> Apply. After apply: root-attested desired digest/hot publication -> fresh-review rollback to 120 -> remaining restrictive config migration -> complete browser/Operations matrix -> Task 9 SentinelX-OFF.

# M7 real Hub + 4-agent daily matrix — preflight

Date: 2026-09-22

This document is the live-acceptance gate for M7 Task 8. It distinguishes fresh read-only production facts from checks that are invalid until the current M7 release/config is deliberately rolled out. A check against an older release is not evidence for current-head acceptance.

## Current production baseline

| Component | Live release | Service / state | Config evidence | Task-8 disposition |
| --- | --- | --- | --- | --- |
| Hub CT103 | `e1513975c3657707d6e998835d7eba01b90201a8` | `sentinel-bs-hub` active; `/healthz` returns `ok=true` | Policy Manager `off`; DB schema predates telemetry columns | `READ_ONLY_PASS / CURRENT_HEAD_NOT_DEPLOYED` |
| Proxmox Agent | `54f6ae02860a1bc6170fb9b37da2ca5f6de4105c` | `sentinel-bs-agent` active; Hub status online | live config SHA-256 `23779ec8fa4d3a66019fded365636ce5736768dda70debe518401f2550ba08c2`; exact match to its 54f6 source profile | `READ_ONLY_PASS / CURRENT_HEAD_NOT_DEPLOYED` |
| os1 Agent / VM100 | `e1513975c3657707d6e998835d7eba01b90201a8` | `sentinel-bs-agent` active; Hub status online | live config SHA-256 `6da5233201d05a51aba024a71120893ec52739f2c70c87af8df73b1ee588874b`; persistent config predates the e151 profile additions (no playbooks/security section, `script_run=true`) | `READ_ONLY_PASS / CONFIG_MIGRATION_REQUIRED` |
| os2 Agent / VM101 | `54f6ae02860a1bc6170fb9b37da2ca5f6de4105c` | `sentinel-bs-agent` active; Hub status online | live config SHA-256 `84a871de027a0f6b8247ad285cc080d64d4a368e661f69fc2816203bdc3da0ce`; exact match to its 54f6 source profile | `READ_ONLY_PASS / CURRENT_HEAD_NOT_DEPLOYED` |
| Franek Agent / VM102 | `54f6ae02860a1bc6170fb9b37da2ca5f6de4105c` | `sentinel-bs-agent` active; Hub status online | live config SHA-256 `3f9a8140f96848bf93b3ceba3a38e74cb196a3ddf15837cb29d3e4e6b4ae4f6c`; exact match to its 54f6 source profile | `READ_ONLY_PASS / CURRENT_HEAD_NOT_DEPLOYED` |

Fresh read-only production guard on 2026-09-22 ~20:42Z: CT103 `sentinel-bs-hub` is active, local `/healthz` is HTTP 200, current Hub release remains `e1513975c3657707d6e998835d7eba01b90201a8`, Policy Manager is `off`, `policy_applies_total=0`, `policy_applies_active=0`, and active Hub jobs are `0`. Hub DB reports all four hosts `online`: `proxmox`, `franek`, `os1`, `os2`, with fresh heartbeats. CT103 has ~2.0 GiB free / 74% used. Their production capabilities are from the old release/config generation and therefore are baseline-only, not current-head acceptance evidence.

Current Task-8 release source is `bb92107d9e6ef58a92a313254f59751a368bcdaf`; the production Hub/Agents remain on the older releases listed above. Old-release success is baseline evidence only and is not current-source acceptance.

## Current source profile drift

The current source production profiles intentionally differ from live policy. Current profiles are stricter: `script_run=false` on all four; os1/os2/Franek no longer carry the broad diagnostic command set; service read checks include `is-enabled`; playbooks/security fields are explicit. Raw current-source profile hashes are:

- Proxmox: `94dcad353918cd4c45915fe7c4e339b2293c9e8df17da6b9e4da521dd9996a95`
- os1: `bdb437310ce229903ef0c7f73404af682a1dbf3aefd96a90ab3e7930c8e55255`
- os2: `e16f8f2a85697afec1aa9f22fc6e2cc40fcf5dcf181ac24cba971aef0743d4f8`
- Franek: `d1c763d6199fce1a5b6a2f6b9b011efeff3efd199026ba6e647a9713c84f0acd`

Installer upgrade preserves persistent config by design. Therefore deploying only the new binaries will NOT migrate these live policies. Current-head daily acceptance must include a deliberate, reviewed config migration/rollback step rather than silently overwriting `/etc/sentinel-bs/config.yaml`.

## Policy Manager prerequisites

Fresh CT103 read-only check:

- `SENTINEL_BS_POLICY_MANAGER_MODE=off`
- signing seed `/etc/sentinel-bs/policy-signing.seed`: present, root-owned, group `sentinel-bs-hub`, mode `0640`, 32 bytes
- `SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE=/etc/sentinel-bs/panel-owner-subjects.json`: file missing
- `SENTINEL_BS_PANEL_CSRF_SECRET_FILE=/etc/sentinel-bs/panel-csrf.secret`: file missing
- `SENTINEL_BS_PANEL_PUBLIC_ORIGIN`: empty
- Panel auth itself is already `cloudflare-access` and remains operational after the CT104 trusted-proxy fix.

Policy Manager must remain OFF until owner subjects, CSRF secret and public origin are deliberately provisioned and validated. This is a rollout prerequisite, not a reason to weaken the security settings.

## Daily matrix gates

| Gate | Current state | Evidence required to mark PASS |
| --- | --- | --- |
| Hub health + fleet reconnect | `BASELINE_PASS` | After current release rollout: Hub healthy and all 4 Agents reconnect without manual credential replacement. |
| Dashboard/Host Detail telemetry + release alignment | `REQUIRES_ROLLOUT` | Current Hub DB has no telemetry columns. Current release must publish/persist/render exact release SHA, resources, config summary and service health. |
| Harmless Operations read on every host | `REQUIRES_CURRENT_HEAD` | Run through current Operations Console / MCP path and verify bounded job result + correlation/audit. Old-release success does not count. |
| Reversible file/service mutation | `REQUIRES_CURRENT_HEAD` | One explicitly allowed reversible mutation, recovery/rollback, and audit confirmation using current helper/policy path. |
| Config mutation/review/apply | `REQUIRES_ROLLOUT + PM_PREREQS` | Owner-authenticated Policy Manager, root-attested base, reviewed restrictive mutation, fresh post-apply attestation. |
| Fresh-review config rollback | `REQUIRES_ROLLOUT + PM_PREREQS` | Rollback is generated from fresh authoritative state, applied and freshly attested; no stale review reuse. |
| Work/Operations UI flows | `REQUIRES_ROLLOUT` | Current Operations Console typed forms, progress/result, copy/correlation/audit path exercised against current Hub. |
| Lifecycle update visibility/action | `REQUIRES_ROLLOUT` | Exact Hub/Agent release alignment first; controlled update only with pre-staged exact archive and explicit capability. |
| Independent break-glass | `SOURCE_PASS / PRE-CUTOVER_LIVE_RECHECK_OPEN` | Source acceptance is complete; before Task 9, verify backups + installed standalone break-glass against the release actually being cut over. |
| SentinelX-OFF operation | `TASK_9_ONLY` | Never use Task 8 to disable fallback. Requires Task 8 PASS + review/release gate + backup. |

## Controlled rollout prerequisites and order

1. Independent exact-head review: no unresolved BLOCKER/IMPORTANT. Exact source `bb92107...` closes the current privileged-exec path-confusion P1: matched `privileged: true` rules accept only the exact configured basename as `argv[0]`, so caller-selected paths such as `/home/debian/pct` or `./pct` cannot be delegated/executed by the root helper; bare `pct` remains valid through the root/systemd trusted PATH. All reviews requested before the final docs/source head containing `bb92107...` are stale for release-gate purposes. Rollout requires exactly one fresh whole-branch independent review of that final exact HEAD.
2. Exact deterministic release artifact for the current source, A/B byte-identical, manifest/package/offline install verified. Current source `bb92107d9e6ef58a92a313254f59751a368bcdaf` has archive SHA-256 `b749afacacf2e393edcc92fac4425ec89e93cdafdd8b8587b2ca1156a58f34be`, size `49,505,776` bytes, manifest SHA-256 `95970bca22fcf5f646d050cca794e07374e3cedd14e802af2ff84535145ae1d4`, 4775 entries with zero bundled bytecode, fresh final-archive extraction + manifest verify, offline Hub install with Policy Manager OFF, installed-manifest verify (allowing only runtime-created `venv`) and packaged Hub/Agent CLI smoke PASS. `435d4b0...` and all earlier artifacts are superseded; rollout still requires the fresh final docs/source review gate.
3. Pre-cutover backups: CT103 Hub DB/env/security files, each Agent config/identity/trust, exact current release links, CT104 proxy/UFW evidence.
4. Before os1 and Proxmox Agent binary rollout, resolve disk headroom conservatively. os1 preflight found ~456 MiB free at 95% usage and 10 Sentinel_BS release directories; verified rollback `156d77eb7458cc9296dcc5f658ba15f5323dbdcc` is present. Latest Proxmox/build-host guard after the current RC build found ~471 MiB free at 98% usage, current release `54f6ae02860a1bc6170fb9b37da2ca5f6de4105c`, 5 release directories, and verified rollback `e387456d4760f9b5d7a16d7c205771dfc1db358b` present. After backup/current-link capture on each constrained host, retain the current release plus the verified rollback release and delete only positively verified unreferenced older release directories; re-check free space before staging the RC.
5. Hub private-first upgrade to the exact release. Verify local `/healthz`, DB migration, service restart/reconnect, then public panel through CT104/Cloudflare Access. Policy Manager still OFF.
6. Agent rollout in controlled sequence with one pilot before the remaining hosts. Preserve live config during binary upgrade; require 4/4 reconnect after each stage.
7. Provision Policy Manager prerequisites without enabling mutations: owner-subjects file, root random CSRF secret, exact public origin; verify owner/group/mode and disabled-mode smoke.
8. Enable Policy Manager only for the controlled acceptance window. Apply one restrictive current-profile/config mutation on the pilot, verify root attestation/hot publication, then execute fresh-review rollback.
9. Migrate remaining production configs deliberately to their reviewed current profiles; do not rely on installer overwrite.
10. Run complete Hub+4-agent daily matrix and Work/Operations UI flows; collect audit/job/reconnect evidence.
11. Only after Task 8, independent review and release gates are PASS may Task 9 consider SentinelX-OFF cutover.

## Release status

`RELEASE_READY=NOT_VERIFIED`.

The current production baseline is healthy, but it is not the current M7 release. No production mutation or deployment was performed while creating this preflight.

## 2026-09-23 live runtime checkpoint

Fresh live state now supersedes the old pre-rollout rows above: CT103 Hub + Proxmox + os1 + os2 + Franek all run exact source release `bb92107d9e6ef58a92a313254f59751a368bcdaf`. Hub `/healthz=200`, Policy Manager remains OFF, 4/4 hosts are online with fresh telemetry, nonfinal jobs=0 and policy applies=0. Binary rollout preserved live config; all four hosts therefore still require the reviewed restrictive config migration (`python3` removed, `script_run=false`) through Policy Manager. Do not directly overwrite `/etc/sentinel-bs/config.yaml`. Policy Manager prerequisites are not yet complete: owner subjects + CSRF + exact public origin are missing; existing signing seed is valid. Current blocker for the config apply/rollback acceptance is the verified Cloudflare Access owner `user_uuid/sub`. SentinelX remains ON until Task 9.

## 2026-09-23 Policy Manager disabled-mode prerequisite checkpoint

Supported `configure-hub --policy-manager-mode off --panel-public-origin https://hub.blackserv.eu` completed live with an immediate `hub.env` backup. Post-restart acceptance is GREEN: Hub `/healthz=200`, `NRestarts=0`, 4/4 Agents online on exact `bb92107...`, nonfinal jobs=0, policy applies=0. Exact installed-route introspection with `PM=off` exposes 2 policy GET routes and 0 policy POST mutation routes, so the disabled state remains read-only/fail-closed.

Prerequisites now: exact public origin READY and signing seed READY; owner-subjects file is still missing and CSRF is intentionally missing because the supported installer creates canonical owner subjects + random CSRF only during explicit first Policy Manager enable. Current pilot is os1 `max_timeout_seconds 120 -> 119`: fresh current-model base digest `387b1eb88e48b2e45a2a53f4035f86d41631c78dda076ed92c67fefb1eec036d`, desired digest `b5deed51ace2d54854e48245adb0c7e98d528e2a943781a56c2da255022eacff`, `risk=no_expansion`, one semantic diff. Restore `119 -> 120` is `risk=expands_access` and returns the exact base digest. The remaining live gate is the verified Cloudflare Access owner `user_uuid/sub`; do not infer/bypass it and do not paste auth tokens into chat.

## 2026-09-23 current-head MCP / break-glass acceptance

- **Harmless Operations read on every host: PASS.** Live trusted MCP `/mcp` returned the expected 10 tools. `host_service(sentinel-agent,is-active)` -> `job_get` -> `audit_recent` succeeded on franek, os1, os2 and proxmox with terminal success, exit 0, stdout `active`, durable `service/success` audit and unique correlation IDs. This used the current Hub/broker/Agent/helper path and not SentinelX.
- **Independent break-glass: PASS.** Standalone installed break-glass `status` + `check` passes on CT103 Hub and all four Agent hosts against exact live release `bb92107...`; Agent service + privileged socket are active.
- Test-procedure note: a live MCP client was initially launched from the immutable release venv, which generated bundled-runtime `__pycache__` extras and caused strict break-glass manifest failure. Direct verification proved all manifest entries intact; only 20 non-venv cache directories were removed after saving a path inventory. Strict manifest, break-glass, Hub health and 4/4 fleet state all PASS afterward. Do not run future acceptance clients from the immutable release interpreter.
- Still OPEN and owner-gated: reversible mutating Operations acceptance, owner-authenticated Policy Manager apply/attestation/fresh-review rollback, and browser/Work mutation flow. Real Cloudflare Access owner `user_uuid/sub` is required; no auth-header/JWT/cookie bypass is allowed.

## 2026-09-23 Policy Manager enabled + Operations read acceptance

Verified owner subject was provisioned through the supported installer path without copying the subject value into project docs. CT103 Policy Manager is now `enabled`; exact public origin is `https://hub.blackserv.eu`; owner-subjects, CSRF and signing files have expected root/group ownership and mode `0640`. Hub restart acceptance is GREEN: `/healthz=200`, `NRestarts=0`, 4/4 Agents online, nonfinal jobs=0, policy applies=0, no fresh Hub warnings. No policy/config mutation has yet occurred.

Harmless Operations read is now PASS on all four Agents through live trusted-internal MCP using the same `MCPToolService -> JobBroker -> Agent -> audit` path as Operations Console: `host_service(action=is-active, service=sentinel-agent)` returned terminal `success` and `stdout=active` on Franek, Proxmox, os1 and os2, with unique job + correlation IDs. A Proxmox `/etc/hostname` read correctly returned `policy_denied`; this was not treated as a platform failure and policy was not expanded.

The remaining config pilot gate is now specifically browser-authenticated owner execution of the reviewed os1 `max_timeout_seconds 120 -> 119` no-expansion change, followed by root attestation/hot publication and fresh-review rollback. Do not simulate Cloudflare identity or bypass Origin/subject/CSRF enforcement.

## 2026-09-24 a1d8 lifecycle-fix rollout checkpoint

Lifecycle update archive compatibility P1 is fixed in exact source `a1d8a6f57651619377989bfb6537b31dda560e6d`: safe relative symlinks that remain inside the release root are accepted; absolute/escaping symlinks, hardlinks and special files remain rejected. Clean verification: affected `289/289 PASS` x2, full `980/980 PASS` x2. Deterministic A/B RC SHA-256 `790b953ecd9f13bd3f873609c82058e3e031702ca670f4b5c8e3955f6487005a`; final package contains 4775 manifest files and 1048 safe runtime symlinks, bytecode 0, and passed lifecycle-safe extraction + offline package gates.

Production is now aligned: CT103 Hub plus Proxmox/os1/os2/Franek all run exact `a1d8a6f...`. Hub `/healthz=200`, PM remains ENABLED with owner/CSRF/signing security state preserved; 4/4 Agents are online with fresh exact-release telemetry, service health active, nonfinal jobs=0, strict break-glass PASS and `NRestarts=0`. Staging files were removed after acceptance. Browser owner Policy Manager pilot remains OPEN and unapplied (`policy_reviews=0`, `policy_applies=0`): os1 `max_timeout_seconds 120 -> 119`, base digest `387b1eb88e48b2e45a2a53f4035f86d41631c78dda076ed92c67fefb1eec036d`, desired `b5deed51ace2d54854e48245adb0c7e98d528e2a943781a56c2da255022eacff`, risk `no_expansion`. This genuine browser-authenticated Review -> Apply remains the next gate.
