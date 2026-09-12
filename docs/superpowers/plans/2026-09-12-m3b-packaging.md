# Sentinel_BS M3B Packaging and Privilege Separation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Zbudować instalowalny, rollback-safe release bundle dla Huba i agentów, z przenośnym Python 3.12, systemd oraz małym root helperem na Unix socket zamiast uruchamiania całego agenta jako root.

**Architecture:** Agent działa jako `sentinel-bs-agent` z `NoNewPrivileges=yes`. Operacje niewymagające roota wykonuje lokalnie pod tym użytkownikiem. Tylko command/service rules jawnie oznaczone `privileged: true` są delegowane do root helpera przez lokalny Unix socket; helper ponownie ładuje root-owned config i sam egzekwuje tę samą policy. Release bundle zawiera relokowalny Python 3.12, wheelhouse, manifest oraz instalator tworzący versioned releases i atomowy `current` symlink.

**Tech Stack:** Python 3.12, asyncio Unix sockets, systemd 252+, tar.gz release bundle, offline wheelhouse, pytest.

**Spec:** `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`

## Global Constraints

- Nie uruchamiamy całego agenta jako root.
- Root helper obsługuje wyłącznie `exec` i `service`; root `script_run`, Git i files są niedozwolone w M3B.
- `privileged: true` musi być w root-owned `/etc/sentinel-bs/config.yaml`; klient nie może sam zażądać eskalacji.
- Helper nasłuchuje wyłącznie na Unix socket, bez TCP.
- Socket dostępny dla grupy `sentinel-bs-agent`; helper działa jako root.
- Agent unit używa `NoNewPrivileges=yes`; brak sudoers.
- Hub unit działa jako osobny `sentinel-bs-hub` bez roota.
- Runtime Python 3.12 jest bundlowany, bo Debian 12 na VM100/VM102 ma tylko systemowy Python 3.11.
- Bundle nie zawiera identity, enrollment tokenów, host credentials ani kluczy prywatnych.
- Instalacja nie zapisuje enrollment tokenu do persistent env/config.
- Versioned releases: `/opt/sentinel-bs/releases/<release_id>` + root-owned atomowy `/opt/sentinel-bs/current`.
- Persistent state pozostaje poza release: `/etc/sentinel-bs` i `/var/lib/sentinel-bs`.
- Rollback zmienia wyłącznie `current` na poprzedni zweryfikowany release i restartuje odpowiednie unity.
- M3B nie tworzy jeszcze LXC ani nie wystawia `mcp.blackserv.eu` publicznie.
- TDD RED → GREEN → pełny regression → lokalny commit.

---

## Task 1: Privileged flags w policy i routing executor

**Files:**
- Modify: `agent/sentinel_bs_agent/policy.py`
- Modify: `agent/sentinel_bs_agent/config.py`
- Modify: `agent/sentinel_bs_agent/executor.py`
- Modify: `agent/sentinel_bs_agent/job_runner.py`
- Modify: `agent/sentinel_bs_agent/runtime.py`
- Test: `tests/test_privileged_policy.py`

**Interfaces:**
- `CommandRule(..., privileged: bool = False)`.
- `ServiceRule(..., privileged: bool = False)`.
- Config structured command/service accepts boolean `privileged`, default false.
- String command rules zawsze są non-privileged.
- `OperationExecutor(policy, privileged_client=None, execution_context="agent")`.
- Context `agent`: privileged exec/service deleguje do clienta; brak clienta => controlled `privileged_helper_unavailable`.
- Context `privileged`: wykonuje tylko rules z `privileged=true`; próba non-privileged => policy_denied.
- `script_run`, files i Git nigdy nie przechodzą do helpera w M3B.
- `AgentJobRunner.set_policy()` zachowuje istniejący privileged client.

- [x] Step 1 RED: test parse/canonical hash privilege flag, routing fake client, helper context deny non-privileged i deny privileged script.
- [x] Step 2: target test musi failować przed zmianą.
- [x] Step 3 GREEN: minimalna implementacja bez zmiany zachowania istniejących non-privileged rules.
- [x] Step 4: target + pełny regression + diff check.
- [x] Step 5: commit `feat: route privileged operations to helper`.

## Task 2: Root helper Unix socket i agent client

**Files:**
- Create: `agent/sentinel_bs_agent/privileged.py`
- Modify: `pyproject.toml`
- Test: `tests/test_privileged_helper.py`

**Interfaces:**
- console script `sentinel-bs-privileged = sentinel_bs_agent.privileged:main`.
- `UnixPrivilegedClient(socket_path="/run/sentinel-bs/privileged.sock")` implementuje async `execute(OperationRequest)`.
- JSON request/response ma limit 1 MiB i dokładnie jedną wiadomość per connection.
- Helper server na każde żądanie ładuje config z `/etc/sentinel-bs/config.yaml` i tworzy executor `execution_context="privileged"`.
- Test server może użyć jawnego testowego config path przez funkcję konstrukcyjną; produkcyjny `main()` nie przyjmuje config path z klienta.
- Niedozwolona operacja wraca jako `policy_denied`, nie exception/traceback do klienta.

- [x] Step 1 RED: realny temp Unix socket, privileged exec PASS, non-privileged/root script DENY, oversized request DENY.
- [x] Step 2: target failure.
- [x] Step 3 GREEN: bounded JSON protocol, clean close, no TCP.
- [x] Step 4: target + full suite.
- [x] Step 5: commit `feat: add local privileged helper socket`.

## Task 3: Jawny enrollment CLI bez trwałego tokenu

**Files:**
- Modify: `agent/sentinel_bs_agent/main.py`
- Test: `tests/test_agent_cli.py`

**Interfaces:**
- `sentinel-bs-agent run` uruchamia normalny runtime i wymaga istniejącej identity; no-args zachowuje kompatybilny alias do `run` w dev.
- `sentinel-bs-agent enroll --hub-http-url URL --token TOKEN --identity-path PATH [--hostname NAME]` wykonuje enrollment raz i atomowo zapisuje identity.
- Jeśli identity istnieje, `enroll` odmawia nadpisania bez osobnej przyszłej procedury rebind.
- Token jest tylko argumentem procesu i nie trafia do env file ani logów.

- [x] Step 1 RED: parser/run behavior, successful local enrollment, refuse overwrite, token absent from saved metadata poza credentialem wydanym przez Hub.
- [x] Step 2: target failure.
- [x] Step 3 GREEN.
- [x] Step 4: target + full suite.
- [x] Step 5: commit `feat: add explicit agent enrollment CLI`.

## Task 4: Release bundle builder z portable Python 3.12

**Files:**
- Create: `tools/build_release.py`
- Create: `tools/sentinel_bs_release.py`
- Test: `tests/test_release_bundle.py`

**Interfaces:**
- Input: repo root, portable runtime dir, output dir, git SHA/release id.
- Bundle layout: `runtime/`, `wheelhouse/`, `install.py`, `systemd/`, `manifest.json`.
- Builder kopiuje runtime, buduje wheel + dependency wheels do wheelhouse i zapisuje SHA-256 manifest plików.
- Bundle archive nie jest commitowany do Git.
- `verify_manifest(root)` odrzuca missing/changed/unlisted critical files.
- Release id oparty o pełny git SHA; archive name `sentinel-bs-<shortsha>-linux-x86_64.tar.gz`.

- [x] Step 1 RED: tiny fake bundle manifest/verify/tamper tests bez sieci.
- [x] Step 2: target failure.
- [x] Step 3 GREEN: deterministic file ordering i safe archive paths.
- [x] Step 4: unit tests + diff check.
- [x] Step 5: commit `build: add portable release bundle builder`.

## Task 5: Installer, systemd i rollback

**Files:**
- Create: `tools/install.py`
- Create: `deploy/systemd/sentinel-bs-hub.service`
- Create: `deploy/systemd/sentinel-bs-agent.service`
- Create: `deploy/systemd/sentinel-bs-privileged.socket`
- Create: `deploy/systemd/sentinel-bs-privileged.service`
- Test: `tests/test_installer_layout.py`

**Interfaces:**
- Installer uruchamiany bundled `runtime/bin/python3.12 install.py` jako root.
- Staging/test mode `--root PATH --no-systemctl` nie wywołuje hostowego useradd/systemctl.
- Hub install tworzy root-owned release, user `sentinel-bs-hub`, `/var/lib/sentinel-bs`, unit bindujący Hub do `127.0.0.1:8780`.
- Agent install tworzy `sentinel-bs-agent`, root-owned config `0640`, identity `0600` owned przez agent user, env bez enrollment tokenu, agent+privileged socket/service units.
- Agent unit: `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectHome=yes`; nie ma `User=root`.
- Helper service: `User=root`, tylko Unix socket; socket mode `0660`, group `sentinel-bs-agent`.
- `current` jest symlinkiem atomowo podmienianym dopiero po verify/install success.
- `rollback --release-id X` wymaga istniejącego release + manifest PASS.

- [x] Step 1 RED: staged root layout, modes, symlink swap, unit content, zero token persistence, rollback.
- [x] Step 2: target failure.
- [x] Step 3 GREEN: installer z injectable system actions.
- [x] Step 4: target + full suite.
- [x] Step 5: commit `build: add systemd installer and rollback`.

## Task 6: Realny bundle/install smoke na matce bez dotykania usług produkcyjnych

**Files:**
- Test/Create: `tests/test_m3b_release_smoke.py` jeśli potrzebne do automatyzacji helperów testowych.
- No production config mutations.

**Acceptance:**
- Użyj realnego portable runtime `/opt/bs-sandbox/.uv-python/cpython-3.12.14-linux-x86_64-gnu`.
- Zbuduj prawdziwy wheelhouse i tar.gz do `/tmp`/workspace artifacts, nie Git.
- Rozpakuj do temp staging root.
- Offline install venv przez bundled Python + `pip --no-index --find-links`.
- `sentinel-bs-hub --help`, `sentinel-bs-agent --help`, `sentinel-bs-privileged --help` działają z release venv.
- Manifest verify PASS; celowa modyfikacja kopii jest wykrywana.
- systemd unit files przechodzą `systemd-analyze verify` w stagingu albo równoważny parser gate.
- Brak zmian na VM/produkcyjnych unitach.

- [x] Step 1: real bundle build.
- [x] Step 2: staged offline install i CLI smoke.
- [x] Step 3: manifest tamper + unit verify.
- [x] Step 4: full Python 3.12/3.13 regression + compile/diff/marker scan.
- [x] Step 5: commit `test: verify portable M3B release bundle` tylko jeśli dodano test/code; artefakt binarny pozostaje poza Git.

## Task 7: Dokumentacja i publikacja M3B

**Files:**
- Modify: `README.md`
- Modify: `docs/HANDOFF.md`
- Modify: this plan checkbox state.

- [x] Step 1: docs opisują bundle/install/rollback i jawnie mówią, że rollout jeszcze nie wykonany.
- [x] Step 2: finalny gate 3.12 + 3.13.
- [ ] Step 3: milestone squash na aktualnym `origin/main` i fresh publish-tree gate.
- [ ] Step 4: push feature + fast-forward main bez force.
- [ ] Step 5: checkpoint continuity z następnym etapem rollout/auth.

## Self-Review

- Dedykowany agent user i root tylko przez helper — pokryte.
- Brak broad sudo oraz brak root script runner — pokryte.
- Debian 12 bez Python 3.12 — rozwiązane portable runtime bundle.
- Token enrollment nie jest persistent — pokryte explicit enroll CLI.
- Versioned release + rollback — pokryte.
- Real deploy/LXC/public auth pozostają poza M3B i nie są wykonywane przed bundle smoke PASS.
