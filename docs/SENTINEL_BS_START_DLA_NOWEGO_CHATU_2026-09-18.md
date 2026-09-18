# Sentinel_BS — START DLA NOWEGO CHATU

Data checkpointu: **2026-09-18 22:17 Europe/London**
Projekt: **Sentinel_BS**
Repo: **`llipinsk82-rgb/Sentinel_BS`** (private)
Aktywny branch: **`feature/m5b-policy-manager`**
Draft PR: **#1**
Canonical project control: **Asana `Sentinel_BS — CTO Control Loop`**

> Ten plik jest instrukcją startową dla nowego czatu CTO. Nie zakładaj, że stan nie zmienił się od chwili zapisania. **Pierwsza czynność nowego czatu: sprawdź Asana CURRENT/Controlled Rollout, Git local+origin+PR oraz aktywne automations.** Dopiero potem mutuj.

## 1. Jak pracować z ownerem

Owner chce tryb **autonomicznego CTO**:

- po `/loop go`, `go`, `lecimy` nie raportuj każdego mikro-kroku — **wykonuj realną pracę**;
- po pełnym PASS jednego taska od razu wróć do kanonicznego Asana i weź następny incomplete task;
- nie zatrzymuj się po samym audycie, jeśli roadmapa ma bezpieczny następny krok;
- rutynowe evidence zapisuj w **Asana**, nie zalewaj chatu;
- zatrzymaj się tylko przy rzeczywistym owner-only / irreversible / production-risk blockerze;
- owner preferuje komunikaty krótkie i konkretne (`/minimal`).

### Owner override dotyczący Codex

GitHub Codex code-review quota została wyczerpana. Owner jawnie polecił **nie czekać na Codex i pracować samodzielnie**.

- nie spamuj `@codex review`;
- własny dokładny whole-branch review CTO + świeże testy/gates są obecnie autorytatywne;
- jeżeli Codex quota kiedyś wróci, może być użyty jako dodatkowy reviewer, ale **nie jest blockerem**;
- każdą realną usterkę nadal naprawiaj przez root-cause + TDD RED→GREEN + fresh verification.

## 2. Canonical Asana

Project GID: **`1218541828246152`**

Najważniejsze sekcje:

- CURRENT: **`1218541880725319`**
- Release Gate: **`1218542039043032`**
- Controlled Rollout: **`1218542197814545`**

FINAL milestone (source/review): **`1218542197852509`** — zamknięty przed Release Gate.

### Release Gate — stan przy checkpointcie

Wszystko zamknięte:

- `1218541907821409` — Deterministic release build A/B — COMPLETE
- `1218541828230213` — Offline install/startup smoke — COMPLETE
- `1218542197783701` — Release artifact invariants — COMPLETE
- `1218555502596589` — Static/security release gate — COMPLETE
- `1218541907975530` — Release candidate checkpoint — COMPLETE

### Controlled Rollout — aktualna kolejka

Pierwszy aktywny task:

- **`1218541907992144` — Private-first preflight + backups + rollback target — INCOMPLETE**

Potem:

- `1218542038973780` — Deploy Hub/shared support with mutations disabled
- `1218542197518161` — Pilot host: trust migration + attestation-only acceptance
- `1218541828318140` — Pilot reversible restrictive mutation + rollback drill
- `1218542039071620` — Fleet trust rollout + owner UI enable + main publication

**Zawsze `get_task` przed `update_tasks`.** Używaj komentarzy do evidence; completion/field changes przez `update_tasks`.

## 3. Exact Git / PR checkpoint

Worktree:

`/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m5b-policy-manager`

Branch:

`feature/m5b-policy-manager`

Stan przed utworzeniem tego pliku continuity:

- HEAD/local/remote feature: **`90b6f70c9a85733979a581fc540f43fa329bab61`** (`docs: checkpoint release gate rc`)
- implementation/artifact head: **`c0df6587856dfe861bc1744f7edfcac96ef39160`** (`fix(release): strip mutable runtime bytecode`)
- `origin/main`: **`8165195f4e6fe072238a8fb27ff5a328ad2a2650`**
- worktree: clean przed continuity write
- Draft PR: **#1**, feature → main
- main ma pozostać nietknięty aż do finalnego kontrolowanego publication gate.

Ten plik oraz finalny dopisek do `docs/HANDOFF.md` są dokumentacją continuity i mogą utworzyć **docs-only successor commit** ponad `90b6f70...`. Dlatego w nowym czacie nie zakładaj konkretnego końcowego HEAD — najpierw `git fetch`, `git status`, `git rev-parse HEAD`, `origin/feature/...`, `origin/main` i PR head.

## 4. Co jest zrobione — Release Candidate

### Source gates

Na implementation head `c0df658...`:

- Python 3.12: **503/503 PASS**
- Python 3.13: **503/503 PASS**
- `pip check`: PASS x2
- `compileall`: PASS x2
- `git diff --check`: PASS
- focused security/owner/origin/CSRF/panel/MCP/crypto/trust gates: PASS
- source clean; local=remote; main unchanged.

Znane warningi są tylko upstream Starlette/httpx + anyio deprecations.

### Artifact invariant fix

Realny Release Gate bug został wykryty: portable runtime zawierał manifest-tracked `__pycache__/*.pyc`, które bundled Python mógł zmieniać, psując późniejszy rollback verification.

**Nie osłabiliśmy manifestu.** Fix `c0df658...` usuwa mutable bytecode na **build boundary**:

- `runtime/**/__pycache__`
- `*.pyc`
- `*.pyo`

przed stworzeniem manifestu. `verify_manifest()` pozostaje strict.

Dodatkowy kontrakt runtime/maintenance:

- uruchamiaj bundled runtime z `-B` i/lub `PYTHONDONTWRITEBYTECODE=1` zgodnie z dokumentacją;
- systemd unity już mają `PYTHONDONTWRITEBYTECODE=1`;
- nie uruchamiaj przypadkowo bundled Pythona jako root bez tego kontraktu.

### Deterministic build A/B na `c0df658...`

Portable CPython: 3.12.14.

- archive A/B byte-identical
- archive SHA-256: **`2cc35cc015de37d762d01b0b16db5b97c93e6d48c5343c164a47c2565a473190`**
- manifest A/B byte-identical
- manifest SHA-256: **`71a34ae546ab806920f55d3f98dfd3d29ec6a399843344ffa4f2a80cf53b3305`**
- archive size: **49,420,073 bytes**
- manifest entries: **4,774**
- bundled runtime bytecode/cache entries: **0**
- fresh extraction manifest verify: PASS.

### Packaged upgrade/rollback smoke

W czystym temp root:

- verified old packaged release `63fae919b13f176d9dcf7edd5d0d856a8d0669e0`
- upgrade old → `c0df658...`: PASS
- config bytes preserved: PASS
- old rollback target verified przed switch: PASS
- rollback do old: PASS
- config bytes po rollback: PASS
- installed new manifest verify: PASS
- runtime bytecode count pozostaje 0 przy poprawnym `-B`/`PYTHONDONTWRITEBYTECODE=1`.

**Uwaga:** `63fae919...` to evidence z temp packaged smoke, nie automatycznie zatwierdzony live rollback target CT103. Live rollout ma swój osobny verified rollback gate.

### Packaged Hub smoke

Na fresh temp root, artifact only:

- install: PASS
- `/healthz`: PASS, protocol_version=1
- `/panel/`: HTTP 200
- CSP: PASS
- `Cache-Control: no-store`: PASS
- Policy Manager default: OFF
- panel auth default: OFF
- packaged Hub/Agent/Privileged CLIs: PASS
- post-runtime manifest: PASS
- exact public MCP surface: **10 tools**

Exact 10 MCP tools:

1. `audit_recent`
2. `host_capabilities`
3. `host_edit`
4. `host_exec`
5. `host_git`
6. `host_read`
7. `host_script_run`
8. `host_service`
9. `hosts_list`
10. `job_get`

Nie dodawaj publicznego Policy Manager MCP tool.

## 5. Najważniejszy CURRENT blocker / exact resume point

Controlled Rollout task `1218541907992144` został rozpoczęty **read-only**.

Ostatnie potwierdzone evidence z CT103/connected host `blackserv`:

- production current symlink/release: **`6926930081a2e57bef049aad4746801ee6500529`**
- Hub `/healthz`: PASS, protocol_version=1
- Agent + privileged helper: active
- current release strict manifest verification: PASS przy dozwolonym installed `venv` extra
- istniejący alternate release **`f083c04fbbfac4360c6689b117dd3430decc1e88` NIE jest valid rollback targetem**
- powód: strict verify FAIL na zmienionym `runtime/lib/python3.12/__pycache__/__future__.cpython-312.pyc`
- **żaden production switch/deploy nie został wykonany**
- task pozostaje fail-closed: **nie switchuj**, dopóki verified rollback target + backups + fleet/pilot checks nie są GREEN.

### NEXT SAFE ACTION — dokładnie stąd zacząć

1. Re-read Asana task `1218541907992144` i najnowsze komentarze (automation mogła dodać nowe evidence).
2. Re-read Git/PR i upewnij się, że nikt równolegle nie mutuje branch/prod.
3. Dokończ read-only preflight CT103:
   - current exact release + health,
   - public/internal MCP exact 10/10,
   - fleet 4/4 online **świeżo zweryfikować, nie zakładać z historii**,
   - wybór low-blast-radius pilot hosta,
   - ustalenie config/trust/current paths bez odczytywania sekretów.
4. Zrób backup config/trust/current release według canonical plan — backup może zawierać sekrety na hoście, ale **nie czytaj/nie wypisuj ich treści do chatu/Asana/logów**. Zapisz tylko ścieżkę, owner/mode, hash/metadata jeśli bezpieczne.
5. Ustanów **verified live rollback target**. `f083c04...` jest odrzucony. Nie zgaduj innego targetu.
6. Dopiero gdy rollback path jest rzeczywiście sprawny i wszystkie preflight gates są GREEN, zamknij preflight w Asana i przejdź do `Deploy Hub/shared support with mutations disabled`.
7. Hub/shared deploy ma pozostawić Policy Manager mutations OFF; old Agents muszą zostać online; MCP powierzchnia nadal exact 10.
8. Następnie jeden pilot Agent/helper → trust migration + attestation-only acceptance, **bez policy mutation na tym kroku**.
9. Dopiero potem harmless reversible restrictive mutation + matching fresh root attestation + rollback drill.

## 6. Hosty / endpointy / runtime

Known control-plane references:

- CT103 Hub: `192.168.1.200:8780`
- Hub public name: `https://hub.blackserv.eu`
- public MCP: `https://mcp.blackserv.eu/mcp`
- SentinelX connected host label: `blackserv`
- historycznie widoczne Sentinel_BS hosts: `franek`, `proxmox`, `os1`, `os2` — zawsze fresh verify online state.

Nie zakładaj, że IP/online state z dawnych handoffów jest aktualny, jeśli task wymaga fresh acceptance.

## 7. Jak używać narzędzi

### SentinelX — główne narzędzie host/repo

Preferowane do repo/host:

- `sentinel_script_run` do bounded bash/python, często `sudo=true` dla tego worktree;
- `sentinel_git` do structured diff/apply patch, gdy wygodne;
- `sentinel_exec` tylko dla allowlisted prostych komend;
- `sentinel_list_hosts` do fresh connected-host inventory.

Worktree ma nietypowe ownership/safe-directory zachowanie. `sentinel_script_run` + sudo jest sprawdzoną ścieżką.

Zawsze przed mutacją:

```bash
git status --short
git rev-parse HEAD
git rev-parse origin/feature/m5b-policy-manager
git rev-parse origin/main
```

Przed push: `git fetch`, sprawdź remote expected, nie nadpisuj cudzej równoległej pracy.

Stary proces pytest PID historycznie istnieje od 2026-09-13 (`tests/test_hub_cli.py ...`); ignoruj go, jeśli nie jest związany z bieżącym taskiem. Nie zabijaj procesów w ciemno.

### Asana

Asana jest **kanonicznym planem i evidence logiem**.

- `get_task` przed każdą aktualizacją taska;
- `get_tasks(section=...)` do kolejności;
- `add_comment` do evidence/manual findings;
- `update_tasks` do complete/notes/status;
- po pełnym PASS natychmiast re-read sekcji i następny incomplete task.

### GitHub

Repo private, Draft PR #1.

W nowym czacie użyj GitHub connector przez `api_tool`:

- `get_pr_info`
- update PR body/check exact head kiedy potrzebne
- review threads tylko gdy istnieją fresh actionable findings
- **nie czekaj na Codex quota** (owner override).

Nie merge/fast-forward main, dopóki canonical Controlled Rollout/publication milestone nie jest pełny GREEN.

### Automations — continuity

Cztery aktywne schedulery pozostają enabled aż do project completion lub jawnego owner command `wyłącz CTO Loop`:

- CTO Loop A `6aac0bd3b84c81918ac170e2c7ea3a16` — :00
- Watchdog A `6aac0d2622508191900af26d87960732` — :15
- CTO Loop B `6aac0be28324819193b30c15b2f1fcda` — :30
- Watchdog B `6aac0d33b8bc8191ab713339018049c5` — :45

Nominalnie co 15 min. Przed rozpoczęciem mutacji sprawdź `automations.peek` i Git/Asana, żeby nie ścigać się z aktywnym runem. Jeśli inny run aktywnie robi ten sam task — back off, zweryfikuj, potem kontynuuj.

### Superpowers / metodologia

Dla bugów i zmian kodu:

- `systematic-debugging` — root cause przed fixem;
- `test-driven-development` — RED musi faktycznie failować przed implementacją;
- `verification-before-completion` — świeże dowody po finalnej zmianie;
- nie twierdź PASS na podstawie starego runu po zmianie HEAD.

## 8. Security invariants — nie łamać

- zero plaintext secrets/tokens/private keys w chat, Asana, commitach, HANDOFF;
- nie czytaj credential stores tylko po to, żeby „sprawdzić” sekrety;
- policy mutation jest owner/origin/CSRF fail-closed;
- helper success sam w sobie **nie oznacza Applied** — potrzebna matching fresh root attestation;
- unknown/conflict nie może być pokazane jako Applied;
- exact 10 public MCP tools;
- brak CDN / `|safe` / browser-native confirm/prompt/alert w panelu;
- raw policy/signature reason/credentials nie do audit/log output;
- main i production tylko przez canonical gates + rollback-ready path;
- żadnego blind retry po niepewnym production write/switch.

## 9. Recent important commits

Od końca review cycles:

- `9afdff91...` — fix(policy): reconcile recovered audit unknowns (R33)
- `685260b7...` — docs: checkpoint m5b r33 final gate
- `0dafaa39...` — test(installer): isolate rollback handoff lock fixture
- `c0df6587...` — fix(release): strip mutable runtime bytecode
- `90b6f70c...` — docs: checkpoint release gate rc

Starsze R30–R32 są dokładnie opisane w `docs/HANDOFF.md`; nie trzeba ich odtwarzać z pamięci.

## 10. Najważniejsze pliki do przeczytania w nowym czacie

1. `docs/HANDOFF.md` — canonical history + latest checkpoints
2. **ten plik** `docs/SENTINEL_BS_START_DLA_NOWEGO_CHATU_2026-09-18.md`
3. `docs/superpowers/plans/2026-09-15-m5b-policy-manager.md`
4. `docs/superpowers/specs/2026-09-15-m5b-policy-manager-architecture.md`
5. `tools/build_release.py`, `tools/sentinel_bs_release.py`, `tools/install.py`
6. security/control paths:
   - `hub/sentinel_bs_hub/panel/auth.py`
   - `hub/sentinel_bs_hub/panel/policy_security.py`
   - `hub/sentinel_bs_hub/policy_control.py`
   - `hub/sentinel_bs_hub/mcp_server.py`
   - `hub/sentinel_bs_hub/mcp_tools.py`
   - `agent/sentinel_bs_agent/privileged.py`
   - `agent/sentinel_bs_agent/policy_trust.py`

## 11. Pierwsza wiadomość / komenda dla nowego czatu

Wklej/załącz ten plik i napisz:

> Przeczytaj cały plik startowy i `docs/HANDOFF.md`. Przejmujesz Sentinel_BS jako autonomiczny CTO. Najpierw fresh-check Asana Controlled Rollout, automations, Git local/origin/PR i bieżący production preflight. Nie czekasz na Codex. Kontynuujesz dokładnie od taska `Private-first preflight + backups + rollback target` i działasz `/loop /cto /minimal go`: po każdym PASS bierzesz następny kanoniczny task bez czekania na mnie. Nie mutuj production dopóki rollback target/backups/preflight nie są GREEN; żadnych sekretów w output.

## 12. Stan „czego jeszcze NIE mamy”

Nie uznawaj tych rzeczy za wykonane:

- verified live rollback target CT103 — **BRAK** (`f083c04...` FAIL verify)
- complete production config/trust backups dla controlled rollout — **BRAK / niepotwierdzone**
- fresh fleet 4/4 + selected pilot acceptance dla tego rollout — **BRAK / trzeba fresh verify**
- Hub/shared production deployment `c0df658...`/docs-successor — **NIE WYKONANY**
- pilot trust migration — **NIE WYKONANA**
- pilot attestation-only acceptance — **NIE WYKONANA**
- pilot restrictive mutation — **NIE WYKONANA**
- rollback drill live — **NIE WYKONANY**
- fleet trust rollout — **NIE WYKONANY**
- owner UI mutation enable — **NIE WYKONANY**
- main publication — **NIE WYKONANA**

**Resume point jest jednoznaczny: dokończyć `1218541907992144` fail-closed, zaczynając od verified rollback + backups + fresh fleet/pilot preflight.**
