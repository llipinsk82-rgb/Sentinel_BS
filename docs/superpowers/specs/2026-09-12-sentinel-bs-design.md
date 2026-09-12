# Sentinel_BS — design architektury

Data: 2026-09-12
Status: design zatwierdzony kierunkowo, przed implementacją
Repo: `llipinsk82-rgb/Sentinel_BS`

## Cel

`Sentinel_BS` to wewnętrzny system BlackServ do zarządzania czterema hostami z ChatGPT/Codex i przez panel WWW. Kluczowy wymóg: restart, reload lub wymiana pojedynczego agenta nie może usuwać MCP z aktywnego czatu ani wymagać nowej sesji.

Zakres v1:

- 3 VPS/VM,
- serwer-matka Proxmox,
- 1 stabilny Hub MCP,
- 1 panel WWW,
- lekki agent na każdym zarządzanym hoście.

Poza zakresem v1: SaaS, multi-tenant, billing, marketplace, własny rozbudowany RBAC.

## Architektura

```text
ChatGPT / Codex
      |
      | HTTPS MCP
      v
mcp.blackserv.eu
      |
existing reverse proxy
      |
      v
+--------------------------------+
| Sentinel_BS Hub                |
| dedicated LXC on Proxmox       |
|                                |
| MCP endpoint                   |
| Host Registry                  |
| Job Broker                     |
| Auth                           |
| Audit Log                      |
| Web Panel                      |
+----------------+---------------+
                 |
                 | private BlackServ LAN
                 | outbound persistent agent channels
      +----------+----------+----------+
      |                     |          |
      v                     v          v
 Agent VPS1             Agent VPS2  Agent VPS3

                 + Agent Proxmox
```

Hub działa w osobnym lekkim LXC na Proxmoxie. Proxmox jest zarządzanym hostem, ale z ostrzejszą polityką niż VPS-y aplikacyjne.

Nie używamy ZeroTier między tymi hostami, bo istnieje prywatna sieć Proxmoxa. Publicznie wystawiamy wyłącznie HTTPS do Huba.

## Publiczne endpointy

- `https://mcp.blackserv.eu/mcp` — MCP dla ChatGPT/Codex.
- `https://hub.blackserv.eu` — panel operatora.

Obie subdomeny idą przez istniejący reverse proxy na jedynym publicznym IP.

Cloudflare Tunnel nie jest potrzebny w v1. Panel WWW ma być chroniony przez Cloudflare Access/SSO + MFA/passkey. Sam HTTPS nie jest traktowany jako wystarczająca ochrona.

## Stały kontrakt MCP

MCP ma host-agnostyczny zestaw narzędzi. Nie tworzymy `franek_exec`, `os2_exec` itd.

Rdzeń v1:

- `hosts_list()`
- `host_capabilities(host_id)`
- `host_exec(host_id, command, ...)`
- `host_script_run(host_id, interpreter, content, ...)`
- `host_read(host_id, path, ...)`
- `host_edit(host_id, path, operation, ...)`
- `host_service(host_id, service, action)`
- `host_git(host_id, operation, path, ...)`
- `job_get(job_id)`
- `audit_recent(...)`

Hosty i capabilities są dynamicznymi danymi. Lista narzędzi MCP pozostaje stała przez całe życie połączenia.

## Hub

### Technologia v1

- Python 3.12,
- FastAPI / ASGI,
- aktualny oficjalny SDK MCP,
- SQLite WAL,
- systemd,
- server-rendered HTML + HTMX/vanilla JS dla panelu.

Nie używamy Redis, Kafka, Celery ani Kubernetes w v1. Dla czterech hostów byłoby to zbędne.

Warstwa storage ma interfejs umożliwiający późniejszą migrację do PostgreSQL bez zmiany logiki domenowej.

### Moduły

- `hub/mcp/` — kontrakt MCP i routing.
- `hub/agents/` — sesje agentów i protokół połączenia.
- `hub/registry/` — host identity, status, capabilities.
- `hub/jobs/` — dispatch, timeouty, wyniki, deduplikacja.
- `hub/auth/` — auth MCP/panel/agent.
- `hub/audit/` — append-only log działań.
- `hub/web/` — panel WWW.
- `hub/storage/` — repozytoria danych.

Restart Huba nie jest potrzebny do dodania hosta ani zmiany jego konfiguracji.

## Agent

Agent działa jako `sentinel-bs-agent.service` pod dedykowanym użytkownikiem systemowym.

Nie uruchamiamy całego agenta jako root. Root jest dostępny wyłącznie przez jawne sudoers/helpery wymagane przez konkretną politykę hosta.

Pliki:

- `/etc/sentinel-bs/config.yaml` — lokalna polityka hosta.
- `/etc/sentinel-bs/identity.json` — trwała tożsamość i credential, mode `0600`.
- `/var/lib/sentinel-bs/` — runtime/cache/job state.
- journald — logi.

Agent egzekwuje politykę lokalnie. Hub może poprosić o operację, ale agent podejmuje ostateczną decyzję, czy jest dozwolona.

## Enrollment i tożsamość

Pierwsza instalacja używa jednorazowego enrollment tokenu wygenerowanego przez Hub.

Przepływ:

1. Operator generuje token w panelu lub CLI Huba.
2. Installer agenta dostaje URL Huba + token.
3. Agent wykonuje enrollment.
4. Hub tworzy trwały `host_id` (UUID) i indywidualny credential hosta.
5. Enrollment token jest natychmiast unieważniany.
6. Agent zapisuje identity lokalnie.
7. Każde następne połączenie używa wyłącznie credentialu hosta.

`host_id` jest trwałą logiczną tożsamością. `hostname`, IP i label mogą się zmieniać.

Przeniesienie identity na nową maszynę wymaga jawnego re-enrollment/rebind operatora.

## Kanał Agent ↔ Hub

Agent zawsze inicjuje połączenie outbound. Na zarządzanych hostach nie otwieramy portów administracyjnych.

Transport v1: persistent WebSocket over TLS po prywatnej sieci.

Typy wiadomości:

- `hello`
- `heartbeat`
- `capabilities_update`
- `job_dispatch`
- `job_ack`
- `job_progress`
- `job_result`
- `error`

Każda wiadomość zawiera wersję protokołu, `host_id`, `message_id`, opcjonalny `job_id`, timestamp i payload.

Reconnect używa exponential backoff + jitter. Po reconnect agent wysyła pełny `hello` z aktualnym capability hash i `config_revision`.

## Dynamiczne capabilities i hot reload

Agent reklamuje możliwości na podstawie lokalnego configu, np. exec, script_run, files, services, git, docker, proxmox, logs i playbooks/actions.

Zmiana `/etc/sentinel-bs/config.yaml`:

1. parse,
2. walidacja schematu,
3. budowa nowej polityki w pamięci,
4. atomowy swap polityki,
5. zwiększenie `config_revision`,
6. wysłanie `capabilities_update` do Huba.

Błędny config nie zabija agenta. Poprzednia polityka pozostaje aktywna, a błąd trafia do logów/panelu.

Dodanie nowego hosta to aktualizacja Host Registry, nie zmiana schematu MCP.

## Model polityki lokalnej

Przykład:

```yaml
agent:
  label: franek

allowed_commands:
  - git
  - systemctl
  - journalctl

file_ops:
  paths:
    - path: /opt/blackserv-ai
      access: rw
    - path: /var/log
      access: r

services:
  franek:
    unit: blackserv-franek.service
    actions: [status, restart, is-active]

features:
  git: true
  script_run: true
```

Prefixowa allowlista poleceń jest guardrailem, nie jedyną granicą bezpieczeństwa. Dla wysokiego ryzyka preferujemy strukturalne actions/helpery zamiast dowolnego `sudo bash -lc`.

### Profil Proxmox

Proxmox ma osobny, bardziej restrykcyjny profil.

Domyślne capability mogą obejmować inventory, status VM/LXC, kontrolowane start/restart, tworzenie LXC dla infrastruktury oraz snapshot/backup po jawnej polityce.

Operacje destrukcyjne (`pct destroy`, `qm destroy`, storage wipe, usuwanie backupów) nie są zwykłą domyślną capability.

## Jobs i odporność na reconnect

Hub jest właścicielem rekordu zadania.

Stany:

`QUEUED -> DISPATCHED -> RUNNING -> SUCCESS | FAILED | TIMED_OUT | CANCELLED`

Agent utrzymuje bounded cache ostatnich `job_id`, aby po reconnect nie wykonać ponownie nieidempotentnego zadania.

Po reconnect agent raportuje aktywne/ostatnie joby, a Hub rekoncyliuje stan. Mutujące zadania nie są automatycznie retryowane bez pewności idempotencji.

Długie zadania zwracają od razu `job_id`.

## Status hosta

Hub rozróżnia:

- `online`
- `reconnecting`
- `offline`
- `disabled`
- `revoked`

`reconnecting` ma krótki grace period, aby zwykły restart agenta nie wyglądał jak utrata hosta.

## Bezpieczeństwo

### Panel WWW

- Cloudflare Access/SSO przed aplikacją,
- MFA/passkey,
- jeden operator w v1,
- bez własnego multi-user RBAC,
- secure cookies,
- CSRF protection,
- session timeout,
- brak sekretów w logach.

### MCP

MCP ma osobny auth od panelu. Implementacja ma być zgodna z aktualnymi wymaganiami zdalnego MCP w ChatGPT/Codex w momencie wdrożenia. Nie projektujemy docelowego publicznego systemu wokół jednego statycznego tokenu.

### Agent

- indywidualny credential per host,
- revoke per host,
- brak wspólnego root tokenu,
- brak inbound management ports,
- lokalne egzekwowanie polityki,
- timeouty i limity outputu,
- sanity limits na transfer plików,
- redakcja sekretów w logach.

### Audit

Każda mutująca operacja zapisuje co najmniej: czas, actor/session identity, host_id, operation, bezpieczny skrót argumentów, job_id, wynik, duration i correlation id.

Nie logujemy haseł, tokenów, private keys ani pełnych secret-bearing payloadów.

## Panel WWW v1

Panel ma być operacyjny, nie dekoracyjny.

Widoki v1:

- Dashboard hostów: online/offline/reconnecting, label, hostname, IP, agent version, last heartbeat.
- Host details: capabilities, config revision, system info, ostatnie joby i błędy.
- Jobs: status/progress/output.
- Audit: filtrowanie po hoście i typie operacji.
- Enrollment: jednorazowy token + komenda instalacyjna.
- Host controls: disable/revoke/re-enable.

Pełny edytor YAML w panelu nie jest wymagany w pierwszym milestone. Najpierw stabilny Hub/Agent/MCP.

## Repo i pakowanie

Monorepo:

```text
Sentinel_BS/
  hub/
  agent/
  shared/
  installer/
  tests/
  docs/
  packaging/
```

Agent i Hub mają osobne entrypointy i pakiety, ale współdzielą wersjonowany protokół/schema w `shared/`.

Docelowo agent dostaje instalator one-line oraz pakiet `.deb`/systemd, aby wymiana VPS-a nie wymagała ręcznej konfiguracji aplikacji.

## Development i deploy

Source of truth: GitHub `llipinsk82-rgb/Sentinel_BS`.

Workflow:

1. implementacja w checkoutcie roboczym,
2. testy lokalne,
3. integration tests,
4. `git diff --check`,
5. commit/push,
6. kontrolowany deploy,
7. health verification,
8. rollback przy błędzie.

Nie wdrażamy niecommitowanego kodu jako docelowego stanu produkcji.

## Testy wymagane przed produkcją

- schema/config validation,
- policy enforcement,
- auth tests,
- enrollment single-use,
- duplicate/replayed job,
- reconnect,
- invalid-config hot reload,
- host add/remove bez restartu Huba,
- agent restart bez utraty MCP,
- Hub restart + reconnect agentów,
- timeout/output limits,
- path canonicalization / traversal,
- audit redaction,
- integracja z 2+ agentami jednocześnie.

Kluczowy test akceptacyjny:

> W aktywnym czacie ChatGPT restartujemy jednego agenta, zmieniamy jego config oraz dodajemy drugi host. Ten sam connector MCP nadal działa, a `hosts_list()` pokazuje aktualny stan bez otwierania nowego czatu.

## Kolejność milestone'ów

### M0 — bootstrap

- repo skeleton,
- CI lokalne/test runner bez zależności od GitHub Actions jako wymogu runtime,
- shared protocol/schema,
- minimalny Hub i agent ping.

### M1 — dynamiczny host plane

- enrollment,
- persistent connection,
- registry,
- heartbeat/reconnect,
- dynamic capabilities,
- host list.

### M2 — operacje

- exec/read/edit/service/git,
- jobs,
- policy enforcement,
- audit.

### M3 — MCP

- stabilny publiczny endpoint,
- auth,
- stały toolset,
- test aktywnego czatu z restartem/dodaniem hosta.

### M4 — panel WWW

- dashboard,
- host details,
- jobs,
- audit,
- enrollment,
- revoke/disable.

### M5 — packaging

- installer,
- `.deb`,
- systemd,
- upgrade/rollback,
- profile Proxmox + profile VPS.

## Zasady CTO

- YAGNI: nie budujemy warstw, których cztery hosty nie potrzebują.
- Bezpieczeństwo egzekwowane również lokalnie na agencie.
- Krytyczne destrukcyjne operacje wymagają jawnej, osobnej ścieżki.
- Każdy milestone kończy się testami i stanem możliwym do odtworzenia z Git.
- Bridge'y istnieją równolegle do czasu, aż Sentinel_BS udowodni równoważne lub lepsze zachowanie. Nie wyłączamy ich przedwcześnie.
