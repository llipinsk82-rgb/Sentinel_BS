# Sentinel_BS — HANDOFF

Aktualizacja: 2026-09-12

## Stan

Projekt jest w fazie architektury/specyfikacji. Implementacja nie została jeszcze rozpoczęta.

Source of truth:

- repo: `llipinsk82-rgb/Sentinel_BS`
- branch: `main`
- design: `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`
- design commit: `441e314fce263ae898182be51b355551fa5ea03f`

## Decyzje zatwierdzone kierunkowo

- Jeden stabilny Sentinel_BS Hub w dedykowanym LXC na serwerze-matce Proxmox.
- ChatGPT/Codex łączy się wyłącznie do Huba przez `mcp.blackserv.eu`.
- Panel operatora: `hub.blackserv.eu`.
- Istniejący reverse proxy i jedno publiczne IP zostają wykorzystane.
- Hub ↔ agenty korzystają z istniejącej prywatnej sieci Proxmoxa; bez dodatkowego ZeroTier.
- Każdy host ma lekki agent inicjujący persistent outbound connection do Huba.
- Dodanie/restart/reload hosta nie może zmieniać schematu MCP ani wymagać nowego czatu.
- MCP toolset jest stały i przyjmuje `host_id`.
- Lokalny config agenta jest ostateczną polityką wykonania.
- Agent ma hot reload configu i dynamiczne capability updates.
- Enrollment jest jednorazowy; każdy host ma własny trwały `host_id` i credential.
- Proxmox ma bardziej restrykcyjny profil; destrukcyjne operacje nie są domyślnymi capabilities.
- Panel publiczny przez HTTPS ma być chroniony Cloudflare Access/SSO + MFA/passkey.
- Bridge'y pozostają równolegle do czasu udowodnienia stabilności Sentinel_BS.

## Dostęp do serwera-matki

SentinelX działa na hoście `blackserv.eu` / kernel `7.0.14-5-pve`, agent `0.11.18`.

Config SentinelX został świadomie przełączony na pełną autonomię administracyjną dla obecnych prac:

- `preferred_profile: full`,
- `file_ops / -> rw`,
- `sudo`/`sudo -i`,
- komendy Proxmox `pct`, `qm`, `pvesh`, `pvesm`,
- większe limity odczytu/listowania.

Zweryfikowano po restarcie agenta:

- reconnect w tej samej sesji ChatGPT działa,
- `sudo -i id -u` zwraca root,
- `sudo pvesh get /version` działa,
- `sudo pvesm status` działa,
- `sudo pct` i `sudo qm` są dostępne,
- structured edit ma `rw /`.

To jest ważny proof-of-concept dla Sentinel_BS: restart agenta nie usunął narzędzia MCP z aktywnego czatu.

## Automatyzacja /loop

Istnieje aktywne przypomnienie `Sentinel_BS Loop` uruchamiane co godzinę. Ma wracać do projektu, gdy praca zostanie przerwana, i kontynuować autonomicznie z najnowszego handoff/checkpointu. Jeśli jedynym blockerem jest decyzja/zgoda użytkownika albo krytyczne ryzyko, ma się zatrzymać i zgłosić blocker.

## Workflow CTO

Domyślnie: `/cto /loop /minimal /handoff` oraz krytyczna ocena `/roast`.

Przy implementacji:

1. inspect,
2. TDD / test,
3. implementacja,
4. retest,
5. `git diff --check`,
6. commit/push,
7. kontrolowany deploy,
8. health/verify,
9. rollback przy regresji,
10. aktualizacja HANDOFF.

Nie wdrażać niecommitowanego kodu jako docelowego stanu produkcji.

## Najbliższy krok

Design został zapisany i commitnięty. Zgodnie z procesem architektonicznym przed rozpoczęciem implementacji wymagana jest recenzja/akceptacja zapisanego speca. Po akceptacji należy przygotować implementation plan, a następnie rozpocząć M0: repo skeleton + shared protocol/schema + minimalny Hub/Agent ping.
