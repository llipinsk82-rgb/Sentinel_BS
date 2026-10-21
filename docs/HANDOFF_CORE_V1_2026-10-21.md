# Sentinel_BS — CORE v1 / OWNER RESET / 2026-10-21

> **KANONICZNY AKTUALNY HANDOFF.** Zastępuje plan rozbudowy M7/M7.1–9 i dawne niekończące się release gates. Dawne dokumenty przechowujemy wyłącznie jako historię techniczną. Źródło decyzji: właściciel podczas rozmowy 2026-10-21; Asana `Sentinel_BS — CTO Control Loop`, status `OWNER RESET — Sentinel_BS Core v1 / M7 STOP`.

## 0. Dlaczego nastąpił reset

Sentinel_BS jest **narzędziem do pracy ChatGPT nad pozostałymi projektami BlackServ**, a nie kolejnym projektem do samodzielnego niekończącego się rozwoju. Obsługuje prywatną, niewielką flotę jednego właściciela (Proxmox + VM/VPS + kontenery). SentinelX był punktem odniesienia **WYŁĄCZNIE co do UI, edytora YAML i praktycznych funkcji administracyjnych**, NIE wzorcem enterprise architektury security/compliance. Przerwać mechanizm: kolejne hardeningi -> kolejny Codex review -> kolejne risk gates -> brak funkcji na 3/4 hostów.

## 1. Niepodlegające negocjacji wymagania użytkownika

1. **Panel prosty jak SentinelX:** widok Hosts/Activity/Config, monitoring i czytelny pełny edytor YAML z przykładami w komentarzach; bez przytłaczającej konsoli JSON i bez kolejnych redesignów.
2. **Rzeczywista funkcjonalność administracyjna jak SentinelX:** exec/sudo, skrypty, odczyt/zapis/list/search/copy/move/delete, upload/download, Git, usługi/systemd, diagnostyka, logi, jobs/audit i prace nad kodem. Nadal wykorzystywać istniejące 10 MCP tools (hosts_list, host_capabilities, host_exec, host_script_run, host_read, host_edit, host_service, host_git, job_get, audit_recent). Nie rozpoczynać nowego frameworku.
3. **YAML per host jest czytelną deklaracją polityki działań**, z precyzyjną autoryzacją poleceń i ścieżek:
   - `sudo cp` pozwala tylko na `sudo cp`, nigdy automatycznie `sudo rm`, `sudo bash` lub `sudo *`. Dotyczy każdej komendy i argumentów/prefiksów.
   - `/opt: rw` pozwala działać w `/opt` i podkatalogach, `/etc: r` tylko czytać; `/: rw` jest świadomą decyzją o dostępie do całego drzewa FS, łącznie z montowaniami. Ochrona ścieżek musi być **rzeczywiście egzekwowana**, a nie deklaratywna. Uwzględnić symlinki, src/dst dla operacji plikowych i użycie `sudo cp`; nie obiecywać ogólnej izolacji dowolnych programów, jeśli jej nie ma.
   - Zmiana config przez edytor ma być prosta: walidacja -> backup -> atomowy zapis -> reload/restart tylko jeżeli konieczny. Nie wymagać podpisanej root attestation do SAMEGO PODGLĄDU YAML. Istniejące prawidłowe uwierzytelnianie i host authorization muszą pozostać; sam YAML nie uwierzytelnia zewnętrznego użytkownika.
4. **Trwałe MCP ChatGPT podczas restartu Agenta:** lista 10 narzędzi wystawiana przez stały Hub MCP NIE znika przy edycji YAML, restarcie, chwilowym offline czy reconnect pojedynczego Agenta. Operacje offline mają raportować `host_offline`, a Agent wrócić samoczynnie z tą samą tożsamością. Nie wymagać ponownego instalowania/łączenia MCP.
5. **Minimum niezbędnej infrastruktury dostępowej:** istniejący Hub/Agent/Cloudflare Access/autoryzacja, ograniczenia wykonywania, backup i cofnięcie zmian. Nie dodawać kolejnych ceremonii review, rotacji, maszyn stanów, procedur approvals ani produktowych gates bez konkretnego błędu.
6. **DONE oznacza produkcyjne 4/4 + realne wykorzystanie przez ChatGPT**, a nie liczbę unit testów czy funkcji na papierze. Nie blokować prac nad FRANKIEM i Panelem, czekając na SentinelX-off, gdy funkcje da się wykonywać.

## 2. Stan ZWERYFIKOWANY 2026-10-21

- Repo: `llipinsk82-rgb/Sentinel_BS`; aktywny PR #1 branch `feature/m5b-policy-manager`; production release `d0080e6ca7b0ed632dadf30e1de114dfc8a833e5`.
- Hub CT103: `http://192.168.1.200:8780/healthz` -> HTTP 200 `{"ok":true,"service":"sentinel-bs-hub","protocol_version":1}`.
- Panel authenticated browser pokazuje **4 online / 0 attention / 4 total**, wszyscy Agent `0.1.0`, release `d0080e6ca7b0`. LIVE telemetry jest świeża.
- **os1**: View/Edit config działa w praktyce (według właściciela). **os2, franek, proxmox**: błąd `Root-attested policy state is unavailable`, mimo online Agentów.
- **Proxmox**: `sentinel-bs-agent` active/running od 2026-10-07, NRestarts=0; `sentinel-bs-privileged.service/socket` active. Root metadata `sudo -n ls -l /etc/sentinel-bs` wykazała WYŁĄCZNIE `agent.env`, `config.yaml`, `identity.json`, **BRAK** `attestation.key`, `policy-authority.pub`, `host-id`. Kod `policy_trust.py` wymaga tych plików do podpisanej atestacji. Root przyczyna w Proxmox POTWIERDZONA. Taki sam brak na os2/franek to HIPOTEZA do sprawdzenia, nie fakt.
- Wszystkie `config/production/{os1,os2,franek,proxmox}.yaml` mają ograniczone polecenia; `script_run: false`. W repo `LocalPolicy.resolve_exec_rule` weryfikuje prefiksy `argv`, ale `OperationExecutor._exec` po autoryzacji komendy nie przechodzi przez `file_ops.paths` dla argumentów arbitralnej komendy. **Realna luka względem życzenia właściciela**. Rozdzielić `host_edit`/structured files (path policy) od ogólnych programów, przy których ograniczenie ścieżek może wymagać konkretnego bounded adaptera / OS containment.
- W bieżącym ChatGPT tool session Sentinel_BS MCP NIE jest zainstalowany jako dostawca 10 tools; dostępne SentinelX (Proxmox) i BlackServ Bridge VM101/VM102. Nie twierdzić, że native MCP działa bez testu.
- Dokumentacja `docs/HANDOFF.md` ma około 500k znaków i historyczne sprzeczne checkpointy; NIE kontynuować starego M7 na podstawie archiwalnego akapitu.
- Dostępny Codex CLI na VM101 przez BS Bridge: **należy sprawdzić rzeczywistą dostępność/auth w tej sesji, używać równolegle do implementacji/review**; nie obiecywać pracy ChatGPT w tle pomiędzy wiadomościami.

## 3. Jedyny plan wykonawczy / nie zwiększać zakresu

**P0-A. YAML 4/4:** os1 punkt referencyjny; ustalić brak trust i stan na os2/franek; dla Proxmox brak trust potwierdzony. Naprawić prosty, autoryzowany View/Edit canonical YAML na wszystkich hostach, bez wymogu podpisanej atestacji do odczytu; zachować walidację oraz backup przy zapisie. Test prawdziwy 4/4, a nie tylko unit test.

**P0-B. Per-command + per-path:** zachować `sudo cp` jako pojedynczy jawny prefiks, zabronić `sudo rm`. Zweryfikować path boundaries `/opt` vs `/etc` oraz `/`, symlink escaping, źródło/cel `cp`, przeprowadzić allow/deny testy. Nie dodawać fałszywej gwarancji ochrony dowolnych narzędzi. Rozwiązanie ma być minimalne, jawnie opisane.

**P1-C. MCP reconnect/availability:** test stałości 10 tools w ChatGPT po YAML save i restart Agenta, auto reconnect, same host_id, błędy `host_offline` dla operacji, bez resetu MCP. Naprawić integrację jeśli brakuje.

**P1-D. Wykonać realistyczną macierz:** 4 hosty, exec, files, systemd, Git, jobs/audit, read/write (tylko w sandbox/odwracalnie), deny checks. Żadnego ryzykownego PROD apply bez backup/rollback.

**P1-E. Ukończyć:** krótki zbiorczy handoff (ten plik), commit/push, Asana PASS tylko z dowodem i przejść do FRANEK/Panel. SentinelX pozostaje fallback aż do REAL PASS; demontaż osobną decyzją.

## 4. Równoległy Codex CLI VM101

- CTO bierze Asana/spec, diagnostykę/odbiór, niekolidujący wycinek kodu i testy.
- Codex CLI VM101 ma działać równolegle jako implementator i niezależny reviewer: każda delegacja z **konkretnym plikiem/zadaniem, oddzielną gałęzią/worktree, poleceniem testu i wymogiem commit/HANDOFF**; nie może wykonywać automatycznych deploy/prod mutacji.
- Logować status `PASSED/FAILED/BLOCKED` z SHA, ścieżką, dokładną komendą i dowodem testu. Po limicie rozmowy nowy czat odczytuje ten plik, Asana i Git HEAD zamiast zaczynać M7.
- Repo repo-source na VM101 trzeba zidentyfikować i oddzielić od produkcyjnego `/opt/sentinel-bs/current`. Bridge ogranicza workspace; nie wychodzić poza autoryzowany sandbox.

## 5. Definicja końca i reguły ochrony czasu

- `DONE` gdy **4/4** podgląd i edycja YAML, operacje administracyjne i polityka allow/deny działają oraz ChatGPT ma trwałe 10 MCP tools mimo restartu Agentów. Rzeczywiste testy zastępują dziesiątki rund recenzji.
- Zero nowych frameworków, polityk właściciela, funkcji bez zgłoszonej potrzeby. Tylko naprawa P0 i P1.
- Istniejące uwierzytelnianie i egzekwowanie polityk zachować; nie robić dowolnego shell sudo.
- Postęp aktualizować w Asana `1218541828246152`; szczególnie CORE tasks z 2026-10-21.
- Jeżeli wykryty blocker autoryzacji UI lub niedostępna sesja narzędzi, podać konkretny blocker zamiast przepychać obejście lub dopisywać procedury.

**Kierunek narzucony przez właściciela 2026-10-21: Sentinel_BS nie jest celem; ma odblokować rozwój FRANKA i reszty BlackServ.**
