from __future__ import annotations

import yaml
import json
from pydantic import ValidationError

from sentinel_bs_shared.config_yaml import render_command_rule_items, render_minimal_agent_config
from sentinel_bs_shared.policy_control import AgentConfigV1

_MAX_CONFIG_BYTES = 1024 * 1024


class ConfigEditorError(ValueError):
    def __init__(self, public_message: str, *, path: str | None = None) -> None:
        self.public_message = public_message
        self.path = path
        message = public_message if path is None else f"{public_message} ({path})"
        super().__init__(message)


class _UniqueKeySafeLoader(yaml.SafeLoader):
    pass


class _IndentedSafeDumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


def _construct_unique_mapping(loader, node, deep=False):
    loader.flatten_mapping(node)
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            if key in mapping:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key: {key!r}",
                    key_node.start_mark,
                )
        except TypeError as exc:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "found unhashable mapping key",
                key_node.start_mark,
            ) from exc
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _validation_path(exc: ValidationError) -> str | None:
    errors = exc.errors(include_url=False, include_context=False, include_input=False)
    if not errors:
        return None
    loc = errors[0].get("loc", ())
    if not loc:
        return None
    return ".".join(str(part) for part in loc)


def parse_config_yaml(raw: str) -> AgentConfigV1:
    try:
        raw_size = len(raw.encode("utf-8"))
    except (AttributeError, UnicodeError) as exc:
        raise ConfigEditorError("Invalid config") from exc
    if raw_size > _MAX_CONFIG_BYTES:
        raise ConfigEditorError("Config is too large")

    try:
        decoded = yaml.load(raw, Loader=_UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        raise ConfigEditorError("Invalid YAML") from exc

    try:
        return AgentConfigV1.model_validate({} if decoded is None else decoded)
    except ValidationError as exc:
        path = _validation_path(exc)
        # Report the specific common operator error without exposing input or secrets.
        errors = exc.errors(include_url=False, include_context=False, include_input=False)
        if path == "allowed_commands" and errors and errors[0].get("msg") == "Value error, duplicate command rule":
            raise ConfigEditorError("Duplicate command rule: remove the repeated entry", path=path) from exc
        raise ConfigEditorError("Invalid config", path=path) from exc
    except (ValueError, TypeError) as exc:
        raise ConfigEditorError("Invalid config") from exc



def build_config_summary(config: AgentConfigV1) -> dict[str, object]:
    commands: list[str] = []
    for rule in config.allowed_commands:
        for item in render_command_rule_items(rule):
            if isinstance(item, str):
                commands.append(item)
                continue
            command = str(item.get("command") or "")
            subcommands = item.get("allowed_subcommands")
            if isinstance(subcommands, list) and subcommands:
                commands.extend(f"{command} {subcommand}" for subcommand in subcommands)
            elif command:
                commands.append(command)

    return {
        "commands": tuple(commands),
        "paths": tuple(
            {
                "path": rule.path,
                "access": "read / write" if rule.access == "rw" else "read",
            }
            for rule in config.file_ops.paths
        ),
        "services": tuple(
            {
                "name": name,
                "unit": rule.unit,
                "actions": tuple(rule.actions),
            }
            for name, rule in config.services.items()
        ),
        "playbooks": tuple(
            {
                "name": name,
                "description": playbook.description,
            }
            for name, playbook in config.playbooks.items()
        ),
    }


# Wspolny katalog podpowiedzi dla wszystkich hostow. Sekcje z # sa wylaczone.
# Lista nie nadaje uprawnien; faktyczne granty pochodza z AgentConfigV1.
_COMMAND_MENU = (
    ("HOST / DIAGNOSTYKA", (
        ("hostname", "nazwa hosta"), ("uptime", "obciazenie"), ("df", "dyski"),
        ("du", "rozmiar katalogow"), ("free", "RAM"), ("pwd", "katalog"),
        ("whoami", "uzytkownik"), ("id", "UID/grupy"), ("ps", "procesy"),
        ("pgrep", "wyszukaj proces"), ("lsof", "otwarte pliki"),
    )),
    ("PLIKI / ODCZYT", (
        ("ls", "wyswietl katalog"), ("tree", "drzewo katalogow"),
        ("cat", "czytaj plik"), ("head", "poczatek pliku"), ("tail", "koniec pliku"),
        ("grep", "szukaj tekstu"), ("find", "szukaj plikow"), ("stat", "metadane"),
        ("realpath", "kanoniczna sciezka"), ("diff", "roznice"), ("sort", "sortowanie"),
        ("wc", "zliczanie"), ("jq", "filtr JSON"), ("sed", "transformacja"),
        ("awk", "filtr tekstu"),
    )),
    ("PLIKI / ZAPIS", (
        ("cp", "kopiuj (kontrola src/dst w obslugiwanych formach)"),
        ("touch", "nowy plik"), ("mkdir", "nowy katalog"),
        ("mv", "przenies plik"), ("tee", "zapis tekstu"),
        ("rm", "USUWANIE"), ("chmod", "prawa pliku"),
        ("chown", "wlasciciel"), ("ln", "dowiazanie"),
    )),
    ("KOD / TESTY", (
        ("git", "repozytoria"), ("python3", "kod Pythona"), ("pytest", "testy"),
        ("ruff", "lint"), ("pip3", "pakiety Pythona"), ("make", "build"),
        ("node", "Node.js"), ("npm", "pakiety JS"), ("npx", "narzedzia JS"),
        ("uv", "Python env"), ("bash", "pelna powloka"), ("sh", "powloka"),
    )),
    ("SIEC / USLUGI", (
        ("journalctl", "logi"), ("systemctl", "zarzadzaj systemd"),
        ("ip", "interfejsy/trasy"), ("ss", "porty"), ("ping", "lacznosc"),
        ("curl", "HTTP"), ("wget", "pobieranie"), ("dig", "DNS"),
        ("nslookup", "DNS"), ("ssh", "zdalne polaczenie"), ("scp", "transfer"),
        ("rsync", "synchronizacja"), ("docker", "kontenery"), ("apt", "pakiety"),
    )),
    ("SUDO / ODDZIELNE ZEZWOLENIA", (
        ("sudo", "UWAGA: szerokie uprawnienie; nie dodawaj ponownie, jesli juz aktywne"),
        ("sudo cp", "tylko cp, NIE dowolne sudo"),
        ("sudo mkdir", "root tworzy katalog"), ("sudo mv", "root przenosi"),
        ("sudo rm", "root USUWA"), ("sudo chown", "root zmienia wlasciciela"),
        ("sudo chmod", "root zmienia prawa"),
        ("sudo systemctl", "root zarzadza systemd"),
        ("sudo apt", "root instaluje pakiety"),
        ("sudo bash", "NIEBEZPIECZNE: pelna powloka root"),
        ("sudo python3", "NIEBEZPIECZNE: dowolny kod root"),
    )),
)


def _yaml_lines(value: object, indent: int = 0) -> list[str]:
    rendered = yaml.dump(
        value, Dumper=_IndentedSafeDumper, sort_keys=False,
        allow_unicode=True, default_flow_style=False,
    )
    return [(" " * indent) + line for line in rendered.rstrip("\n").split("\n")]


def render_annotated_config(config: AgentConfigV1) -> str:
    """Readable editable YAML, with an always-present comment toggle menu.

    Saving can normalize the underlying stored YAML, so hints are reconstructed
    from the validated model each time; enabled options reflect actual grants.
    """
    minimal = render_minimal_agent_config(config)
    label = config.agent.label
    lines = [
        "# ============================================================================",
        "# SENTINEL_BS - KONFIGURACJA HOSTA",
        "# ============================================================================",
        "# WLACZ opcje: usun '# ' przed linia. WYLACZ: dodaj '# '.",
        "# Wpisy po znaku # sa komentarzami i NIE nadaja uprawnien.",
        "# UWAGA: file_ops.paths chroni operacje plikowe i obslugiwane formy cp;",
        "# inne polecenia exec oraz script_run NIE tworza sandboxa katalogow.",
        "# Interpreter uruchamia kod z uprawnieniami przypisanymi przez polityke.",
        "",
        "agent:",
        f"  label: {json.dumps(label, ensure_ascii=False)}" if label else "  label: null",
        "",
        "# --- DOZWOLONE POLECENIA (host_exec) ---",
        "allowed_commands:",
    ]
    command_items = minimal.get("allowed_commands", [])
    if not command_items:
        lines[-1] = "allowed_commands: []"  # Remove [] before enabling first command.
    active_strings = [item for item in command_items if isinstance(item, str)]
    structured = [item for item in command_items if isinstance(item, dict)]
    handled: set[str] = set()
    for section, items in _COMMAND_MENU:
        lines.extend(["", "  # --- " + section + " ---"])
        for command, description in items:
            present = command in active_strings
            if present:
                handled.add(command)
            entry = _yaml_lines([command], indent=2)[0]
            lines.append(
                (entry if present else "  # " + entry[2:])
                + ("  # " if present else "  # OFF | ") + description
            )
    other_commands = [value for value in active_strings if value not in handled]
    if other_commands:
        lines.extend(["", "  # --- DODATKOWE KOMENDY WLACZONE NA TYM HOSCIE ---"])
        for command in other_commands:
            lines.extend(_yaml_lines([command], indent=2))
    if structured:
        lines.extend(["", "  # --- REGULY STRUKTURALNE (np. pct/qm) ---"])
        lines.extend(_yaml_lines(structured, indent=2))
    lines.extend([
        "",
        "# --- SCIEZKI: r = odczyt, rw = odczyt/zapis ---",
        "# /opt oznacza /opt i podkatalogi; / oznacza caly system plikow.",
        "# Opcjonalna sciezka na jednej linii: usun '# ' z calego wiersza.",
        "file_ops:",
        "  paths:",
    ])
    paths = [rule.model_dump(mode="json") for rule in config.file_ops.paths]
    if not paths:
        lines[-1] = "  paths: []"  # Remove [] before enabling first path.
    for rule in sorted(paths, key=lambda x: (x["access"] != "rw", x["path"])):
        lines.extend(_yaml_lines([rule], indent=4))
    existing_paths = {rule["path"] for rule in paths}
    for path, desc in (
        ("/", "CALY dysk i mounty"),
        ("/root", "konto administratora"),
        ("/tmp", "pliki tymczasowe"),
        ("/home", "wszystkie katalogi domowe"),
        ("/var/lib", "dane aplikacji"),
    ):
        if path not in existing_paths:
            lines.append(f"    # - {{path: {path}, access: rw}}  # OFF | {desc}")
    lines.extend([
        "",
        "# --- USLUGI (host_service): tylko zdefiniowane nazwy i akcje ---",
        "services:",
    ])
    if not config.services:
        lines[-1] = "services: {}"
    for name, rule in config.services.items():
        lines.extend(_yaml_lines({name: rule.model_dump(mode="json")}, indent=2))
    for name, unit in (
        ("nginx", "nginx.service"), ("docker", "docker.service"),
        ("postgresql", "postgresql.service"),
    ):
        if name not in config.services:
            lines.extend([
                f"  # {name}:  # OFF | odkomentuj kompletne cztery linie, jesli usluga istnieje",
                f"  #   unit: {unit}",
                "  #   actions: [status, is-active, restart]",
                "  #   privileged: true",
            ])
    lines.extend([
        "",
        "# --- FUNKCJE (prawa z YAML; 10 narzedzi MCP pozostaje stalych) ---",
        "# host_admin_v1: true daje pelne uprawnienia hosta dla wlaczonych operacji.",
        "# Skrypty dzialaja jako konto Agenta lub jako root z host_admin_v1.",
        "features:",
    ])
    lines.extend(_yaml_lines(config.features.model_dump(mode="json"), indent=2))
    lines.extend(["", "# --- LIMITY ZADAN I TRANSFERU ---", "limits:"])
    lines.extend(_yaml_lines(config.limits.model_dump(mode="json"), indent=2))
    if config.playbooks:
        lines.extend(["", "# --- PLAYBOOKS (instrukcje dla modelu, nie granty) ---", "playbooks:"])
        lines.extend(_yaml_lines({k: v.model_dump(mode="json") for k, v in config.playbooks.items()}, indent=2))
    lines.extend(["", "# --- POBIERANIE: zaufane hosty file_url ---", "security:"])
    lines.extend(_yaml_lines(config.security.model_dump(mode="json"), indent=2))
    return "\n".join(lines) + "\n"
