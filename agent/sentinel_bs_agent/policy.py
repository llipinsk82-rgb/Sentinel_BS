from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import shlex
from typing import Iterable


class PolicyDenied(PermissionError):
    pass


@dataclass(frozen=True, slots=True)
class CommandRule:
    command: str
    allowed_subcommands: frozenset[str] | None = None
    privileged: bool = False

    def canonical(self) -> dict[str, object]:
        return {
            "command": self.command,
            "allowed_subcommands": (
                sorted(self.allowed_subcommands)
                if self.allowed_subcommands is not None
                else None
            ),
            "privileged": self.privileged,
        }

    def argv_prefixes(self) -> tuple[tuple[str, ...], ...]:
        if self.allowed_subcommands is None:
            return ((self.command,),)
        return tuple(
            (self.command, *shlex.split(suffix))
            for suffix in sorted(self.allowed_subcommands)
        )

    def match_length(self, argv: Iterable[str]) -> int | None:
        values = tuple(argv)
        if not values or values[0] != self.command:
            return None
        matches = [
            len(prefix)
            for prefix in self.argv_prefixes()
            if len(values) >= len(prefix) and values[: len(prefix)] == prefix
        ]
        return max(matches) if matches else None


@dataclass(frozen=True, slots=True)
class FileRule:
    path: Path
    access: str

    def canonical(self) -> dict[str, str]:
        return {"path": str(self.path), "access": self.access}


@dataclass(frozen=True, slots=True)
class ServiceRule:
    name: str
    unit: str
    actions: frozenset[str]
    privileged: bool = False

    def canonical(self) -> dict[str, object]:
        return {
            "name": self.name,
            "unit": self.unit,
            "actions": sorted(self.actions),
            "privileged": self.privileged,
        }


@dataclass(frozen=True, slots=True)
class PolicyLimits:
    max_timeout_seconds: int = 120
    max_output_bytes: int = 65536
    max_read_bytes: int = 262144
    max_write_bytes: int = 262144
    max_parallel_jobs: int = 2
    job_cache_size: int = 128

    def canonical(self) -> dict[str, int]:
        return {
            "max_timeout_seconds": self.max_timeout_seconds,
            "max_output_bytes": self.max_output_bytes,
            "max_read_bytes": self.max_read_bytes,
            "max_write_bytes": self.max_write_bytes,
            "max_parallel_jobs": self.max_parallel_jobs,
            "job_cache_size": self.job_cache_size,
        }


@dataclass(frozen=True, slots=True)
class LocalPolicy:
    capabilities: frozenset[str] = field(default_factory=frozenset)
    command_rules: tuple[CommandRule, ...] = ()
    file_rules: tuple[FileRule, ...] = ()
    service_rules: tuple[ServiceRule, ...] = ()
    limits: PolicyLimits = field(default_factory=PolicyLimits)

    READ_ONLY_GIT_ACTIONS = frozenset({"status", "diff", "log", "rev-parse"})
    MUTATING_GIT_ACTIONS = frozenset({"add", "commit", "apply-patch"})

    def canonical(self) -> dict[str, object]:
        return {
            "capabilities": sorted(self.capabilities),
            "command_rules": [rule.canonical() for rule in self.command_rules],
            "file_rules": [rule.canonical() for rule in self.file_rules],
            "service_rules": [rule.canonical() for rule in self.service_rules],
            "limits": self.limits.canonical(),
        }

    def require_capability(self, capability: str) -> None:
        if capability not in self.capabilities:
            raise PolicyDenied(f"capability not enabled: {capability}")

    def resolve_exec_rule(self, argv: Iterable[str]) -> CommandRule:
        self.require_capability("exec")
        values = list(argv)
        if not values or not values[0].strip():
            raise PolicyDenied("empty command")

        if "host_admin_v1" in self.capabilities:
            # Bare names only. Retain the helper's system PATH and argument-vector execution.
            if not re.fullmatch(r"[A-Za-z0-9_+][A-Za-z0-9_.+-]{0,127}", values[0]):
                raise PolicyDenied("command path denied")
            return CommandRule(values[0], privileged=True)

        matches = [
            (match_length, rule)
            for rule in self.command_rules
            if (match_length := rule.match_length(values)) is not None
        ]
        if matches:
            return max(matches, key=lambda item: item[0])[1]

        command = Path(values[0]).name
        for rule in self.command_rules:
            if rule.command != command:
                continue
            if values[0] != rule.command:
                if rule.privileged:
                    raise PolicyDenied("privileged command path denied")
                raise PolicyDenied("command path denied")
            raise PolicyDenied("subcommand denied")
        raise PolicyDenied("command denied")

    def authorize_exec(self, argv: Iterable[str]) -> None:
        self.resolve_exec_rule(argv)

    def authorize_cp_paths(self, argv: Iterable[str], rule: CommandRule) -> None:
        """Authorize filesystem operands for an explicitly allowed cp command.

        This intentionally covers only rules which explicitly name ``cp`` (or
        ``sudo cp``).  It is not a general filesystem sandbox for host_exec.
        """
        values = tuple(argv)
        if rule.command == "cp" and values[:1] == ("cp",):
            operands = values[1:]
        elif (
            rule.command == "sudo"
            and any(prefix[:2] == ("sudo", "cp") for prefix in rule.argv_prefixes())
            and values[:2] == ("sudo", "cp")
        ):
            operands = values[2:]
        else:
            return

        sources, destination = self._parse_cp_operands(operands)
        for source in sources:
            self.authorize_read(source)
        self.authorize_write(destination)
        if Path(destination).is_dir():
            for source in sources:
                self.authorize_write(Path(destination) / Path(source).name)

    @staticmethod
    def _parse_cp_operands(operands: tuple[str, ...]) -> tuple[tuple[str, ...], str]:
        """Parse the bounded cp forms whose filesystem operands we enforce.

        Accept only GNU cp switches which either have no operand or the
        target-directory switch.  Unknown switches and relative operands are
        denied rather than guessed about.
        """
        positionals: list[str] = []
        target_directory: str | None = None
        index = 0
        options = True
        short_without_argument = frozenset("adfHiLlnPpRrsuvxTZ")
        long_without_argument = frozenset(
            {
                "--archive",
                "--attributes-only",
                "--backup",
                "--copy-contents",
                "--context",
                "--debug",
                "--dereference",
                "--force",
                "--interactive",
                "--link",
                "--no-clobber",
                "--no-dereference",
                "--no-preserve",
                "--no-target-directory",
                "--one-file-system",
                "--preserve",
                "--recursive",
                "--remove-destination",
                "--reflink",
                "--sparse",
                "--strip-trailing-slashes",
                "--symbolic-link",
                "--update",
                "--verbose",
            }
        )
        long_with_value = frozenset(
            {"--backup", "--context", "--preserve", "--reflink", "--sparse", "--suffix", "--update"}
        )

        while index < len(operands):
            value = operands[index]
            if options and value == "--":
                options = False
            elif options and value.startswith("--"):
                option, separator, option_value = value.partition("=")
                if option == "--target-directory":
                    if separator:
                        target_directory = option_value
                    else:
                        index += 1
                        if index >= len(operands):
                            raise PolicyDenied("cp target directory is missing")
                        target_directory = operands[index]
                elif option in long_without_argument and not separator:
                    pass
                elif option in long_with_value and separator and option_value:
                    pass
                else:
                    raise PolicyDenied("cp option denied")
            elif options and value.startswith("-") and value != "-":
                short = value[1:]
                if "t" in short:
                    target_index = short.index("t")
                    if any(letter not in short_without_argument - {"t"} for letter in short[:target_index]):
                        raise PolicyDenied("cp option denied")
                    target_directory = short[target_index + 1 :]
                    if not target_directory:
                        index += 1
                        if index >= len(operands):
                            raise PolicyDenied("cp target directory is missing")
                        target_directory = operands[index]
                elif not short or any(letter not in short_without_argument for letter in short):
                    raise PolicyDenied("cp option denied")
            else:
                positionals.append(value)
            index += 1

        if target_directory is not None:
            if not positionals:
                raise PolicyDenied("cp source is missing")
            sources = tuple(positionals)
            destination = target_directory
        else:
            if len(positionals) < 2:
                raise PolicyDenied("cp requires source and destination")
            sources = tuple(positionals[:-1])
            destination = positionals[-1]

        if not all(Path(path).is_absolute() for path in (*sources, destination)):
            raise PolicyDenied("cp paths must be absolute")
        return sources, destination

    def authorize_script(self, interpreter: str) -> None:
        self.require_capability("script_run")
        if "host_admin_v1" in self.capabilities:
            if not re.fullmatch(r"[A-Za-z0-9_+][A-Za-z0-9_.+-]{0,127}", interpreter):
                raise PolicyDenied("interpreter path denied")
            return
        command = Path(interpreter).name
        for rule in self.command_rules:
            if rule.command != command or rule.allowed_subcommands is not None:
                continue
            if interpreter != rule.command:
                raise PolicyDenied("interpreter path denied")
            if rule.privileged:
                raise PolicyDenied("privileged script_run denied")
            return
        raise PolicyDenied("interpreter denied")

    def authorize_read(self, path: str | Path) -> Path:
        self.require_capability("files")
        return self._authorize_path(path, write=False)

    def authorize_write(self, path: str | Path) -> Path:
        self.require_capability("files")
        return self._authorize_path(path, write=True)

    def _authorize_path(self, path: str | Path, *, write: bool) -> Path:
        candidate = self._resolve_candidate(path)
        for rule in self.file_rules:
            if write and rule.access != "rw":
                continue
            if self._inside(candidate, rule.path):
                return candidate
        raise PolicyDenied("write path denied" if write else "path denied")

    def resolve_service_rule(self, name: str, action: str) -> ServiceRule:
        self.require_capability("services")
        if "host_admin_v1" in self.capabilities:
            actions = frozenset({"status", "start", "stop", "restart", "is-active", "is-enabled", "reload"})
            if action not in actions:
                raise PolicyDenied("service action denied")
            unit = next((r.unit for r in self.service_rules if r.name == name), name)
            if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@:+-]{0,255}", unit):
                raise PolicyDenied("invalid service name")
            return ServiceRule(name, unit, actions, privileged=True)
        for rule in self.service_rules:
            if rule.name == name:
                if action not in rule.actions:
                    raise PolicyDenied("service action denied")
                return rule
        raise PolicyDenied("service denied")

    def resolve_service(self, name: str, action: str) -> str:
        return self.resolve_service_rule(name, action).unit

    def authorize_git(self, repo_path: str | Path, action: str) -> Path:
        self.require_capability("git")
        if action in self.READ_ONLY_GIT_ACTIONS:
            return self._authorize_path(repo_path, write=False)
        if action in self.MUTATING_GIT_ACTIONS:
            return self._authorize_path(repo_path, write=True)
        raise PolicyDenied("git action denied")

    @staticmethod
    def _resolve_candidate(path: str | Path) -> Path:
        candidate = Path(path)
        if not candidate.is_absolute():
            raise PolicyDenied("path must be absolute")
        try:
            return candidate.resolve(strict=False)
        except OSError as exc:
            raise PolicyDenied("path resolution failed") from exc

    @staticmethod
    def _inside(candidate: Path, root: Path) -> bool:
        return candidate == root or root in candidate.parents
