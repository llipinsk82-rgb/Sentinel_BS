from __future__ import annotations

import os
import shutil
import re
import stat

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable


def trusted_windows_executable(command: str) -> str | None:
    """Resolve a bare Windows name only within system/admin-owned install roots.

    Explicit absolute allowlist entries are handled by ConfigManager.
    The installer must ensure these roots and its PATH are admin-controlled.
    """
    if os.name != "nt" or Path(command).name != command:
        return None
    system_root = os.environ.get("SystemRoot")
    windows = Path(system_root).resolve(strict=False) if system_root else None
    roots = [
        Path(value).resolve(strict=False)
        for value in (
            os.environ.get("ProgramFiles"),
            os.environ.get("ProgramFiles(x86)"),
        )
        if value and Path(value).is_absolute()
    ]
    if windows is not None:
        roots.extend((windows / "System32", windows / "SysWOW64"))

    def trusted_directory(directory: Path) -> bool:
        return directory == windows or any(directory.is_relative_to(root) for root in roots)

    entries = [
        entry for entry in os.environ.get("PATH", "").split(os.pathsep)
        if entry and Path(entry).is_absolute()
        and trusted_directory(Path(entry).resolve(strict=False))
    ]
    found = shutil.which(command, path=os.pathsep.join(entries))
    if found is None:
        return None
    resolved = Path(found).resolve(strict=False)
    if not trusted_directory(resolved.parent):
        return None
    if resolved.suffix.lower() not in {".exe", ".com"}:
        return None
    return str(resolved)


class PolicyDenied(PermissionError):
    pass


def validate_local_windows_path(path: Path, *, deny_hardlinks: bool = True) -> None:
    """Restrict Windows file operations to conventional local filesystem paths."""
    if not re.fullmatch(r"[A-Za-z]:", path.drive) or not path.is_absolute():
        raise PolicyDenied("local drive path required")
    for part in path.parts[1:]:
        if (part in {".", ".."} or part.endswith((" ", ".")) or
                any(c in part for c in '<>:"|?*') or
                any(ord(c) < 32 for c in part) or
                re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])",
                             part.split(".")[0].rstrip(" "))):
            raise PolicyDenied("ambiguous or special Windows path denied")
    # Reject junctions, symlinks and other reparse points before canonicalizing.
    for component in [*reversed(path.parents), path]:
        try:
            info = component.lstat()
        except FileNotFoundError:
            continue
        if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise PolicyDenied("Windows reparse point denied")
        if deny_hardlinks and stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
            raise PolicyDenied("Windows hard-linked file denied")



@dataclass(frozen=True, slots=True)
class CommandRule:
    command: str
    allowed_subcommands: frozenset[str] | None = None
    privileged: bool = False
    executable_path: str | None = None
    allowed_argv: frozenset[tuple[str, ...]] | None = None

    def canonical(self) -> dict[str, object]:
        result = {
            "command": self.command,
            "allowed_subcommands": (
                sorted(self.allowed_subcommands)
                if self.allowed_subcommands is not None
                else None
            ),
            "privileged": self.privileged,
        }
        if self.allowed_argv is not None:
            result["allowed_argv"] = [list(x) for x in sorted(self.allowed_argv)]
        if self.executable_path is not None:
            result["executable_path"] = self.executable_path
        return result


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
    MUTATING_GIT_ACTIONS = frozenset({"add", "commit"})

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
        for rule in self.command_rules:
            if not self._matches_command(rule, values[0]):
                continue
            if rule.allowed_argv is not None:
                if tuple(values[1:]) not in rule.allowed_argv:
                    raise PolicyDenied("argument vector denied")
                return rule
            if rule.allowed_subcommands is None:
                return rule
            if len(values) >= 2 and values[1] in rule.allowed_subcommands:
                return rule
            raise PolicyDenied("subcommand denied")
        raise PolicyDenied("command denied")

    def authorize_exec(self, argv: Iterable[str]) -> None:
        self.resolve_exec_rule(argv)

    def authorize_script(self, interpreter: str) -> CommandRule:
        self.require_capability("script_run")
        for rule in self.command_rules:
            if not self._matches_command(rule, interpreter) or rule.allowed_subcommands is not None or rule.allowed_argv is not None:
                continue
            if rule.privileged:
                raise PolicyDenied("privileged script_run denied")
            return rule
        raise PolicyDenied("interpreter denied")

    @staticmethod
    def _matches_command(rule: CommandRule, value: str) -> bool:
        candidate = Path(value)
        if os.name != "nt":
            return candidate.name == rule.command
        if candidate.name.casefold() != rule.command.casefold():
            return False
        if candidate.is_absolute():
            if rule.executable_path is None:
                raise PolicyDenied("command path denied")
            try:
                resolved = candidate.resolve(strict=False)
            except OSError as exc:
                raise PolicyDenied("command path resolution failed") from exc
            if resolved != Path(rule.executable_path):
                raise PolicyDenied("command path denied")
        elif value != candidate.name:
            raise PolicyDenied("relative command path denied")
        return True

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
            if os.name == "nt":
                validate_local_windows_path(candidate)
            return candidate.resolve(strict=False)
        except OSError as exc:
            if isinstance(exc, PolicyDenied):
                raise
            raise PolicyDenied("path resolution failed") from exc

    @staticmethod
    def _inside(candidate: Path, root: Path) -> bool:
        return candidate == root or root in candidate.parents
