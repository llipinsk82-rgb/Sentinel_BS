from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


class ConfigError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class AgentConfigSnapshot:
    label: str | None
    capabilities: list[str]
    capabilities_hash: str
    revision: int


class ConfigManager:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._snapshot: AgentConfigSnapshot | None = None

    @property
    def snapshot(self) -> AgentConfigSnapshot | None:
        return self._snapshot

    def load(self) -> AgentConfigSnapshot:
        try:
            raw = yaml.safe_load(self.path.read_text(encoding="utf-8"))
            label, capabilities = self._validate(raw)
        except ConfigError:
            raise
        except Exception as exc:
            raise ConfigError("invalid agent config") from exc

        canonical = json.dumps(
            {"label": label, "capabilities": capabilities},
            sort_keys=True,
            separators=(",", ":"),
        )
        capabilities_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

        if (
            self._snapshot is not None
            and self._snapshot.capabilities_hash == capabilities_hash
        ):
            return self._snapshot

        revision = 1 if self._snapshot is None else self._snapshot.revision + 1
        snapshot = AgentConfigSnapshot(
            label=label,
            capabilities=capabilities,
            capabilities_hash=capabilities_hash,
            revision=revision,
        )
        self._snapshot = snapshot
        return snapshot

    @staticmethod
    def _validate(raw: Any) -> tuple[str | None, list[str]]:
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise ConfigError("config root must be a mapping")

        agent = raw.get("agent", {})
        features = raw.get("features", {})
        if not isinstance(agent, dict) or not isinstance(features, dict):
            raise ConfigError("agent and features must be mappings")

        label = agent.get("label")
        if label is not None:
            if not isinstance(label, str) or not label.strip():
                raise ConfigError("agent.label must be a non-empty string")
            label = label.strip()

        capabilities: list[str] = []
        for name, enabled in features.items():
            if not isinstance(name, str) or not name.strip():
                raise ConfigError("feature name must be a non-empty string")
            if not isinstance(enabled, bool):
                raise ConfigError("feature values must be booleans")
            if enabled:
                capabilities.append(name.strip())
        capabilities.sort()
        return label, capabilities
