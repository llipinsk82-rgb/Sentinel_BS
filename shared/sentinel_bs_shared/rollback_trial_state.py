"""Serializable OTA trial state and trial-bound confirmation evaluation.

The supervisor owns the clock and must authenticate, durably record and
serialize confirmations with release selection and rollback. This module
performs no file writes, service changes or network operations.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import math
import re

from .rollback_guard import Decision, Trial, decide


def _valid_time(value: object) -> bool:
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


@dataclass(frozen=True, slots=True)
class Confirmation:
    trial_id: str
    release: str
    received_at: float


@dataclass(frozen=True, slots=True)
class TrialState:
    trial_id: str
    previous: str
    target: str
    started: float
    deadline: float

    def __post_init__(self) -> None:
        if not isinstance(self.trial_id, str) or re.fullmatch(r"[0-9a-f]{32}", self.trial_id) is None:
            raise ValueError("invalid trial ID")
        if not _valid_time(self.started) or not _valid_time(self.deadline) or self.started >= self.deadline:
            raise ValueError("invalid trial time window")
        Trial(self.previous, self.target, self.deadline)

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"), allow_nan=False)

    @classmethod
    def from_json(cls, raw: str) -> "TrialState":
        try:
            data = json.loads(raw)
            if not isinstance(data, dict) or set(data) != {"trial_id", "previous", "target", "started", "deadline"}:
                raise ValueError("invalid trial record")
            return cls(**data)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("invalid trial record") from exc

    def evaluate(self, *, selected: str | None, now: float,
                 confirmation: Confirmation | None = None) -> Decision:
        if not _valid_time(now):
            raise ValueError("invalid time")
        if selected == self.previous:
            return Decision.ALREADY_RESTORED
        if selected != self.target:
            return Decision.CONFLICT
        if now < self.started:
            return Decision.ROLLBACK
        if (confirmation is not None and confirmation.trial_id == self.trial_id
                and confirmation.release == self.target and _valid_time(confirmation.received_at)
                and self.started <= confirmation.received_at < self.deadline
                and confirmation.received_at <= now):
            return Decision.CONFIRM
        return decide(Trial(self.previous, self.target, self.deadline),
                      selected=selected, now=now)
