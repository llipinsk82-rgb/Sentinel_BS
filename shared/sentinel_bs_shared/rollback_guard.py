"""Pure decision logic for a locally supervised, exact-release OTA trial.

The caller must persist the trial before switching releases, serialize access,
and authenticate confirmation on the new agent session. No privileged effects
are performed by this module.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import math
import re


class Decision(str, Enum):
    WAIT = "wait"
    CONFIRM = "confirm"
    ROLLBACK = "rollback"
    ALREADY_RESTORED = "already_restored"
    CONFLICT = "conflict"


@dataclass(frozen=True, slots=True)
class Trial:
    previous: str
    target: str
    deadline: float

    def __post_init__(self) -> None:
        for release in (self.previous, self.target):
            if not isinstance(release, str) or re.fullmatch(r"[0-9a-f]{40}", release) is None:
                raise ValueError("invalid release id")
        if self.previous == self.target:
            raise ValueError("identical releases")
        if not math.isfinite(self.deadline) or self.deadline <= 0:
            raise ValueError("invalid deadline")


def decide(trial: Trial, *, selected: str | None, now: float,
           confirmed: str | None = None) -> Decision:
    """Evaluate a trial after cutover, using the supervisor's time source.

    Confirmation is only accepted for the exact target from an authenticated
    post-cutover session. A late confirmation cannot cancel an expired trial.
    An unrelated selection is never overwritten automatically.
    """
    if not math.isfinite(now) or now < 0:
        raise ValueError("invalid time")
    if selected == trial.previous:
        return Decision.ALREADY_RESTORED
    if selected != trial.target:
        return Decision.CONFLICT
    if now >= trial.deadline:
        return Decision.ROLLBACK
    if confirmed == trial.target:
        return Decision.CONFIRM
    return Decision.WAIT
