from __future__ import annotations

import json
import math
import time
from collections import deque
from typing import Any

_MARKER = "@@SENTINEL_PROGRESS "
_TAIL_CHARS = 16384


class LiveJobProgress:
    """Bounded parser/state for live job output and structured progress markers."""

    def __init__(self) -> None:
        self.stage: str | None = "running"
        self.percent: float | None = None
        self.eta_seconds: float | None = None
        self.speed_bps: float | None = None
        self.bytes_done: int | None = None
        self.bytes_total: int | None = None
        self.stdout_tail = ""
        self.stderr_tail = ""
        self._buffers = {"stdout": "", "stderr": ""}
        self._sequence = 0
        self._last_metric_at: float | None = None
        self._last_metric_bytes: int | None = None

    @staticmethod
    def _tail(current: str, addition: str) -> str:
        value = current + addition
        return value[-_TAIL_CHARS:]

    def feed(self, stream: str, chunk: bytes, *, now: float | None = None) -> None:
        if stream not in {"stdout", "stderr"}:
            raise ValueError("invalid progress stream")
        text = chunk.decode("utf-8", errors="replace")
        if stream == "stdout":
            self.stdout_tail = self._tail(self.stdout_tail, text)
        else:
            self.stderr_tail = self._tail(self.stderr_tail, text)

        combined = self._buffers[stream] + text
        lines = combined.splitlines(keepends=True)
        if lines and not lines[-1].endswith(("\n", "\r")):
            self._buffers[stream] = lines.pop()
        else:
            self._buffers[stream] = ""
        for line in lines:
            stripped = line.strip()
            if not stripped.startswith(_MARKER):
                continue
            raw = stripped[len(_MARKER):]
            try:
                payload = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                continue
            if isinstance(payload, dict):
                self._apply_structured(payload, now=time.monotonic() if now is None else now)

    def _apply_structured(self, payload: dict[str, Any], *, now: float) -> None:
        stage = payload.get("stage")
        if isinstance(stage, str) and 1 <= len(stage) <= 128 and "\x00" not in stage:
            self.stage = stage

        percent = payload.get("percent")
        if isinstance(percent, (int, float)) and not isinstance(percent, bool):
            value = float(percent)
            if math.isfinite(value) and 0 <= value <= 100:
                self.percent = value

        done = payload.get("bytes_done")
        total = payload.get("bytes_total")
        if isinstance(done, int) and not isinstance(done, bool) and done >= 0:
            if total is None or (
                isinstance(total, int) and not isinstance(total, bool) and total >= done
            ):
                self.bytes_done = done
        if isinstance(total, int) and not isinstance(total, bool) and total >= 0:
            if self.bytes_done is None or self.bytes_done <= total:
                self.bytes_total = total

        if self.bytes_done is not None and self.bytes_total not in {None, 0}:
            self.percent = min(100.0, 100.0 * self.bytes_done / self.bytes_total)

        if self.bytes_done is not None:
            if (
                self._last_metric_at is not None
                and self._last_metric_bytes is not None
                and now > self._last_metric_at
                and self.bytes_done >= self._last_metric_bytes
            ):
                delta = self.bytes_done - self._last_metric_bytes
                elapsed = now - self._last_metric_at
                if delta > 0 and elapsed > 0:
                    speed = delta / elapsed
                    if math.isfinite(speed) and speed >= 0:
                        self.speed_bps = speed
                        if self.bytes_total is not None and self.bytes_total >= self.bytes_done and speed > 0:
                            self.eta_seconds = (self.bytes_total - self.bytes_done) / speed
            self._last_metric_at = now
            self._last_metric_bytes = self.bytes_done

        explicit_speed = payload.get("speed_bps")
        if isinstance(explicit_speed, (int, float)) and not isinstance(explicit_speed, bool):
            speed = float(explicit_speed)
            if math.isfinite(speed) and speed >= 0:
                self.speed_bps = speed
        explicit_eta = payload.get("eta_seconds")
        if isinstance(explicit_eta, (int, float)) and not isinstance(explicit_eta, bool):
            eta = float(explicit_eta)
            if math.isfinite(eta) and eta >= 0:
                self.eta_seconds = eta

    def snapshot(self, *, execution_ms: int, suspended: bool = False) -> dict[str, Any]:
        self._sequence += 1
        return {
            "sequence": self._sequence,
            "stage": self.stage,
            "percent": self.percent,
            "eta_seconds": self.eta_seconds,
            "speed_bps": self.speed_bps,
            "bytes_done": self.bytes_done,
            "bytes_total": self.bytes_total,
            "stdout_tail": self.stdout_tail,
            "stderr_tail": self.stderr_tail,
            "execution_ms": max(0, int(execution_ms)),
            "suspended": bool(suspended),
        }
