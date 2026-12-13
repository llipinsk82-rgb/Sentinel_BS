from __future__ import annotations

import json
import math
import re
import time
from collections import deque
from typing import Any

_MARKER = "@@SENTINEL_PROGRESS "
_TAIL_CHARS = 16384
_NATIVE_BAR_PERCENT_RE = re.compile(
    r"^\s*\[[^\r\n]*?(?P<percent>100(?:\.0+)?|\d{1,2}(?:\.\d+)?)%[^\r\n]*\]\s*$"
)
_ROBOCOPY_PROGRESS_RE = re.compile(
    r"^\s*(?P<percent>100(?:\.0+)?|\d{1,2}(?:\.\d+)?)%\s*(?:$|\S.*$)"
)
_ROBOCOPY_FILE_RE = re.compile(
    r"^\s*(?:New File|Newer|Older|Changed|Tweaked)\s+"
    r"(?P<size>\d+)\s+(?P<path>.+?)\s*$",
    re.IGNORECASE,
)

# rsync --info=progress2 reports job-wide bytes and an explicit speed/ETA.
# --progress reports per-file progress instead and must not be treated as total.
_RSYNC_PROGRESS_RE = re.compile(
    r"^\s*(?P<done>\d[\d,]*)\s+(?P<percent>100|\d{1,2})%\s+"
    r"(?P<speed>\d+(?:\.\d+)?)(?P<unit>[kKMGTPE]?B)/s\s+"
    r"(?P<hours>\d+):(?P<minutes>\d{2}):(?P<seconds>\d{2})"
    r"(?:\s+\([^\r\n)]{1,128}\))?\s*$"
)
_RSYNC_UNITS = {"B": 1, "kB": 1024, "KB": 1024,
                "MB": 1024**2, "GB": 1024**3, "TB": 1024**4,
                "PB": 1024**5, "EB": 1024**6}


class LiveJobProgress:
    """Bounded parser/state for live job output and structured progress markers."""

    def __init__(self, *, native_mode: str | None = None) -> None:
        if native_mode not in {None, "rsync"}:
            raise ValueError("unsupported native progress mode")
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
        self._native_mode: str | None = native_mode
        self._robocopy_single_file = False
        self._robocopy_current_size: int | None = None
        self._robocopy_current_path: str | None = None
        self._robocopy_files_block = False

    @classmethod
    def for_dispatch(cls, operation: str, args: dict[str, Any]) -> "LiveJobProgress":
        if operation == "exec":
            argv = args.get("argv")
            if isinstance(argv, list) and argv and all(isinstance(part, str) for part in argv):
                command = argv
                if command[0].rsplit("/", 1)[-1] == "sudo" and command[1:2] == ["-n"]:
                    command = command[2:]
                per_file_progress = any(
                    flag == "--progress"
                    or (flag.startswith("-") and not flag.startswith("--") and "P" in flag[1:])
                    for flag in command[1:]
                )
                if (
                    command
                    and command[0].rsplit("/", 1)[-1] == "rsync"
                    and not per_file_progress
                    and any(
                        arg.startswith("--info=")
                        and "progress2" in arg.partition("=")[2].split(",")
                        for arg in command[1:]
                    )
                ):
                    return cls(native_mode="rsync")
        return cls()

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
        observed_at = time.monotonic() if now is None else now
        for line in lines:
            stripped = line.strip()
            if stripped.startswith(_MARKER):
                raw = stripped[len(_MARKER):]
                try:
                    payload = json.loads(raw)
                except (json.JSONDecodeError, TypeError):
                    continue
                if isinstance(payload, dict):
                    self._apply_structured(payload, now=observed_at)
                continue
            self._apply_native_output(line, now=observed_at)

    def _set_measured_bytes(self, done: int, total: int, *, now: float) -> None:
        if done < 0 or total <= 0 or done > total:
            return
        self.bytes_done = done
        self.bytes_total = total
        self.percent = min(100.0, 100.0 * done / total)
        if (
            self._last_metric_at is not None
            and self._last_metric_bytes is not None
            and now > self._last_metric_at
            and done >= self._last_metric_bytes
        ):
            delta = done - self._last_metric_bytes
            elapsed = now - self._last_metric_at
            if delta > 0 and elapsed > 0:
                speed = delta / elapsed
                if math.isfinite(speed) and speed > 0:
                    self.speed_bps = speed
                    self.eta_seconds = (total - done) / speed
        self._last_metric_at = now
        self._last_metric_bytes = done

    def _apply_native_output(self, line: str, *, now: float) -> None:
        stripped = line.strip()
        if not stripped:
            return

        if self._native_mode == "rsync":
            match = _RSYNC_PROGRESS_RE.match(line)
            if match is not None:
                done = int(match.group("done").replace(",", ""))
                percent = float(match.group("percent"))
                rate = float(match.group("speed")) * _RSYNC_UNITS[match.group("unit")]
                hours = int(match.group("hours"))
                minutes = int(match.group("minutes"))
                seconds = int(match.group("seconds"))
                eta = hours * 3600 + minutes * 60 + seconds
                if (
                    done <= 2**63 - 1
                    and math.isfinite(rate)
                    and 0 <= minutes < 60
                    and 0 <= seconds < 60
                    and eta <= 2**63 - 1
                ):
                    self.stage = "copy"
                    self.bytes_done = done
                    self.percent = percent
                    self.speed_bps = rate
                    # On rsync's terminal 100% line this is elapsed time,
                    # not remaining time; do not display a fake positive ETA.
                    self.eta_seconds = 0.0 if percent == 100 else float(eta)
                    if percent == 100:
                        self.bytes_total = done
            return

        if self._native_mode is None and "ROBOCOPY" in stripped.upper() and "ROBUST FILE COPY" in stripped.upper():
            self._native_mode = "robocopy"
            self.stage = "copy"
            return

        if self._native_mode == "robocopy":
            lower = stripped.lower()
            if lower.startswith("files :"):
                spec = stripped.split(":", 1)[1].strip()
                self._robocopy_files_block = True
                self._robocopy_single_file = bool(
                    spec and "*" not in spec and "?" not in spec
                )
                return

            if lower.startswith("options :"):
                self._robocopy_files_block = False
                # A literal filename can match several directories in recursive mode.
                # /MT can interleave output; /L is a dry run, not actual copying.
                switches = {part.upper().split(":", 1)[0] for part in stripped.split() if part.startswith("/")}
                if switches & {"/S", "/E", "/MIR", "/LEV", "/MT", "/L"}:
                    self._robocopy_single_file = False
                return

            match = _ROBOCOPY_FILE_RE.match(line)
            if match is not None:
                self._robocopy_files_block = False
                self._robocopy_current_size = int(match.group("size"))
                self._robocopy_current_path = match.group("path").strip()
                name = self._robocopy_current_path.replace("\\", "/").rsplit("/", 1)[-1]
                self.stage = f"copy:{name}"[:128]
                return

            if self._robocopy_files_block:
                if lower.startswith(("exc files :", "exc dirs :", "options :", "source ", "dest ")):
                    self._robocopy_files_block = False
                elif set(stripped) == {"-"}:
                    self._robocopy_files_block = False
                else:
                    # Any additional non-empty line in the Files block means the
                    # job contains more than one file specification. Do not
                    # convert per-file Robocopy percentages into fake job totals.
                    self._robocopy_single_file = False
                    return

            match = _ROBOCOPY_PROGRESS_RE.match(line)
            if match is not None and self._robocopy_single_file and self._robocopy_current_size:
                percent = float(match.group("percent"))
                done = min(
                    self._robocopy_current_size,
                    max(0, round(self._robocopy_current_size * percent / 100.0)),
                )
                self._set_measured_bytes(done, self._robocopy_current_size, now=now)
                return

        match = _NATIVE_BAR_PERCENT_RE.match(line)
        if match is not None:
            percent = float(match.group("percent"))
            if 0 <= percent <= 100:
                self.percent = percent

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
