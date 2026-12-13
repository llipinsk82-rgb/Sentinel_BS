from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import fcntl
import json
import os
import socket
import stat
import subprocess
import sys
import time
import tempfile
from contextlib import contextmanager
from pathlib import Path
from collections.abc import Callable
from typing import Any

from sentinel_bs_shared.lifecycle import LIFECYCLE_UPDATE_TIMEOUT_SECONDS, LifecycleDownloadV1
from sentinel_bs_shared.policy_crypto import (
    PolicyApplyAuthorizationV1,
    PolicyApplyAuthorizationV2,
    SignatureEnvelopeV1,
    SignatureValidationError,
    verify_signed_model,
)
from sentinel_bs_shared.protocol import PolicyStateChallengePayloadV1
from sentinel_bs_shared.config_yaml import render_minimal_agent_config
from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest
import yaml
from sentinel_bs_shared.release_runtime import current_release_id
from sentinel_bs_shared.rollback_trial_state import TrialState

from .config import ConfigManager
from .executor import ExecutionResult, ExecutionStatus, OperationExecutor, OperationRequest, ProgressCallback
from .lifecycle_update import LifecycleUpdateError, apply_staged_agent_update
from .lifecycle_download import apply_downloaded_agent_update
from .policy import PolicyDenied
from .policy_trust import (
    DEFAULT_TRUST_DIR,
    PolicyApplyStateUnknownError,
    PolicyTrustError,
    apply_signed_policy,
    attest_policy_state,
    load_root_trust,
)

DEFAULT_SOCKET_PATH = Path("/run/sentinel-bs/privileged.sock")
DEFAULT_CONFIG_PATH = Path("/etc/sentinel-bs/config.yaml")
MAX_REQUEST_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
DEFAULT_LIFECYCLE_HANDOFF_MARKER = Path("/etc/sentinel-bs/.lifecycle-handoff.pending")
DEFAULT_LIFECYCLE_TRIAL_STATE = Path("/etc/sentinel-bs/.ota-trial.json")


@contextmanager
def _lifecycle_trial_lock(
    path: Path = DEFAULT_LIFECYCLE_TRIAL_STATE,
    *,
    expected_uid: int = 0,
):
    lock_path = path.with_name(".ota-trial.lock")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise LifecycleUpdateError("lifecycle_trial_lock_failed") from exc
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != expected_uid
            or info.st_nlink != 1
        ):
            raise LifecycleUpdateError("lifecycle_trial_lock_failed")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    except OSError as exc:
        raise LifecycleUpdateError("lifecycle_trial_lock_failed") from exc
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _result_payload(result: ExecutionResult) -> dict[str, Any]:
    return {
        "status": result.status.value,
        "exit_code": result.exit_code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "truncated": result.truncated,
        "duration_ms": result.duration_ms,
        "error_code": result.error_code,
    }


def _result_from_payload(payload: dict[str, Any]) -> ExecutionResult:
    return ExecutionResult(
        status=ExecutionStatus(str(payload["status"])),
        exit_code=payload.get("exit_code"),
        stdout=str(payload.get("stdout", "")),
        stderr=str(payload.get("stderr", "")),
        truncated=bool(payload.get("truncated", False)),
        duration_ms=int(payload.get("duration_ms", 0)),
        error_code=(str(payload["error_code"]) if payload.get("error_code") else None),
    )


def _failure(error_code: str, *, stderr: str = "", started: float | None = None) -> ExecutionResult:
    duration = 0 if started is None else max(0, int((time.monotonic() - started) * 1000))
    return ExecutionResult(
        status=ExecutionStatus.FAILED,
        exit_code=None,
        stdout="",
        stderr=stderr,
        truncated=False,
        duration_ms=duration,
        error_code=error_code,
    )


class PolicyControlError(RuntimeError):
    def __init__(self, error_code: str) -> None:
        super().__init__(error_code)
        self.error_code = error_code


def _run_systemctl(*args: str) -> None:
    subprocess.run(["systemctl", *args], check=True, timeout=30)


def _read_lifecycle_trial(
    path: Path = DEFAULT_LIFECYCLE_TRIAL_STATE,
    *,
    expected_uid: int = 0,
) -> TrialState | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise LifecycleUpdateError("lifecycle_trial_unreadable") from exc
    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != expected_uid or info.st_nlink != 1 or path.is_symlink()):
        raise LifecycleUpdateError("lifecycle_trial_permissions")
    try:
        return TrialState.from_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise LifecycleUpdateError("lifecycle_trial_invalid") from exc


def _remove_lifecycle_trial(path: Path = DEFAULT_LIFECYCLE_TRIAL_STATE) -> None:
    try:
        path.unlink()
        fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise LifecycleUpdateError("lifecycle_trial_cleanup_failed") from exc


def _confirm_lifecycle_trial(
    release_id: str,
    *,
    path: Path = DEFAULT_LIFECYCLE_TRIAL_STATE,
    expected_uid: int = 0,
) -> bool:
    # Serialize confirmation with the independent break-glass watchdog. Without
    # this lock, the watchdog could read a pending trial at the deadline and
    # roll back after the authenticated new agent had already confirmed it.
    with _lifecycle_trial_lock(path, expected_uid=expected_uid):
        trial = _read_lifecycle_trial(path, expected_uid=expected_uid)
        if trial is None:
            return False
        if trial.target != release_id or current_release_id(Path("/")) != release_id:
            raise LifecycleUpdateError("lifecycle_trial_release_mismatch")
        _remove_lifecycle_trial(path)
        return True


def _arm_lifecycle_rollback_guard(release_id: str) -> None:
    trial = _read_lifecycle_trial()
    if trial is None or trial.target != release_id or current_release_id(Path("/")) != release_id:
        raise LifecycleUpdateError("lifecycle_trial_release_mismatch")
    _run_systemctl("daemon-reload")
    _run_systemctl("enable", "sentinel-bs-ota-guard.service")
    _run_systemctl("restart", "--no-block", "sentinel-bs-ota-guard.service")


def _restore_previous_after_guard_failure(release_id: str) -> None:
    trial = _read_lifecycle_trial()
    if trial is None or trial.target != release_id:
        raise LifecycleUpdateError("lifecycle_guard_rollback_failed")
    installer = Path("/usr/local/lib/sentinel-bs-breakglass/install.py")
    if not installer.is_file() or installer.is_symlink():
        raise LifecycleUpdateError("lifecycle_guard_rollback_failed")
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        completed = subprocess.run(
            [
                sys.executable, "-B", str(installer), "rollback",
                "--role", "agent", "--release-id", trial.previous, "--no-systemctl",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=120,
            env=env,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise LifecycleUpdateError("lifecycle_guard_rollback_failed") from exc
    if completed.returncode != 0 or current_release_id(Path("/")) != trial.previous:
        raise LifecycleUpdateError("lifecycle_guard_rollback_failed")
    _remove_lifecycle_trial()


def _prepare_lifecycle_handoff(release_id: str) -> None:
    if (
        len(release_id) != 40
        or any(char not in "0123456789abcdef" for char in release_id)
        or current_release_id(Path("/")) != release_id
    ):
        raise LifecycleUpdateError("lifecycle_release_not_current")
    _run_systemctl("daemon-reload")
    _run_systemctl("enable", "--now", "sentinel-bs-privileged.socket")
    _run_systemctl("enable", "sentinel-bs-agent.service")


def _read_lifecycle_handoff_marker(marker: Path, release_id: str) -> bool:
    try:
        content = marker.read_text(encoding="ascii")
    except FileNotFoundError:
        return False
    except (OSError, UnicodeError) as exc:
        raise LifecycleUpdateError("lifecycle_handoff_marker_unreadable") from exc
    if content != release_id + "\n":
        raise LifecycleUpdateError("lifecycle_handoff_marker_mismatch")
    return True


def _remove_lifecycle_handoff_marker(marker: Path) -> None:
    try:
        marker.unlink()
        directory_fd = os.open(
            marker.parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise LifecycleUpdateError("lifecycle_handoff_marker_cleanup_failed") from exc


def _finalize_lifecycle_service_handoff(
    release_id: str, *, marker_path: str | Path = DEFAULT_LIFECYCLE_HANDOFF_MARKER
) -> None:
    if (
        os.geteuid() != 0
        or len(release_id) != 40
        or any(char not in "0123456789abcdef" for char in release_id)
        or current_release_id(Path("/")) != release_id
    ):
        raise LifecycleUpdateError("lifecycle_release_not_current")
    marker = Path(marker_path)
    if not _read_lifecycle_handoff_marker(marker, release_id):
        return
    # This function runs in an independent transient systemd unit, so the
    # helper self-stop cannot kill the process responsible for marker cleanup.
    # Keep the durable retry marker until systemd has accepted the stop job.
    _run_systemctl("stop", "--no-block", "sentinel-bs-privileged.service")
    _remove_lifecycle_handoff_marker(marker)


def _queue_lifecycle_handoff_finalizer(release_id: str, marker: Path) -> None:
    unit = f"sentinel-bs-lifecycle-handoff-finalize-{release_id[:12]}.service"
    subprocess.run(
        [
            "systemd-run",
            "--quiet",
            "--collect",
            f"--unit={unit}",
            "--service-type=exec",
            "--working-directory=/",
            "--property=NoNewPrivileges=yes",
            "--property=PrivateTmp=yes",
            "--property=ProtectHome=yes",
            sys.executable,
            "-I",
            "-m",
            "sentinel_bs_agent.privileged",
            "--finalize-lifecycle-handoff",
            release_id,
            "--lifecycle-handoff-marker",
            str(marker),
        ],
        check=True,
        timeout=30,
    )


def _queue_lifecycle_service_handoff(
    *, marker_path: str | Path = DEFAULT_LIFECYCLE_HANDOFF_MARKER
) -> None:
    release_id = current_release_id(Path("/"))
    if release_id is None:
        raise LifecycleUpdateError("lifecycle_release_not_current")
    _run_systemctl("restart", "--no-block", "sentinel-bs-agent.service")
    marker = Path(marker_path)
    if _read_lifecycle_handoff_marker(marker, release_id):
        # Queue marker cleanup + helper self-stop in a separate systemd unit.
        # The current helper must never unlink the only retry signal itself.
        _queue_lifecycle_handoff_finalizer(release_id, marker)
        return
    _run_systemctl("stop", "--no-block", "sentinel-bs-privileged.service")


class UnixPrivilegedClient:
    def __init__(self, socket_path: str | Path = DEFAULT_SOCKET_PATH) -> None:
        self.socket_path = Path(socket_path)

    async def attest_policy_state(
        self,
        challenge: PolicyStateChallengePayloadV1,
        *,
        expected_host_id: str,
    ) -> SignatureEnvelopeV1:
        encoded = (
            json.dumps(
                {
                    "kind": "policy_state_challenge",
                    "host_id": expected_host_id,
                    "payload": challenge.model_dump(mode="json"),
                },
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            + b"\n"
        )
        if len(encoded) > MAX_REQUEST_BYTES:
            raise PolicyControlError("request_too_large")
        try:
            reader, writer = await asyncio.open_unix_connection(
                str(self.socket_path), limit=MAX_RESPONSE_BYTES + 1024
            )
        except OSError as exc:
            raise PolicyControlError("privileged_helper_unavailable") from exc
        try:
            writer.write(encoded)
            await writer.drain()
            response = await asyncio.wait_for(reader.readline(), timeout=10)
            if not response or len(response) > MAX_RESPONSE_BYTES:
                raise PolicyControlError("invalid_helper_response")
            payload = json.loads(response)
            if not isinstance(payload, dict):
                raise PolicyControlError("invalid_helper_response")
            if payload.get("ok") is not True:
                error_code = payload.get("error_code")
                raise PolicyControlError(
                    str(error_code) if isinstance(error_code, str) else "policy_attestation_failed"
                )
            return SignatureEnvelopeV1.model_validate(payload.get("attestation"))
        except (TimeoutError, json.JSONDecodeError, ValueError, TypeError, OSError) as exc:
            if isinstance(exc, PolicyControlError):
                raise
            raise PolicyControlError("invalid_helper_response") from exc
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def apply_policy(self, authorization: SignatureEnvelopeV1) -> dict[str, Any]:
        encoded = json.dumps({"kind": "policy_apply", "authorization": authorization.model_dump(mode="json")}, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
        if len(encoded) > MAX_REQUEST_BYTES:
            raise PolicyControlError("request_too_large")
        try:
            reader, writer = await asyncio.open_unix_connection(str(self.socket_path), limit=MAX_RESPONSE_BYTES + 1024)
        except OSError as exc:
            raise PolicyControlError("privileged_helper_unavailable") from exc
        try:
            writer.write(encoded); await writer.drain()
            response = await asyncio.wait_for(reader.readline(), timeout=10)
            payload = json.loads(response)
            if not isinstance(payload, dict):
                raise PolicyControlError("invalid_helper_response")
            if payload.get("ok") is not True:
                error_code = payload.get("error_code")
                raise PolicyControlError(
                    str(error_code) if isinstance(error_code, str) else "policy_apply_failed"
                )
            if payload.get("status") not in {"helper_success", "conflict"}:
                raise PolicyControlError("invalid_helper_response")
            if not isinstance(payload.get("request_id"), str) or not isinstance(payload.get("observed_config_digest"), str):
                raise PolicyControlError("invalid_helper_response")
            return payload
        except (TimeoutError, json.JSONDecodeError, ValueError, TypeError, OSError) as exc:
            if isinstance(exc, PolicyControlError): raise
            raise PolicyControlError("invalid_helper_response") from exc
        finally:
            writer.close()
            try: await writer.wait_closed()
            except OSError: pass

    async def save_runtime_config(
        self, *, expected_config_digest: str, config: AgentConfigV1
    ) -> dict[str, Any]:
        """Ask the root helper to replace its fixed config path, never a caller path."""
        encoded = json.dumps({
            "kind": "runtime_config_save", "expected_config_digest": expected_config_digest,
            "config": config.model_dump(mode="json"),
        }, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
        if len(encoded) > MAX_REQUEST_BYTES:
            raise PolicyControlError("request_too_large")
        try:
            reader, writer = await asyncio.open_unix_connection(str(self.socket_path), limit=MAX_RESPONSE_BYTES + 1024)
        except OSError as exc:
            raise PolicyControlError("privileged_helper_unavailable") from exc
        try:
            writer.write(encoded); await writer.drain()
            response = await asyncio.wait_for(reader.readline(), timeout=10)
            payload = json.loads(response)
            if not isinstance(payload, dict) or payload.get("ok") is not True:
                raise PolicyControlError(str(payload.get("error_code", "runtime_config_save_failed")) if isinstance(payload, dict) else "invalid_helper_response")
            if payload.get("status") not in {"saved", "conflict"} or not isinstance(payload.get("observed_config_digest"), str):
                raise PolicyControlError("invalid_helper_response")
            return payload
        except (TimeoutError, json.JSONDecodeError, ValueError, TypeError, OSError) as exc:
            if isinstance(exc, PolicyControlError): raise
            raise PolicyControlError("invalid_helper_response") from exc
        finally:
            writer.close()
            try: await writer.wait_closed()
            except OSError: pass


    async def execute(self, request: OperationRequest) -> ExecutionResult:
        started = time.monotonic()
        streaming = request.operation == "exec" and request.progress is not None
        try:
            payload_to_send = {
                "operation": request.operation,
                "args": request.args,
                "timeout_seconds": request.timeout_seconds,
            }
            if streaming:
                # Optional framing; legacy helpers ignore this extra field and
                # return their one-line response unchanged.
                payload_to_send["stream_progress"] = True
            encoded = (
                json.dumps(payload_to_send, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                + b"\n"
            )
        except (TypeError, ValueError):
            return _failure("invalid_request", started=started)
        if len(encoded) > MAX_REQUEST_BYTES:
            return _failure("request_too_large", started=started)

        try:
            reader, writer = await asyncio.open_unix_connection(
                str(self.socket_path), limit=MAX_RESPONSE_BYTES + 1024
            )
        except OSError:
            return _failure("privileged_helper_unavailable", started=started)

        try:
            writer.write(encoded)
            await writer.drain()
            if request.operation == "lifecycle_update":
                response_timeout = LIFECYCLE_UPDATE_TIMEOUT_SECONDS
            else:
                response_timeout = (
                    10.0
                    if request.timeout_seconds is None
                    else min(300.0, max(10.0, float(request.timeout_seconds)))
                )
            deadline = time.monotonic() + response_timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return _failure("invalid_helper_response", started=started)
                response = await asyncio.wait_for(reader.readline(), timeout=remaining)
                if not response or len(response) > MAX_RESPONSE_BYTES:
                    return _failure("invalid_helper_response", started=started)
                payload = json.loads(response)
                if not isinstance(payload, dict):
                    return _failure("invalid_helper_response", started=started)
                if payload.get("kind") == "progress":
                    if not streaming or set(payload) != {"kind", "stream", "chunk_b64"}:
                        return _failure("invalid_helper_response", started=started)
                    stream = payload["stream"]
                    data = payload["chunk_b64"]
                    if stream not in {"stdout", "stderr"} or not isinstance(data, str):
                        return _failure("invalid_helper_response", started=started)
                    chunk = base64.b64decode(data, validate=True)
                    if len(chunk) > 4096:
                        return _failure("invalid_helper_response", started=started)
                    if request.progress is not None:
                        await request.progress(stream, chunk)
                    continue
                if payload.get("kind") == "result":
                    if set(payload) != {"kind", "payload"} or not isinstance(payload["payload"], dict):
                        return _failure("invalid_helper_response", started=started)
                    payload = payload["payload"]
                # Old helpers return an unframed one-line result.
                return _result_from_payload(payload)
        except (TimeoutError, json.JSONDecodeError, KeyError, TypeError, ValueError, OSError, binascii.Error):
            return _failure("invalid_helper_response", started=started)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


def _save_runtime_config_request(decoded: dict[str, Any], *, config_path: Path) -> dict[str, Any]:
    """CAS-write only the helper's configured canonical config file with a sibling backup."""
    if set(decoded) != {"kind", "expected_config_digest", "config"}:
        return {"ok": False, "error_code": "invalid_runtime_config_save"}
    try:
        expected = decoded["expected_config_digest"]
        if not isinstance(expected, str) or len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            raise ValueError
        desired = AgentConfigV1.model_validate(decoded["config"])
        current = ConfigManager(config_path).load()
        if current.managed_config is None or current.config_digest is None:
            return {"ok": False, "error_code": "runtime_config_unmanaged"}
        if current.config_digest != expected:
            return {"ok": True, "status": "conflict", "observed_config_digest": current.config_digest}
        info = os.lstat(config_path)
        if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
            return {"ok": False, "error_code": "config_path_invalid"}
        rendered = yaml.safe_dump(render_minimal_agent_config(desired), sort_keys=True, allow_unicode=True).encode("utf-8")
        directory = config_path.parent
        # The request never controls either filename.  Both names are fixed siblings.
        backup = directory / (config_path.name + ".bak")
        fd, temporary = tempfile.mkstemp(prefix=".config.yaml.", dir=directory)
        backup_fd, backup_temporary = tempfile.mkstemp(prefix=".config.yaml.bak.", dir=directory)
        try:
            os.fchmod(fd, stat.S_IMODE(info.st_mode))
            os.fchown(fd, info.st_uid, info.st_gid)
            with os.fdopen(fd, "wb") as output:
                output.write(rendered); output.flush(); os.fsync(output.fileno())
            os.fchmod(backup_fd, stat.S_IMODE(info.st_mode))
            os.fchown(backup_fd, info.st_uid, info.st_gid)
            with open(config_path, "rb") as source, os.fdopen(backup_fd, "wb") as output:
                output.write(source.read()); output.flush(); os.fsync(output.fileno())
            os.replace(backup_temporary, backup)
            os.replace(temporary, config_path)
            dir_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try: os.fsync(dir_fd)
            finally: os.close(dir_fd)
        finally:
            if os.path.exists(temporary): os.unlink(temporary)
            if os.path.exists(backup_temporary): os.unlink(backup_temporary)
        return {"ok": True, "status": "saved", "observed_config_digest": sha256_digest(desired)}
    except (OSError, ValueError, TypeError, yaml.YAMLError):
        return {"ok": False, "error_code": "runtime_config_write_failed"}



async def _execute_root_request(
    raw: bytes, config_path: Path, *, progress: ProgressCallback | None = None
) -> ExecutionResult:
    started = time.monotonic()
    if len(raw) > MAX_REQUEST_BYTES:
        return _failure("request_too_large", started=started)
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("request must be an object")
        operation = payload.get("operation")
        args = payload.get("args")
        timeout = payload.get("timeout_seconds")
        if not isinstance(operation, str) or not isinstance(args, dict):
            raise ValueError("invalid operation request")
        request = OperationRequest(
            operation=operation, args=args, timeout_seconds=timeout, progress=progress
        )
        policy = ConfigManager(config_path).load().policy
    except Exception:
        return _failure("invalid_request", started=started)

    # Defense in depth: even a direct socket client cannot choose a config or
    # execution context. The root-owned policy is reloaded for every request.
    if request.operation == "lifecycle_confirm":
        release_id = request.args.get("release_id")
        if set(request.args) != {"release_id"} or not isinstance(release_id, str):
            return _failure("invalid_request", started=started)
        try:
            trial = _read_lifecycle_trial()
        except LifecycleUpdateError as exc:
            return _failure(str(exc) or "lifecycle_trial_invalid", started=started)
        if trial is None:
            confirmed = False
        else:
            try:
                policy.require_capability("lifecycle_update")
                confirmed = _confirm_lifecycle_trial(release_id)
            except (PolicyDenied, LifecycleUpdateError) as exc:
                error_code = "policy_denied" if isinstance(exc, PolicyDenied) else str(exc)
                return _failure(error_code or "lifecycle_confirm_failed", started=started)
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=0,
            stdout=json.dumps(
                {"release_id": release_id, "confirmed": confirmed},
                sort_keys=True,
                separators=(",", ":"),
            ),
            stderr="",
            truncated=False,
            duration_ms=max(0, int((time.monotonic() - started) * 1000)),
            error_code=None,
        )

    if request.operation == "lifecycle_handoff":
        try:
            policy.require_capability("lifecycle_update")
        except PolicyDenied as exc:
            return _failure("policy_denied", stderr=str(exc), started=started)
        release_id = request.args.get("release_id")
        if set(request.args) != {"release_id"} or not isinstance(release_id, str):
            return _failure("invalid_request", started=started)
        try:
            _prepare_lifecycle_handoff(release_id)
        except (LifecycleUpdateError, OSError, subprocess.SubprocessError) as exc:
            error_code = str(exc) if isinstance(exc, LifecycleUpdateError) else "lifecycle_handoff_failed"
            return _failure(error_code or "lifecycle_handoff_failed", started=started)
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=0,
            stdout=json.dumps(
                {"release_id": release_id, "handoff_queued": True},
                sort_keys=True,
                separators=(",", ":"),
            ),
            stderr="",
            truncated=False,
            duration_ms=max(0, int((time.monotonic() - started) * 1000)),
            error_code=None,
        )

    if request.operation == "lifecycle_update":
        try:
            policy.require_capability("lifecycle_update")
        except PolicyDenied as exc:
            return _failure("policy_denied", stderr=str(exc), started=started)
        release_id = request.args.get("release_id")
        archive_sha256 = request.args.get("archive_sha256")
        if set(request.args) not in ({"release_id", "archive_sha256"}, {"release_id", "archive_sha256", "download"}):
            return _failure("invalid_request", started=started)
        try:
            if "download" in request.args:
                try:
                    download = LifecycleDownloadV1.model_validate(request.args["download"])
                except ValueError:
                    return _failure("invalid_request", started=started)
                updated_release = await asyncio.to_thread(
                    apply_downloaded_agent_update, release_id, archive_sha256, download,
                    env_path=config_path.with_name("agent.env"),
                )
            else:
                updated_release = await asyncio.to_thread(
                    apply_staged_agent_update, release_id, archive_sha256,
                )
        except LifecycleUpdateError as exc:
            error_code = str(exc) or "lifecycle_update_failed"
            return _failure(error_code, started=started)
        try:
            _arm_lifecycle_rollback_guard(updated_release)
        except (LifecycleUpdateError, OSError, subprocess.SubprocessError):
            try:
                _restore_previous_after_guard_failure(updated_release)
                _remove_lifecycle_handoff_marker(Path(DEFAULT_LIFECYCLE_HANDOFF_MARKER))
            except LifecycleUpdateError:
                return _failure("lifecycle_guard_rollback_failed", started=started)
            return _failure("lifecycle_guard_failed_rolled_back", started=started)
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=0,
            stdout=json.dumps(
                {"release_id": updated_release, "restart_required": True},
                sort_keys=True,
                separators=(",", ":"),
            ),
            stderr="",
            truncated=False,
            duration_ms=max(0, int((time.monotonic() - started) * 1000)),
            error_code=None,
        )

    executor = OperationExecutor(policy, execution_context="privileged")
    return await executor.execute(request)


def _execute_policy_state_request(
    payload: dict[str, Any],
    *,
    config_path: Path,
    trust_dir: Path,
    expected_uid: int,
    expected_gid: int,
) -> dict[str, Any]:
    try:
        if set(payload) != {"kind", "host_id", "payload"}:
            raise ValueError("invalid policy control request")
        if payload.get("kind") != "policy_state_challenge":
            raise ValueError("unsupported policy control request")
        host_id = payload.get("host_id")
        if not isinstance(host_id, str):
            raise ValueError("invalid host id")
        challenge = PolicyStateChallengePayloadV1.model_validate(payload.get("payload"))
        envelope = attest_policy_state(
            challenge,
            expected_host_id=host_id,
            config_path=config_path,
            trust_dir=trust_dir,
            expected_uid=expected_uid,
            expected_gid=expected_gid,
        )
        return {"ok": True, "attestation": envelope.model_dump(mode="json")}
    except (PolicyTrustError, ValueError, TypeError):
        return {"ok": False, "error_code": "policy_attestation_failed"}


def _execute_policy_apply_request(
    payload: dict[str, Any], *, config_path: Path, trust_dir: Path,
    expected_uid: int, expected_gid: int,
) -> dict[str, Any]:
    try:
        if set(payload) != {"kind", "authorization"} or payload.get("kind") != "policy_apply":
            raise ValueError("invalid policy apply request")
        envelope = SignatureEnvelopeV1.model_validate(payload.get("authorization"))
        trust = load_root_trust(
            trust_dir, expected_uid=expected_uid, expected_gid=expected_gid
        )
        try:
            authorization = verify_signed_model(
                trust.authority_public_key, envelope, PolicyApplyAuthorizationV2
            )
        except SignatureValidationError:
            authorization = verify_signed_model(
                trust.authority_public_key, envelope, PolicyApplyAuthorizationV1
            )
        status, observed = apply_signed_policy(
            envelope, config_path=config_path, trust_dir=trust_dir,
            expected_uid=expected_uid, expected_gid=expected_gid,
        )
        return {"ok": True, "status": status, "request_id": authorization.request_id,
                "observed_config_digest": observed}
    except PolicyApplyStateUnknownError:
        return {
            "ok": False,
            "status": "unknown",
            "error_code": "policy_apply_state_unknown",
        }
    except (PolicyTrustError, ValueError, TypeError):
        return {"ok": False, "status": "failed", "error_code": "policy_apply_failed"}


async def serve_privileged_socket(
    *,
    socket_path: str | Path,
    config_path: str | Path,
    trust_dir: str | Path = DEFAULT_TRUST_DIR,
    expected_uid: int = 0,
    expected_gid: int = 0,
    inherited_socket: socket.socket | None = None,
    on_lifecycle_update_success: Callable[[], None] | None = None,
    on_lifecycle_handoff_success: Callable[[], None] | None = None,
) -> asyncio.AbstractServer:
    config = Path(config_path)
    trust = Path(trust_dir)
    lifecycle_update_lock = asyncio.Lock()
    runtime_config_save_lock = asyncio.Lock()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        lifecycle_update_succeeded = False
        lifecycle_handoff_succeeded = False
        try:
            raw = await reader.readline()
            if len(raw) > MAX_REQUEST_BYTES:
                response_payload: dict[str, Any] = _result_payload(
                    _failure("request_too_large")
                )
            elif not raw.endswith(b"\n"):
                response_payload = _result_payload(_failure("invalid_request"))
            else:
                body = raw[:-1]
                try:
                    decoded = json.loads(body)
                except json.JSONDecodeError:
                    decoded = None
                if (
                    isinstance(decoded, dict)
                    and set(decoded) == {"kind", "host_id", "payload"}
                    and decoded.get("kind") == "policy_state_challenge"
                ):
                    response_payload = _execute_policy_state_request(
                        decoded, config_path=config, trust_dir=trust,
                        expected_uid=expected_uid, expected_gid=expected_gid,
                    )
                elif (
                    isinstance(decoded, dict)
                    and set(decoded) == {"kind", "authorization"}
                    and decoded.get("kind") == "policy_apply"
                ):
                    response_payload = _execute_policy_apply_request(
                        decoded, config_path=config, trust_dir=trust,
                        expected_uid=expected_uid, expected_gid=expected_gid,
                    )
                elif (
                    isinstance(decoded, dict)
                    and decoded.get("kind") == "runtime_config_save"
                ):
                    # Hold the CAS comparison through replacement: concurrent saves must
                    # observe a conflict instead of silently overwriting one another.
                    async with runtime_config_save_lock:
                        response_payload = _save_runtime_config_request(decoded, config_path=config)
                else:
                    is_lifecycle_update = (
                        isinstance(decoded, dict)
                        and decoded.get("operation") == "lifecycle_update"
                    )
                    is_lifecycle_handoff = (
                        isinstance(decoded, dict)
                        and decoded.get("operation") == "lifecycle_handoff"
                    )
                    stream_enabled = (
                        isinstance(decoded, dict)
                        and decoded.get("operation") == "exec"
                        and decoded.get("stream_progress") is True
                    )

                    async def forward_progress(stream: str, chunk: bytes) -> None:
                        # Already bounded by executor output policy. One binary
                        # chunk per local socket frame, no extra storage/queue.
                        if stream not in {"stdout", "stderr"} or len(chunk) > 4096:
                            return
                        frame = json.dumps(
                            {
                                "kind": "progress",
                                "stream": stream,
                                "chunk_b64": base64.b64encode(chunk).decode("ascii"),
                            },
                            separators=(",", ":"),
                        ).encode("utf-8") + b"\n"
                        try:
                            writer.write(frame)
                            await writer.drain()
                        except (ConnectionError, OSError):
                            # A disconnected caller must not kill an already
                            # authorized mutating command mid-execution.
                            pass

                    if is_lifecycle_update or is_lifecycle_handoff:
                        async with lifecycle_update_lock:
                            result = await _execute_root_request(body, config)
                    else:
                        result = await _execute_root_request(
                            body, config, progress=forward_progress if stream_enabled else None
                        )
                    response_payload = _result_payload(result)
                    if stream_enabled:
                        response_payload = {"kind": "result", "payload": response_payload}
                    lifecycle_update_succeeded = (
                        is_lifecycle_update and result.status is ExecutionStatus.SUCCESS
                    )
                    lifecycle_handoff_succeeded = (
                        is_lifecycle_handoff and result.status is ExecutionStatus.SUCCESS
                    )
            encoded = json.dumps(
                response_payload, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8") + b"\n"
            if len(encoded) > MAX_RESPONSE_BYTES:
                encoded = json.dumps(
                    _result_payload(_failure("response_too_large")),
                    separators=(",", ":"),
                ).encode("utf-8") + b"\n"
            writer.write(encoded)
            await writer.drain()
            if lifecycle_update_succeeded and on_lifecycle_update_success is not None:
                on_lifecycle_update_success()
            if lifecycle_handoff_succeeded:
                callback = on_lifecycle_handoff_success or _queue_lifecycle_service_handoff
                callback()
        except (ConnectionError, OSError, ValueError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    if inherited_socket is not None:
        inherited_socket.setblocking(False)
        return await asyncio.start_unix_server(
            handle,
            sock=inherited_socket,
            limit=MAX_REQUEST_BYTES + 1024,
        )

    target = Path(socket_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() or target.is_socket():
        target.unlink()
    return await asyncio.start_unix_server(
        handle,
        path=str(target),
        limit=MAX_REQUEST_BYTES + 1024,
    )


def _systemd_inherited_socket() -> socket.socket | None:
    try:
        listen_pid = int(os.environ.get("LISTEN_PID", "0"))
        listen_fds = int(os.environ.get("LISTEN_FDS", "0"))
    except ValueError:
        return None
    if listen_pid != os.getpid() or listen_fds < 1:
        return None
    inherited = socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM)
    inherited.set_inheritable(False)
    return inherited


async def _run_server(socket_path: Path) -> None:
    inherited = _systemd_inherited_socket()
    lifecycle_update_completed = asyncio.Event()
    server = await serve_privileged_socket(
        socket_path=socket_path,
        config_path=DEFAULT_CONFIG_PATH,
        inherited_socket=inherited,
        on_lifecycle_update_success=lifecycle_update_completed.set,
    )
    async with server:
        await lifecycle_update_completed.wait()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel-bs-privileged")
    parser.add_argument(
        "--socket-path",
        type=Path,
        default=DEFAULT_SOCKET_PATH,
        help="standalone socket path; systemd socket activation ignores this",
    )
    parser.add_argument(
        "--finalize-lifecycle-handoff",
        default=None,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--lifecycle-handoff-marker",
        type=Path,
        default=DEFAULT_LIFECYCLE_HANDOFF_MARKER,
        help=argparse.SUPPRESS,
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if args.finalize_lifecycle_handoff is not None:
        _finalize_lifecycle_service_handoff(
            args.finalize_lifecycle_handoff,
            marker_path=args.lifecycle_handoff_marker,
        )
        return
    try:
        asyncio.run(_run_server(args.socket_path))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
