# SB-LIVE-001 — Live Job Progress & Telemetry

Status: IN_PROGRESS
Priority: current Sentinel BS development plan, after production safety/OTA blockers and before convenience work.

## Goal

Expose truthful, bounded, real-time job state across Agent -> Hub -> API/MCP -> Web Panel without widening host YAML permissions.

## Contract

Ordinary stdout/stderr is streamed as bounded live tails. Numeric progress is optional and MUST remain null unless the operation can measure it.

Structured scripts may emit a single-line marker on stdout:

```text
@@SENTINEL_PROGRESS {"stage":"copy","bytes_done":1048576,"bytes_total":8388608}
```

Supported fields:
- stage: short human-readable phase name.
- percent: 0..100 only when the script can measure it.
- bytes_done / bytes_total: non-negative integers. Percent is derived when both are present.
- speed_bps / eta_seconds: optional explicit finite values. When byte counters advance, the agent derives current speed and ETA from observed deltas.

No field is guessed. Unknown values remain null.

## Native Windows tools

The agent can parse truthful native console progress without structured markers when the tool exposes it.

For **Robocopy**:
- do not use `/NP` when live progress is required; it suppresses copy percentages;
- when `/LOG` or `/UNILOG` is used, add `/TEE` so progress also reaches the agent console stream;
- add `/BYTES` when exact byte counts are required;
- `/ETA` may be used for Robocopy's own per-file estimate;
- the agent reports byte-derived percent/speed/ETA automatically only for an unambiguous single-file Robocopy job. Multi-file Robocopy output is not converted into a fake whole-job percentage.

Native progress bars such as DISM's `[==== 42.0% ====]` are reported as percent only; byte counts, speed and ETA remain null unless the tool exposes enough measured data.

## Script examples

### PowerShell

```powershell
$total = (Get-Item -LiteralPath $src).Length
$done = 0L
$in = [IO.File]::OpenRead($src)
$out = [IO.File]::Create($dst)
try {
  $buf = New-Object byte[] (4MB)
  while (($n = $in.Read($buf,0,$buf.Length)) -gt 0) {
    $out.Write($buf,0,$n); $done += $n
    '@@SENTINEL_PROGRESS ' + (@{stage='copy';bytes_done=$done;bytes_total=$total} | ConvertTo-Json -Compress)
  }
} finally { $in.Dispose(); $out.Dispose() }
```

### Bash

```bash
total=$(stat -c %s "$src")
done=0
while IFS= read -r -d '' chunk; do
  # operation updates done with real bytes processed
  printf '@@SENTINEL_PROGRESS {"stage":"copy","bytes_done":%s,"bytes_total":%s}\n' "$done" "$total"
done
```

### Python

```python
import json
print("@@SENTINEL_PROGRESS " + json.dumps({
    "stage": "download",
    "bytes_done": done,
    "bytes_total": total,
}), flush=True)
```

## Resource bounds

- Agent emits at most one output-triggered update per second plus a 2-second heartbeat.
- Live stdout/stderr tails are capped at 16 KiB each in a progress frame.
- Hub retains at most 128 progress snapshots per job; MCP returns at most 32.
- Existing final stdout/stderr budgets and redaction remain authoritative.
- Progress is redacted on the agent and again on the Hub.
- No extra YAML capability or host privilege is introduced.

## Job states

- waiting: queued/dispatched before execution slot acquisition.
- active: running with recent progress heartbeat.
- suspended: running but progress heartbeat is stale (>10 s) or explicitly reported suspended.
- finished: success, failed, timed_out or cancelled.

## Acceptance

1. Large file copy with byte counters.
2. Internet download with byte counters.
3. Software installation with live output; percent only when installer exposes it.
4. Long script with live output/heartbeat and null percent/ETA.
5. Failure preserves live history and final diagnostics.
6. Safe cancellation terminates the child process/job and reports cancelled.
7. Disconnect/reconnect preserves Hub progress history; stale running state becomes suspended.
8. Parallel jobs retain independent progress streams.
9. MCP job_get and Web Panel expose the same current telemetry.
10. Existing regression suite remains green.

## Controlled whole-tree copy (Windows)

For a stable local source tree and a NEW destination directory, use `tools/copy_windows_progress.ps1`:

```powershell
powershell.exe -NoProfile -NonInteractive -File tools/copy_windows_progress.ps1 -Source D:\source -Destination E:\new-folder
```

The helper inventories ordinary files before copying, sums their logical lengths, writes in chunks and emits structured byte counters for the entire planned tree. Empty directories and zero-byte files are copied. Unknown speed/ETA remain null until measured; successful completion reports the full byte count and ETA zero. It refuses existing destinations, overlapping paths, volume roots, and reparse points. Source data must remain stable and the destination parent must be trusted and not concurrently modified. Errors leave partial output for inspection; no automatic deletion or overwrite is performed.

This is a data-copy helper, not a mirror, clone, incremental synchronizer or system backup: it does not preserve ACLs, alternate data streams, sparse allocation or all file attributes. It does not estimate bytes for arbitrary Robocopy jobs. Native Robocopy whole-job byte progress is suppressed for recursive, multithreaded and list-only modes even with a literal file specification. Use a controlled structured operation when copying a full tree with truthful aggregate telemetry.
