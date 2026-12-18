# MCP fixture comparison

Deterministic fake-service calls on the same server revision under both response profiles. No live host, model, or provider call is made. Success and retries for real tasks, provider input/output/cache usage, and billed credits are unknown. Elapsed time is local tool-call time and varies by machine.

Estimated tokens = text-content characters / 4, only an approximation. Structured content is measured separately; clients may expose one or both representations, and counting both as provider input would be unjustified. Bytes are UTF-8 encoded JSON payload bytes, not credits.

| Profile | Workflow | Calls | Text chars | Text UTF-8 bytes | Structured chars | Structured UTF-8 bytes | Est. text tokens | Elapsed ms | Retries | Task success | Credits |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|
| legacy | inventory | 1 | 770 | 770 | 646 | 646 | 192.5 | 0.36 | unknown | unknown | unknown |
| legacy | service status | 1 | 1792 | 1792 | 1220 | 1220 | 448.0 | 0.28 | unknown | unknown | unknown |
| legacy | targeted file read | 1 | 2061 | 2061 | 1489 | 1489 | 515.2 | 0.18 | unknown | unknown | unknown |
| legacy | search | 1 | 3813 | 3813 | 3241 | 3241 | 953.2 | 0.20 | unknown | unknown | unknown |
| legacy | git status/diff | 2 | 3795 | 3795 | 2651 | 2651 | 948.8 | 0.32 | unknown | unknown | unknown |
| legacy | test failure | 1 | 6420 | 6420 | 5848 | 5848 | 1605.0 | 0.18 | unknown | unknown | unknown |
| legacy | long job | 2 | 21244 | 21244 | 20100 | 20100 | 5311.0 | 0.41 | unknown | unknown | unknown |
| legacy | long job with wait | 1 | 19621 | 19621 | 19049 | 19049 | 4905.2 | 0.24 | unknown | unknown | unknown |
| legacy | reconnect | 1 | 19621 | 19621 | 19049 | 19049 | 4905.2 | 0.23 | unknown | unknown | unknown |
| legacy | policy rejection | 1 | 1634 | 1634 | 1062 | 1062 | 408.5 | 0.18 | unknown | unknown | unknown |
| legacy | authorized staging edit | 1 | 1677 | 1677 | 1101 | 1101 | 419.2 | 0.23 | unknown | unknown | unknown |
| legacy | recent audit | 1 | 14790 | 14790 | 13302 | 13302 | 3697.5 | 0.86 | unknown | unknown | unknown |
| compact | inventory | 1 | 162 | 162 | 187 | 187 | 40.5 | 0.19 | unknown | unknown | unknown |
| compact | service status | 1 | 300 | 300 | 313 | 313 | 75.0 | 0.17 | unknown | unknown | unknown |
| compact | targeted file read | 1 | 569 | 569 | 582 | 582 | 142.2 | 0.11 | unknown | unknown | unknown |
| compact | search | 1 | 1239 | 1239 | 1254 | 1254 | 309.8 | 0.19 | unknown | unknown | unknown |
| compact | git status/diff | 2 | 811 | 811 | 837 | 837 | 202.8 | 0.21 | unknown | unknown | unknown |
| compact | test failure | 1 | 4964 | 4964 | 4981 | 4981 | 1241.0 | 0.18 | unknown | unknown | unknown |
| compact | long job | 2 | 7638 | 7642 | 7675 | 7679 | 1909.5 | 0.39 | unknown | unknown | unknown |
| compact | long job with wait | 1 | 7469 | 7473 | 7489 | 7493 | 1867.2 | 0.21 | unknown | unknown | unknown |
| compact | reconnect | 1 | 7469 | 7473 | 7489 | 7493 | 1867.2 | 0.18 | unknown | unknown | unknown |
| compact | policy rejection | 1 | 166 | 166 | 181 | 181 | 41.5 | 0.08 | unknown | unknown | unknown |
| compact | authorized staging edit | 1 | 177 | 177 | 194 | 194 | 44.2 | 0.15 | unknown | unknown | unknown |
| compact | recent audit | 1 | 971 | 971 | 1062 | 1062 | 242.8 | 0.13 | unknown | unknown | unknown |

| Profile | tools/list JSON chars | tools/list UTF-8 bytes |
|---|---:|---:|
| legacy | 15634 | 15634 |
| compact | 15634 | 15634 |

Fixtures cover inventory, service status, file read, search, git, failure output, long-job polling, reconnect, a denied response, and edit. These fake responses do not exercise real authorization or task verification. For paired provider runs, use identical prompts, model, effort, client, and fixture revision and record provider usage separately.

