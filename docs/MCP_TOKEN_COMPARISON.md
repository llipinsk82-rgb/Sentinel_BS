# MCP fixture comparison

Deterministic fake-service calls on the same server revision under both response profiles. No live host, model, or provider call is made. Model round trips, success and retries for real tasks, provider input/output/cache usage, and billed credits are UNKNOWN. Elapsed time is local tool-call time and varies by machine.

Estimated tokens = text-content characters / 4, only an approximation. Structured content is measured separately; clients may expose one or both representations, and counting both as provider input would be unjustified. Bytes are UTF-8 encoded JSON payload bytes, not credits.

| Profile | Workflow | Tool calls | Model round trips | Text chars | Text UTF-8 bytes | Structured chars | Structured UTF-8 bytes | Est. text tokens | Elapsed ms | Retries | Task success | Credits |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---|---|---|
| legacy | inventory | 1 | UNKNOWN | 770 | 770 | 646 | 646 | 192.5 | 0.45 | UNKNOWN | UNKNOWN | UNKNOWN |
| legacy | service status | 1 | UNKNOWN | 1898 | 1900 | 1322 | 1324 | 474.5 | 0.28 | UNKNOWN | UNKNOWN | UNKNOWN |
| legacy | targeted file read | 1 | UNKNOWN | 2161 | 2281 | 1589 | 1709 | 540.2 | 0.20 | UNKNOWN | UNKNOWN | UNKNOWN |
| legacy | search | 1 | UNKNOWN | 3811 | 3811 | 3239 | 3239 | 952.8 | 0.28 | UNKNOWN | UNKNOWN | UNKNOWN |
| legacy | git status/diff | 2 | UNKNOWN | 3795 | 3795 | 2651 | 2651 | 948.8 | 0.34 | UNKNOWN | UNKNOWN | UNKNOWN |
| legacy | test failure | 1 | UNKNOWN | 6420 | 6420 | 5848 | 5848 | 1605.0 | 0.26 | UNKNOWN | UNKNOWN | UNKNOWN |
| legacy | long job | 2 | UNKNOWN | 21244 | 21244 | 20100 | 20100 | 5311.0 | 0.69 | UNKNOWN | UNKNOWN | UNKNOWN |
| legacy | long job with wait | 1 | UNKNOWN | 19621 | 19621 | 19049 | 19049 | 4905.2 | 0.52 | UNKNOWN | UNKNOWN | UNKNOWN |
| legacy | long job full recovery | 1 | UNKNOWN | 19621 | 19621 | 19049 | 19049 | 4905.2 | 0.47 | UNKNOWN | UNKNOWN | UNKNOWN |
| legacy | reconnect | 1 | UNKNOWN | 19621 | 19621 | 19049 | 19049 | 4905.2 | 0.46 | UNKNOWN | UNKNOWN | UNKNOWN |
| legacy | policy rejection | 1 | UNKNOWN | 1634 | 1634 | 1062 | 1062 | 408.5 | 0.22 | UNKNOWN | UNKNOWN | UNKNOWN |
| legacy | authorized staging edit | 1 | UNKNOWN | 1661 | 1661 | 1081 | 1081 | 415.2 | 0.32 | UNKNOWN | UNKNOWN | UNKNOWN |
| legacy | recent audit | 1 | UNKNOWN | 2950 | 2950 | 2662 | 2662 | 737.5 | 0.42 | UNKNOWN | UNKNOWN | UNKNOWN |
| compact | inventory | 1 | UNKNOWN | 162 | 162 | 187 | 187 | 40.5 | 0.18 | UNKNOWN | UNKNOWN | UNKNOWN |
| compact | service status | 1 | UNKNOWN | 343 | 343 | 366 | 366 | 85.8 | 0.70 | UNKNOWN | UNKNOWN | UNKNOWN |
| compact | targeted file read | 1 | UNKNOWN | 669 | 789 | 682 | 802 | 167.2 | 0.18 | UNKNOWN | UNKNOWN | UNKNOWN |
| compact | search | 1 | UNKNOWN | 1239 | 1239 | 1254 | 1254 | 309.8 | 0.32 | UNKNOWN | UNKNOWN | UNKNOWN |
| compact | git status/diff | 2 | UNKNOWN | 811 | 811 | 837 | 837 | 202.8 | 0.32 | UNKNOWN | UNKNOWN | UNKNOWN |
| compact | test failure | 1 | UNKNOWN | 4964 | 4964 | 4981 | 4981 | 1241.0 | 0.20 | UNKNOWN | UNKNOWN | UNKNOWN |
| compact | long job | 2 | UNKNOWN | 7638 | 7642 | 7675 | 7679 | 1909.5 | 0.39 | UNKNOWN | UNKNOWN | UNKNOWN |
| compact | long job with wait | 1 | UNKNOWN | 7469 | 7473 | 7489 | 7493 | 1867.2 | 0.21 | UNKNOWN | UNKNOWN | UNKNOWN |
| compact | long job full recovery | 1 | UNKNOWN | 18947 | 18947 | 19049 | 19049 | 4736.8 | 0.26 | UNKNOWN | UNKNOWN | UNKNOWN |
| compact | reconnect | 1 | UNKNOWN | 7469 | 7473 | 7489 | 7493 | 1867.2 | 0.18 | UNKNOWN | UNKNOWN | UNKNOWN |
| compact | policy rejection | 1 | UNKNOWN | 166 | 166 | 181 | 181 | 41.5 | 0.08 | UNKNOWN | UNKNOWN | UNKNOWN |
| compact | authorized staging edit | 1 | UNKNOWN | 284 | 284 | 307 | 307 | 71.0 | 0.15 | UNKNOWN | UNKNOWN | UNKNOWN |
| compact | recent audit | 1 | UNKNOWN | 971 | 971 | 1062 | 1062 | 242.8 | 0.14 | UNKNOWN | UNKNOWN | UNKNOWN |

| Profile | tools/list JSON chars | tools/list UTF-8 bytes |
|---|---:|---:|
| legacy | 15634 | 15634 |
| compact | 15634 | 15634 |

Audit compares the same ten events. Polling and bounded wait start at the same running job and reach the same terminal result. Their two versus one tool calls are fixture counts. Authorization, real reconnects and actual model scheduling are outside this fixture. For paired provider runs, use identical prompts, model, effort, client, and fixture revision and record provider usage separately.

