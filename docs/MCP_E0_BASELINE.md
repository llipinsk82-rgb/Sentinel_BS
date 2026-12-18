# MCP E0 fixture baseline

Historical fixture snapshot from local commit `42b2bd3ed42b4fe6309a307127b656ef9118b88f`. Its columns label text characters and text UTF-8 bytes separately; this fixture was ASCII-only, so the numbers coincide. Use `docs/MCP_TOKEN_COMPARISON.md` for the newer paired fixture revision. Do not compare rows across the two fixture revisions as a controlled before/after test.

Deterministic fake-service calls on the same server revision under both response profiles. No live host, model, or provider call is made. Success and retries for real tasks, provider input/output/cache usage, and billed credits are unknown. Elapsed time is local tool-call time and varies by machine.

Estimated tokens = model-visible text characters / 4; this is only an approximation. Structured content is reported separately because clients may expose it as well. Bytes below are UTF-8 bytes of the text content.

| Profile | Workflow | Calls | Text chars | Text bytes | Structured chars | Est. text tokens | Elapsed ms | Retries | Task success | Credits |
|---|---|---:|---:|---:|---:|---:|---:|---|---|---|
| legacy | inventory | 1 | 161 | 161 | 147 | 40.2 | 0.22 | unknown | unknown | unknown |
| legacy | service status | 1 | 1792 | 1792 | 1220 | 448.0 | 0.17 | unknown | unknown | unknown |
| legacy | targeted file read | 1 | 2061 | 2061 | 1489 | 515.2 | 0.12 | unknown | unknown | unknown |
| legacy | search | 1 | 1799 | 1799 | 1227 | 449.8 | 0.13 | unknown | unknown | unknown |
| legacy | git status/diff | 2 | 3795 | 3795 | 2651 | 948.8 | 0.24 | unknown | unknown | unknown |
| legacy | test failure | 1 | 6420 | 6420 | 5848 | 1605.0 | 0.15 | unknown | unknown | unknown |
| legacy | long job | 2 | 21244 | 21244 | 20100 | 5311.0 | 0.35 | unknown | unknown | unknown |
| legacy | reconnect | 1 | 19621 | 19621 | 19049 | 4905.2 | 0.21 | unknown | unknown | unknown |
| legacy | policy rejection | 1 | 1634 | 1634 | 1062 | 408.5 | 0.10 | unknown | unknown | unknown |
| legacy | authorized staging edit | 1 | 1677 | 1677 | 1101 | 419.2 | 0.14 | unknown | unknown | unknown |
| compact | inventory | 1 | 124 | 124 | 147 | 31.0 | 0.12 | unknown | unknown | unknown |
| compact | service status | 1 | 300 | 300 | 313 | 75.0 | 0.13 | unknown | unknown | unknown |
| compact | targeted file read | 1 | 569 | 569 | 582 | 142.2 | 0.08 | unknown | unknown | unknown |
| compact | search | 1 | 307 | 307 | 320 | 76.8 | 0.10 | unknown | unknown | unknown |
| compact | git status/diff | 2 | 811 | 811 | 837 | 202.8 | 0.17 | unknown | unknown | unknown |
| compact | test failure | 1 | 4928 | 4928 | 4941 | 1232.0 | 0.10 | unknown | unknown | unknown |
| compact | long job | 2 | 7566 | 7570 | 7595 | 1891.5 | 0.24 | unknown | unknown | unknown |
| compact | reconnect | 1 | 7450 | 7454 | 7468 | 1862.5 | 0.14 | unknown | unknown | unknown |
| compact | policy rejection | 1 | 131 | 131 | 142 | 32.8 | 0.06 | unknown | unknown | unknown |
| compact | authorized staging edit | 1 | 177 | 177 | 194 | 44.2 | 0.10 | unknown | unknown | unknown |

| Profile | tools/list JSON chars |
|---|---:|
| legacy | 15171 |
| compact | 15171 |

Fixtures cover inventory, service status, file read, search, git, failure output, long-job polling, reconnect, a denied response, and edit. These fake responses do not exercise real authorization or task verification. For paired provider runs, use identical prompts, model, effort, client, and fixture revision and record provider usage separately.

