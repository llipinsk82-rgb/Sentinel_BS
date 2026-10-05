# Sentinel_BS Private Operator Simplification — Design

Date: 2026-10-05
Status: design approved in chat; awaiting written-spec review
Scope: product/UI simplification + command-policy syntax simplification

## 1. Product intent

Sentinel_BS is a private operator tool for one owner and a small number of the owner's VPS/hosts on the same trusted infrastructure.

The primary client is ChatGPT. The product exists so ChatGPT can connect to an enrolled host, inspect it, run permitted commands, edit files, and perform maintenance without the owner having to SSH manually.

It is not a multi-tenant SaaS product, not a general server-management suite, and not a policy-management product for third-party administrators.

Success means:
- the owner can understand the whole product at a glance;
- ChatGPT can do normal infrastructure work without fighting unnecessary policy ceremony;
- permissions remain explicit and predictable;
- the normal UI stays close to the simplicity of SentinelX.

## 2. Product surface

The primary navigation contains exactly:

- Hosts
- Activity

There is no normal Settings page.

Global/infrastructure constants that rarely change stay in server configuration/environment rather than becoming UI.

### Hosts

The Hosts page is the home screen.

It contains:
- online/offline summary;
- Enroll host action;
- compact host cards/rows;
- disabled/offline hosts shown separately when useful.

A host card shows only useful operational state:
- display name;
- online/offline/disabled state;
- host ID;
- agent/release version;
- last seen;
- OS;
- CPU/RAM/disk summary when telemetry is available;
- small recent-activity indicator.

Primary host actions:
- View activity
- View config
- Edit config

Overflow menu:
- Restart agent
- Disable / Enable host
- Uninstall

No permanent host tab bar is required.

Separate Operations, Files, Services, Git and Policy Manager pages are removed from the normal product surface. Their underlying capabilities may remain as internal/MCP primitives when ChatGPT needs them, but they are not separate user-facing products.

### Activity

Two activity views are kept.

Global Activity:
- recent operations across all hosts;
- host;
- operation type;
- time;
- duration;
- success/failure;
- returned-size/compact result metadata where useful;
- expandable lightweight trace/details.

Per-host Activity:
- full recent activity for that host;
- command/request details useful to the owner;
- outcome and timing;
- no extra dashboards or policy-management ceremony.

The UI should prefer a compact table/list rather than cards for every event.

### Configuration

Each host has:
- View config
- Edit config

View config is a readable summary of the effective configuration. Examples:
- allowed commands;
- file-access paths if configured;
- managed services if configured;
- optional playbooks if configured.

Edit config is intentionally simple:
- page title;
- one large YAML editor;
- Review changes;
- Cancel.

Review validates the document and shows only the meaningful change summary needed before apply.

Audit, backup, rollback, compare-and-swap protection, validation and recovery remain backend guarantees. They should not dominate the normal UI.

## 3. Human-facing YAML

The configuration must be understandable without knowing Sentinel_BS internals.

A minimal host may be as small as:

```yaml
agent:
  label: os1

allowed_commands:
  - hostname
  - uptime
  - sudo cp
  - sudo systemctl status
```

Optional advanced sections may exist when actually needed, but are omitted by default.

Do not require the owner to express normal command permissions using:
- `privileged: true`;
- `allowed_subcommands`;
- capability flags that can be derived;
- default limits;
- default security values.

Those are implementation details or optional overrides.

## 4. Command permission semantics

Command rules use token-prefix matching, not raw string-prefix matching.

Examples:

```yaml
allowed_commands:
  - sudo
```

means unrestricted sudo. Any invocation whose first token is `sudo` is allowed.

```yaml
allowed_commands:
  - sudo cp
```

allows `sudo cp ...` with arbitrary normal `cp` arguments, but does not allow `sudo rm`, `sudo mv`, `sudo bash`, etc.

```yaml
allowed_commands:
  - sudo systemctl restart nginx
```

allows invocations beginning with exactly those tokens and then any additional arguments that are part of the same process invocation.

Likewise:

```yaml
allowed_commands:
  - git
```

allows any direct `git ...` invocation, while:

```yaml
allowed_commands:
  - git status
```

allows only the narrower token prefix.

### Shell-control safety

A narrow rule must not be widened by shell syntax.

For example, with only:

```yaml
- sudo cp
```

this is allowed:

```text
sudo cp -a /src /dst
```

but a request equivalent to:

```text
sudo cp /src /dst && rm -rf /something
```

must not obtain permission from the `sudo cp` rule.

The authorization decision is made over the parsed process argv/token sequence, not by checking whether a raw shell string starts with permitted text.

If the owner explicitly permits a shell, for example `sudo bash` or unrestricted `sudo`, the resulting broader authority is intentional.

### Rule breadth

Shorter rules intentionally grant broader authority:

- `sudo` = all sudo operations;
- `sudo cp` = cp through sudo;
- `sudo cp -a` = only the narrower prefix;
- `cp` and `sudo cp` are independent permissions.

The UI should make this breadth obvious during review, but should not replace the simple YAML with a complex rule builder.

## 5. Internal compatibility model

The external YAML becomes the source of truth for the owner.

Implementation may translate the simple token-prefix rules into an internal normalized representation for:
- execution authorization;
- semantic diff;
- risk classification;
- audit;
- legacy compatibility.

The existing structured rule model may be retained internally during migration if that reduces risk.

Legacy structured rules must remain readable during a transition, but newly rendered/default configs should use the simple syntax.

No existing host should become more permissive merely because its config was migrated or re-rendered.

## 6. Defaults and optional sections

Normal configs should not repeat defaults.

Defaults such as:
- execution enabled when command rules exist;
- standard timeouts/output limits;
- heartbeat;
- trusted-fetch defaults;
- normal agent lifecycle constants;

belong in code unless the owner explicitly overrides them.

Optional sections such as file paths, services, or playbooks are shown only when present and useful.

The project should prefer deleting unnecessary configuration surface over documenting it.

## 7. Security model for this private deployment

This project assumes:
- one trusted owner;
- only the owner's hosts;
- controlled network/infrastructure;
- ChatGPT as the main remote operator.

Therefore the product should not add multi-tenant controls, roles, billing, plans, integration marketplaces, or defensive UI ceremony that exists only for a public SaaS.

However, backend correctness remains required:
- explicit per-host permission configuration;
- validated YAML;
- authenticated owner access;
- CSRF/origin protection for browser mutations;
- audit trail;
- safe config apply;
- backup/rollback;
- no silent privilege expansion.

`sudo` is deliberately allowed to mean full root when the owner writes it. The system must not second-guess that explicit choice.

## 8. What is removed from the product surface

Remove or retire from normal navigation/workflow:
- Settings;
- separate Operations page;
- separate Files page;
- separate Services page;
- separate Git page;
- visible Policy Manager complexity;
- configuration wizard/rule-builder UI;
- permanent specialist host navigation;
- duplicate status cards and explanatory panels that do not change the owner's decision.

Do not remove MCP/backend primitives solely because their dedicated UI is removed. ChatGPT may still need them.

## 9. Migration strategy

Implementation should be staged:

1. Add the new command-rule parser/normalizer with tests while preserving legacy structured input.
2. Add deterministic authorization tests for broad and narrow rules, especially `sudo` and `sudo cp`.
3. Render new configs in the simple syntax.
4. Simplify Config View/Edit.
5. Simplify Hosts and Activity navigation/surfaces.
6. Remove Settings and specialist pages from normal navigation.
7. Only after parity is proven, prune dead UI/backend code that is no longer referenced.
8. Roll out one host at a time before fleet-wide migration.

No production policy migration happens merely because the UI changes.

## 10. Acceptance criteria

The design is complete when all of the following are true:

- Primary navigation is only `Hosts | Activity`.
- Enroll is available from Hosts.
- A host exposes View activity, View config, Edit config and a small overflow lifecycle menu.
- Config editing is one YAML editor with Review changes / Cancel.
- A config containing `- sudo` grants unrestricted sudo.
- A config containing only `- sudo cp` permits sudo cp invocations but rejects other sudo commands.
- Narrow command rules cannot be escaped through shell-control syntax.
- Legacy structured command rules remain readable during migration.
- Existing security/audit/rollback protections continue to work without cluttering the normal UI.
- No host becomes more permissive as a side effect of migration.
- The final product feels like a small private operator tool, not a server-management suite.
