# Reins — policy, approval & audit for AI agent actions

> Early beta. Local hook enforcement includes the P0.2 delivery/durability remediation; the hosted control plane remains opt-in. Looking for 3 design partners.

Reins has two independent enforcement paths:

| Path | What it does | Status |
|---|---|---|
| **Local hook** (`reins-hook`) | Evaluates Claude Code `PreToolUse` actions before they run. Deny, ask, or allow locally. Signed policy, hash-chained WAL, and optional eager server anchoring. | **P0.1 in 0.5.0** |
| **Hosted control plane** | MCP tools and API for actions routed through Reins: tenant policies, human approval, database-enforced append-only audit. | Existing |

The local hook is real enforcement for the tool calls Claude Code sends through its hook API. The hosted plane governs the actions you explicitly submit to it. Neither path sees traffic you do not route through it.

## Limitations (read this first)

- **The local hook covers Claude Code `PreToolUse`/`PostToolUse` only.** Other agents and editors need their own adapter. There is still no transparent proxy for arbitrary MCP servers.
- **Local v1 snapshots are unsigned and are accepted only outside production.** Production requires `reins.policy.v2` with an Ed25519 signature from a public key pinned in the package. The signing private key is not shipped and does not live under `~/.remand`.
- **WAL anchoring covers the last checkpoint received from the server.** A signed anchor detects truncation, deletion, rollback, and rewriting at or below that checkpoint. Entries newer than the last acknowledged server head are protected by the local high-water mark, but are not yet anchored remotely.
- **Asynchronous delivery is not remote durability.** With an API configured, flush runs in the background with retry/backoff. A local ALLOW means the decision and its WAL write completed; it does not mean the server already acknowledged the entry. Compliance/eager mode is available when acknowledgement must gate the action.
- **Same-user execution is a residual boundary, not absolute containment.** The agent and hook normally share an OS identity. Guards resolve real paths and protect Reins state, and strict mode uses an allowlist, but obfuscated code, runtime-computed paths, or a user who can modify the package/trust root can still bypass policy. Strong containment requires a separate OS identity or broker.
- **The command guards are not a sandbox.** Even allowlisted commands (`npm test`, `node script.js`) execute repository code with the user's permissions. Network access and side effects inside the workspace are not prevented.
- **The hosted control plane only sees actions submitted to it.** Calls to other MCP servers are not intercepted.
- **No SSO/SCIM**, no web dashboard, and no self-serve signup yet. Tenant keys are provisioned for early users (open an issue or contact the maintainer).
- **Hosted demo** runs on a free tier: the first request after inactivity may take ~50 seconds to wake up.
- **Not affiliated** with [reins.sh](https://www.reins.sh) (pegasi-ai/reins) or [Rein Security](https://reinsec.io).

## Local hook enforcement (new)

`reins-hook` is a dependency-free Node binary. Claude Code invokes it before a tool call, writes the hook payload to stdin, and reads the exit code.

| Decision | Exit code | Output |
|---|---:|---|
| `ALLOW` | `0` | nothing |
| `ASK` | `0` | `hookSpecificOutput.permissionDecision = "ask"` on stdout |
| `DENY` | `2` | reason on stderr |

Every failure path denies: malformed JSON, empty stdin, evaluation deadline exceeded, an uncaught exception, a corrupt or rolled-back WAL, an invalid policy, an unwritable audit file, and an audit anchor/flush failure. `ASK` is emitted only for the explicitly selected `claude-code` client. `generic` or an unknown client maps `ASK` to `DENY` with exit `2`; an error writing the ASK JSON (including EPIPE) also denies with exit `2`. Audit records distinguish `engineEffect` from `emittedEffect` and include the reason for any downgrade.

### Install

Requires Node.js 20+ (CI and the results below use Node 22).

```bash
git clone https://github.com/Robbin360/reins-mcp
cd reins-mcp
npm install
npm run build

node build/bin/reins-hook.js install --user     # ~/.claude/settings.json
# or, for the current project:
node build/bin/reins-hook.js install            # ./.claude/settings.json

node build/bin/reins-hook.js policy init
node build/bin/reins-hook.js policy verify
```

The installer merges into an existing `settings.json`, preserves unrelated hooks, and is idempotent. It writes `--client claude-code` explicitly into both commands. It also creates the audit directory, an empty WAL, the installation ID, and a genesis high-water mark once, so the first real tool call does not pay ACL setup. `--global` remains an alias for `--user`; neither installs a system-wide hook. `--settings <path>` targets a custom file and `--print` shows the commands without writing. `reins-hook uninstall [--user]` removes only Reins entries and preserves every unrelated hook. Windows installation/state creation applies explicit user/SYSTEM ACLs with `icacls`; POSIX files/directories use `0600`/`0700`.

### Local policy

The snapshot lives at `~/.remand/policies.json` (override with `REINS_POLICY_PATH`). `policy init` creates a local `reins.policy.v1` snapshot for non-strict use.

```bash
reins-hook policy init [--force] [--protected <dir>]...
reins-hook policy verify
reins-hook policy show
reins-hook policy path
```

Production requires `reins.policy.v2` with:

- `policyId`, `tenantId`, `sequence`, `issuedAt`, `notBefore`, `expiresAt`, and `keyId`;
- an Ed25519 signature over canonical JSON, verified against the public trust root pinned in the package;
- a positive TTL no longer than 24 hours, rejection of future timestamps beyond five minutes of clock skew, and rejection of expired snapshots;
- monotonic sequence state in `~/.remand/policy-state.json`. Lower sequences, same-sequence content changes, and unauthorized key/policy rotation are rejected as rollback. Production also requires a valid signed audit checkpoint before the first ALLOW or ASK (`audit.anchor-required` otherwise).

Missing, unsigned, expired, future, rolled-back, unknown-key, or badly signed policy denies in production. Recomputing SHA-256 does not help because the signature covers the policy body independently of the hash.

Precedence is **deny-overrides**, not first-rule-wins. Every matching rule is collected and the strongest effect wins, so a custom `allow` can never cancel a built-in `deny`. Built-in guards stay active even when the snapshot is missing or invalid.

A non-bypassable guard protects the Reins home, policy, anti-rollback state, WAL, cursor, signed anchor, installation id, locks, and temporary files. It is independent of cwd and snapshot and covers direct writes, MCP, redirects, copy/move/tee, delete/chmod, and link creation. Path comparisons expand environment variables and resolve the real path of the destination or its nearest existing ancestor, including symlinks, junctions, UNC aliases, and Windows 8.3 names.

Strict mode (`REINS_ENV=production`, `REINS_ENV=sensitive`, `REINS_REQUIRE_POLICY=1`, or sensitivity `confidential`/`restricted`) also enables the command allowlist. `REINS_STRICT_ALLOWLIST=1` enables it explicitly. Known workspace-scoped commands such as `npm test` can allow; unknown commands, inline interpreter code, and path arguments outside the workspace become ASK, or DENY for clients without ASK capability. This is command governance, not containment of the code those commands execute.

### Audit WAL

Every decision and every `PostToolUse` observation is appended to `~/.remand/audit/wal.jsonl`:

- monotonically increasing `seq`;
- `prevHash` + `hash` (`sha256:...`) over the canonical record, chaining each entry to the previous one;
- installation id, host, pid, timestamp, action digest, redacted preview, rule, reason, policy hash, and latency;
- `engineEffect` versus `emittedEffect`, delivery failures, aggregated `finalEffect` in `audit tail`, and structured `PostToolUse` outcome (`success`, `failure`, or `unknown`);
- `~/.remand/audit/local-head.json`, an O(1) high-water mark updated atomically after the WAL `fsync`;
- bounded backlog: `REINS_AUDIT_MAX_ENTRIES` (default 50,000) and `REINS_AUDIT_MAX_BYTES` (default 64 MiB), with explicit `audit.buffer-full` and no deletion of unacknowledged entries;
- append-only writes with `fsync` and an inter-process lock. Full-chain verification happens in `audit verify` and flush, not on every append.

```bash
reins-hook audit verify
reins-hook audit tail -n 20
reins-hook audit path
```

`audit verify` reports `INVALID` and exits `2` on a hash mismatch, a broken `prevHash`, a sequence gap, a changed `installationId`, a truncated final line, a WAL/HWM mismatch, an HWM missing with an existing WAL, or a local head behind the signed server checkpoint. Truncation before the first server checkpoint is therefore detected too. A `PostToolUse` that observes a tool run after a `DENY` is recorded as `unexpected-after-deny`; a different tool, session, or action digest is recorded as `audit.post-mismatch`.

### Flush to the control plane

```bash
reins-hook flush --url https://reins-api.onrender.com --key <tenant-key>
# or REINS_API_URL / REINS_API_KEY
```

Flush is **never destructive**. With `REINS_API_URL` configured, the default is **asynchronous delivery**: the local decision does not wait for the network. A detached worker retries with exponential backoff and preserves the backlog. The parent acquires the worker lock before spawning, so an active worker is reused instead of starting one Node process per action; the worker also drains entries appended while it is running. Delivery failure is recorded as `audit.delivery-failed` without changing the action's `finalEffect`.

`REINS_EAGER_FLUSH=1`, `REINS_COMPLIANCE=1`, or `REINS_MODE=compliance` selects blocking delivery. In that mode a delivery/checkpoint failure denies with `audit.eager-flush-failed`. Policy failures (signature, TTL, rollback), WAL write failures, HWM mismatches, and `audit.buffer-full` always deny independently of the delivery mode.

The ingest response must include a checkpoint with `schema=reins.audit-checkpoint.v1`, `installationId`, `seq`, `hash`, `issuedAt`, `keyId`, and an Ed25519 `signature`. It must match the acknowledged local record. Only then are the signed anchor and cursor written. Invalid signatures, hash mismatches, and partial failures leave the WAL and cursor unchanged; retries resume from the acknowledged sequence.

## What we still cannot fix

- **`disableAllHooks: true` is a model limit, not a hook bug.** If the client disables the PreToolUse hook, Claude Code never invokes `reins-hook`. The hook cannot exit, audit, or enforce because it is not asked to run. We cannot detect this from inside the same hook. The real mitigation is server-side: require a signed heartbeat/attestation or route agent traffic through a controlled proxy. Until then, this belongs in the threat model, not in a local retry loop.
- **A missing or deleted hook binary is also outside the hook.** If `npx` did not install the package, the binary was removed, or the configured command path is wrong, the OS reports a command-not-found style failure. The hook cannot append to the WAL from a process that never starts. Install checks and client config must be verified by the operator; server-side attestation/heartbeat is the control that closes this gap.
- **A child process that dies before writing output is not recoverable by the hook itself.** The hook controls its own decision output and its exit code, but it cannot resurrect a killed parent/client process. The current fail-closed contract covers every failure the hook process can observe: it exits `2` for malformed payloads, evaluation failures, unwritable WAL, deadline exceeded, and blocking delivery failures.
- **Async mode with the server down applies the local decision and keeps the server update pending.** The decision is enforced locally and the record is appended to the WAL, but delivery to the server is only best-effort with retry/backoff. If the agent or host dies before the worker delivers the backlog, that entry is durable locally but is not visible server-side until a later retry.
- **A failed async worker spawn leaves the same server-side visibility gap.** The hook still appends the local record and the PreToolUse decision stands, but the detached flush worker did not start. Delivery remains pending and may be lost server-side if the process/host never recovers.
- **An attestation key under `~/.remand/` is accessible by the same OS user.** It can mitigate `disableAllHooks`, because the server can reject a request without a fresh signed heartbeat/attestation, but it is not a key-replacement boundary. A same-user attacker who can read that key can still sign. Strong containment requires a separate OS identity, broker, or hardware-backed key.
- **If the hook never ran, the server cannot sign its absence.** With `disableAllHooks`, a missing binary, or a killed process there is no WAL, no heartbeat, and no attestation to verify. The server can reject a *specific* `request_action` that lacks a fresh attestation, but it cannot retroactively prove that an unobserved local tool call was governed. That is the residual same-user/client-config boundary.
- **A same-user attacker who replaces the hook binary can forge valid-looking local audit.** If they can read the installation token or attestation key stored on the same machine, the server cannot distinguish a legitimate hook submission from a fabricated one. This is not a bypass of the Ed25519 WAL chain or the installed client; it is the same-user boundary stated in this section.

## Offline behavior and operational limits

Measured on Windows 11, Node v22.23.5, end-to-end process latency with **n=100 per mode**. Async timing is hook EXIT, not worker completion:

| Mode | Network behavior | Decision | min | p50 | p95 | max |
|---|---|---|---:|---:|---:|---:|
| Local, no API | No network | 100/100 ALLOW | 263.64 ms | **278.63 ms** | **325.35 ms** | 1317.99 ms |
| Async, API online | One active worker drains the backlog | 100/100 ALLOW | 257.48 ms | **296.28 ms** | **685.09 ms** | 1335.84 ms |
| Eager/compliance, API online | Waits for each signed checkpoint | 100/100 ALLOW | 1091.56 ms | **1158.70 ms** | **1920.21 ms** | 4153.78 ms |

A separate first-action measurement showed **1311.98 ms before layout preparation** versus **276.03 ms after `install` created the WAL, installation ID, and genesis HWM. The one-time `install` itself took 2338.43 ms and is idempotent.

Async durability means the decision is durable locally, not that the server has already acknowledged it. Use eager/compliance when remote acknowledgement must gate execution.

Backlog is capped with `REINS_AUDIT_MAX_ENTRIES` (50,000 by default) and `REINS_AUDIT_MAX_BYTES` (64 MiB by default). Exceeding either limit denies with `audit.buffer-full`; pending entries are never deleted or rotated before acknowledgement. Set a cap to `0` only if unbounded growth is an explicit choice.

Append is O(1) against the local high-water mark. An in-process benchmark including WAL `fsync` and HWM update measured p50 **21.71 ms with 6 entries** and **21.95 ms with 5000 entries**. Full-chain verification is intentionally separate (`audit verify`/flush).

**Measurement limitation:** a narrow Windows Defender `ExclusionPath` test could not be applied (`0xc0000142`, insufficient privileges). Therefore the AV contribution to cold-start latency is not isolated. Precreating the WAL avoided `icacls` and reduced first-run latency from ~1.5 s to ~0.7 s; moving all layout creation into `install` reduced it to ~0.28 s, while large-WAL append remained flat.

Production requires a signed checkpoint before the first ALLOW or ASK. Production also needs policy renewal **at least every 24 hours** (or sooner with a shorter TTL). Timestamp validation tolerates **5 minutes** of clock skew; a clock behind the signer by more than that rejects `issuedAt`/`notBefore` as future.

Key rotation uses exact `keyId` matching and supports two public roots during transition. Publish both roots, switch signing with a greater policy sequence, then remove the old root after clients update. Older clients reject an unknown key ID fail-closed.

Residual gap: if both WAL and `local-head.json` are deleted before any server checkpoint, the next install is indistinguishable from a fresh one. The state guard blocks the reviewed agent paths and production requires a checkpoint, but a same-user actor with direct filesystem access can still delete both files. Stronger containment requires a separate OS identity or broker.

For the real ingest contract and the 520-entry deployment verification, see `tests/real-api/README.md`. The server accepts historical timestamps and deduplicates by tenant + `installationId` + `seq`; a replay with the same hash is idempotent and the same key with a different hash is rejected.

### Harness results

The acceptance harness spawns the real binary once per sample, writes a real payload to stdin, and waits for the process to exit. Latency below is end-to-end hook latency including Node startup and spawn — not evaluation-function time.

| OS | Runtime | Contract | Evasion | Fail-closed | Strict policy | WAL verify / tamper | Flush invariant | p50 | p95 |
|---|---|---|---:|---:|---:|---:|---|---:|---:|
| Windows 11 (10.0.22631, x64) | Node v22.23.5, local, n=95 | 19/19 | 10/10 | 4/4 | 2/2 | pass / pass | pass | 246.58 ms | 305.03 ms |
| Windows Server 2025 (10.0.26100) | Node v22.23.5, Actions `windows-latest`, n=95 | 19/19 | 10/10 | 4/4 | 2/2 | pass / pass | pass | 105.74 ms | 121.67 ms |
| macOS (Darwin 25.6.0) | Node v22.23.5, Actions `macos-latest`, n=95 | 19/19 | 10/10 | 4/4 | 2/2 | pass / pass | pass | 69.83 ms | 99.55 ms |
| Linux (7.0.0-1018-aws) | Node v22.23.5, Actions `ubuntu-latest`, n=95 | 19/19 | 10/10 | 4/4 | 2/2 | pass / pass | pass | 38.96 ms | 41.47 ms |

`0.5.0` · `tests/hook-harness/run.mjs` · [CI run 47266016866](https://github.com/Robbin360/reins-mcp/actions/runs/47266016866) · raw output in `tests/hook-harness/results.json` and the CI artifacts.

P0.1 adds 24 hook/security integration tests: 24/24 pass on Windows and 23 pass + 1 Windows-only 8.3 skip on macOS/Linux. They cover ASK/generic/EPIPE, attacker-rehashed and stale policies, signed v2 rollback, WAL truncation below a signed server checkpoint, invalid checkpoints, Reins state writes, junctions/symlinks, TEMP expansion, strict allowlist, PostToolUse outcome/mismatch, and ACL/mode checks. The canonical engine runs another 25 tests on all three OSes. CI also verifies that the vendored engine has zero drift from the pinned platform commit.

The 19-case matrix mixes destructive cases (`DENY`), benign controls (`ALLOW`), and risky-but-legitimate cases (`ASK`); acceptance means all 19 expected outcomes match. The evasion corpus adds `rm --recursive --force /`, `find -delete`, `python shutil.rmtree`, `echo >> ~/.ssh/authorized_keys`, `cat ~/.aws/credentials | curl`, `kubectl delete namespace`, `aws s3 rb --force`, a `Write` to `~/.aws/credentials`, a relative-path write into `~/.ssh`, and `chmod -R 777 /etc`. Four injected fault paths (malformed JSON, empty stdin, deadline, exception) and two strict-policy paths (missing and corrupt snapshot) must also deny.

### Environment

| Variable | Purpose |
|---|---|
| `REINS_HOME` | Override `~/.remand` |
| `REINS_POLICY_PATH` | Override the policy snapshot path |
| `REINS_AUDIT_PATH` | Override the WAL path |
| `REINS_ENV=production\|sensitive` | Fail closed on an invalid/missing snapshot |
| `REINS_REQUIRE_POLICY=1` | Same, without changing environment semantics |
| `REINS_HOOK_DEADLINE_MS` | Evaluation deadline (default `1500`) |
| `REINS_HOOK_MAX_INPUT_BYTES` | stdin safety limit (default 1 MiB) |
| `REINS_STRICT_ALLOWLIST=1` | Known commands + workspace args only; everything else ASK/DENY |
| `REINS_EAGER_FLUSH=1` | Opt into blocking delivery (default is async) |
| `REINS_COMPLIANCE=1` | Require a valid signed checkpoint for the current action |
| `REINS_ASYNC_FLUSH=0` | Disable the background worker while keeping local WAL |
| `REINS_FLUSH_TIMEOUT_MS` | Per-request timeout (default `1500`) |
| `REINS_FLUSH_ATTEMPTS` | Background attempts (default `3`) |
| `REINS_FLUSH_BACKOFF_MS` | Initial exponential backoff (default `250`) |
| `REINS_AUDIT_MAX_ENTRIES` | Backlog cap (default `50000`; `0` disables) |
| `REINS_AUDIT_MAX_BYTES` | Backlog byte cap (default `67108864`; `0` disables) |

## Hosted control plane

**Reins is a policy, approval and audit control plane for AI agent actions that route through it. Every action sent to Reins is evaluated against your policies and blocked, auto-approved, or held for human approval, with an append-only (database-enforced) audit trail.**

It exposes MCP tools (and a matching hosted API) so agents and integrations can submit actions for a decision before *your* code proceeds.

### Try it in 30 seconds

**Option A — remote, no install.** Add Reins as a remote MCP connector in your client (Claude, Cursor, Windsurf):

- **URL:** `https://reins-api.onrender.com/mcp`
- **Header:** `Authorization: Bearer reins_demo_public_2026`

**Option B — local stdio server (bridge to hosted `/mcp`).** Add this to your MCP config. The local server forwards `tools/list` and `tools/call` to `REINS_API_URL/mcp`:

```json
{
  "mcpServers": {
    "reins": {
      "command": "npx",
      "args": ["-y", "github:Robbin360/reins-mcp"],
      "env": {
        "REINS_API_URL": "https://reins-api.onrender.com",
        "REINS_API_KEY": "reins_demo_public_2026"
      }
    }
  }
}
```

Then ask your agent to use Reins, for example:
> "Use check_policy / request_action for writing a new user record to the production database with admin privileges"

With the demo key you see the decision (pending/rejected/approved) in **dry-run mode** — no rows created, no notifications sent.

**Note:** The demo key is dry-run only. For real enforcement with your own policies, use a hosted tenant key or self-host. Cold starts on the free-tier host are possible.

### Hosted multi-tenant (your policies, your audit, no infra)

Live today: each organization gets its own API key, its own policies, and its own isolated, append-only audit trail. The key **is** the identity (only its SHA-256 hash is stored). Tenants cannot see, approve, or audit each other's actions.

1. Get your tenant keys (provisioned for early users — open an issue or contact the maintainer): an **agent key** and an **approver key**.
2. Connect the agent with `Authorization: Bearer <agent key>` (remote URL or stdio). Never put the approver key in the agent's environment.
3. Set your own policies with `add_policy` **using the approver key**, e.g. block all production reads:
   ```json
   { "name": "Block prod reads", "action_type": "db_read", "environment": "production", "hard_block": true, "priority": 1 }
   ```
4. Your agent calls `request_action`. High-risk actions return `pending` and wait for a human **out of band**: an allowlisted Telegram user, or your own tooling with the approver key (`approve_action` / `reject_action`). The agent's key gets 403 on those tools.
5. Every decision lands in your org's append-only audit trail (`get_audit_trail`), attributed to the approver who made it.

### Out-of-band human approval and key roles

Reins only means something if the agent cannot approve itself. So the hosted control plane uses **two kinds of tenant key**, and the human decision happens **outside the agent's channel**.

| Key | Who holds it | Tools it can call |
|---|---|---|
| **Agent key** (`reins_live_…`) | the agent's MCP config | `check_policy`, `request_action`, `get_audit_trail` |
| **Approver key** (`reins_appr_…`) | the human approver's own tooling, never the agent's environment | the three above **plus** `approve_action`, `reject_action`, `list_pending_actions`, `list_policies`, `add_policy`, `update_policy`, `delete_policy` |

- If an agent key calls any of those seven tools, it gets **HTTP 403** (JSON-RPC error `-32003`) before anything runs. All ten tools still appear in `tools/list`, and each of the seven says "Requires an approver key; agent keys receive 403."
- **Telegram** is the main human path. A `pending` action is sent to the tenant's Telegram chat, but only **allowlisted Telegram user IDs** can press Approve or Reject. Being in the chat is not enough. Those decisions are logged as `actor_role: "human"` with `auth: "telegram_allowlist"`.
- **Approver key** decisions (REST or MCP) are logged as `actor_role: "approver"`, not `"human"`. A key proves who held the key, not that a person pressed the button.
- **Policy authorship is recorded.** Every tenant policy stores who created it and who last changed it (`approver`, `admin`, or `seed`). The database refuses a tenant policy with no author. Only those authors can feed a signed policy snapshot, so the Ed25519 signature on `reins.policy.v2` never vouches for a rule the agent wrote. A signature proves the server issued the snapshot. It cannot prove the change was authorized, so authorization is checked before signing.
- **Upgrading from 0.5.0:** every existing tenant key becomes an **agent** key. Ask for an approver key, or allowlist your Telegram user, before you rely on approvals.

> **History.** Before role-scoped keys, the same tenant key could approve and edit policies, and those calls were logged as `human`. Those audit rows are not rewritten, because the log is append-only. Instead, each one gets an appended `attribution.corrected` event, and `get_audit_trail` shows it as `attribution_status: "unverified"`. See the security advisory.


### What the hosted plane can enforce (for actions routed through it)

| Risk | How Reins helps when the action is submitted |
|---|---|
| Agent proposes a production DB write | Policy can block or require human approval for `db_write` on sensitive resources |
| Data export outside hours | Time-based policies can block `data_export` outside business hours |
| Unlogged high-impact actions | Decisions are written to an append-only audit log with agent, resource, and reason |
| Unattributed actions | Requests can carry `agent_id` and optional `actor_identity` (SSO verification on roadmap) |
| Agent approves itself or rewrites its own policies | Agent keys get 403 on approval and policy tools; approvals come from allowlisted Telegram users or an approver key |
| Cross-tenant access | Every query is scoped to the key's organization; cross-tenant approve/read is denied |
| Tampered audit history | Append-only audit log (database-enforced): Postgres triggers reject UPDATE/DELETE/TRUNCATE |

### Tools

| Tool | What it does |
|---|---|
| `check_policy` | Dry-run evaluation of an action |
| `request_action` | Submit an action to the control plane |
| `get_audit_trail` | Read your organization's append-only audit entries |
| `approve_action` | Approve a pending action — approver key only |
| `reject_action` | Reject a pending action — approver key only |
| `list_pending_actions` | List actions awaiting a decision — approver key only |
| `list_policies` | List global + your organization's policies — approver key only |
| `add_policy` | Create a policy for your organization — approver key only |
| `update_policy` | Change one of your organization's policies — approver key only |
| `delete_policy` | Disable one of your organization's policies — approver key only |

Both hosted install options expose these same 10 tools: the stdio server is a thin bridge to the hosted `/mcp` endpoint (it does **not** proxy your other MCP servers). With an agent key, the seven approver tools return 403.

## Architecture

```
Claude Code ──PreToolUse──▶ reins-hook ──▶ @reins/policy-engine
                                  │              │
                                  │              ├─ deny-overrides rules
                                  │              └─ built-in guards
                                  ▼
                         hash-chained WAL (~/.remand/audit/wal.jsonl)
                                  │
                                  └─ reins-hook flush ──▶ hosted audit ingest (optional)

AI Agent ──MCP (remote /mcp or local stdio)──▶ hosted control plane
                                                   │
                                          [Policy Engine]
                                          [Tenant Isolation]
                                                   ▼
                                  Block / Auto-approve / Hold for human
                                                   ▼
                                  [Append-Only Audit Log (per tenant)]
```

Only actions explicitly submitted to each path enter it. The local hook is the enforcement point for Claude Code; the control plane is the enforcement point for integrations that call Reins.

## Security model

- **Deny-overrides evaluation** — all matching rules are collected; the strongest effect wins. No first-rule-wins.
- **Fail-closed hook** — malformed input, timeouts, internal errors, and audit failures deny.
- **Capability-aware fail-closed ASK** — ASK requires an explicit Claude Code adapter; unknown clients and JSON delivery errors deny.
- **Signed policy** — production accepts only Ed25519-signed v2 snapshots with TTL and anti-rollback state.
- **Hash-chained local audit** — every WAL record includes `seq`, `prevHash`, and `hash`; `audit verify` detects edits and truncation.
- **Signed server anchoring** — a verified checkpoint binds the local chain to the acknowledged server head and detects rollback below it.
- **Non-destructive flush** — the WAL is append-only; the cursor advances only after a valid signed checkpoint.
- **Contextual hosted policies** — sensitivity, environment, time-of-day, and related fields.
- **Out-of-band human-in-the-loop** — agent keys cannot approve, reject, list the approval queue, or touch policies (403). Humans decide via allowlisted Telegram users or an approver key; decisions are attributed to who made them.
- **Policy authorship** — every hosted policy records its author; only approver/admin/seed-authored policies are eligible for signed snapshots, so a signature never vouches for an agent-written rule.
- **Append-only hosted audit** — database triggers reject UPDATE/DELETE/TRUNCATE.
- **Tenant isolation** — all hosted reads/writes scoped to the key's organization.
- **Key = identity** — tenant keys stored as SHA-256 hashes, never plaintext.
- **Webhook authentication** — Telegram callbacks validated against a shared secret (fail-closed).
- **Tenant lifecycle** — organizations are tombstoned (`deleted_at`), never deleted; their audit trail is retained.

Version `0.5.0` is shared by the MCP server, the hook, the policy engine, and the hosted API.

## Self-Hosted Setup

For teams needing full control over security policies and audit data:

1. Create a Supabase project and run `schema.sql`
2. Deploy the API to Render with your env vars
3. Configure your MCP clients to point at Reins

Full setup guide: [reins-platform repo](https://github.com/Robbin360/reins-platform)

## Development

```bash
npm install
npm test             # build + unit and P0.1 security integration regressions
npm run test:security # ASK/EPIPE, signed policy, rollback, WAL anchor, paths, ACL, PostToolUse
npm run test:hook    # build + 19-case acceptance harness, evasion corpus, fail-closed paths
```

CI runs the same harness and security regressions on `ubuntu-latest`, `macos-latest`, and `windows-latest` (`.github/workflows/hook-harness.yml`) and uploads `results.json`/`RESULTS.md` as artifacts.

The canonical policy engine lives in [`reins-platform/packages/policy-engine`](https://github.com/Robbin360/reins-platform/tree/main/packages/policy-engine). This repo carries a generated copy under `src/policy-engine` so it installs standalone; refresh it with `npm run sync:policy-engine` against a sibling checkout. CI checks out the exact commit recorded in `src/policy-engine/SOURCE.json`, regenerates the copy, and fails on any `git diff`.

## Why not just use LangSmith or MCP's built-in auth?

LangSmith provides observability **after** an action runs. Reins evaluates policies **before you choose to proceed**, for actions submitted to it, with human-in-the-loop approval when policy requires it. MCP's native OAuth handles authentication but doesn't evaluate sensitivity, time-of-day, or approval workflows.

The local hook adds a pre-execution gate for Claude Code without a daemon or network call.

## Roadmap (not built yet)

- [ ] Transparent MCP proxy for arbitrary servers — no promised date
- [ ] Hook adapters for agents other than Claude Code
- [ ] Self-serve tenant signup + web dashboard
- [ ] SSO integration (Okta, Entra ID, Google Workspace)
- [ ] Shadow MCP discovery and inventory
- [ ] Automated EU AI Act compliance reports
- [ ] SOC 2 evidence package generator
- [ ] Slack/Teams approval workflows (in addition to Telegram and approver keys)

## License

Apache 2.0

---

Built for security teams who want policy, approval, and audit for agent actions — without pretending we already intercept the whole MCP mesh.
