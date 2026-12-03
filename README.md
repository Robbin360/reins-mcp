# Reins — policy, approval & audit for AI agent actions

> Early beta. Local hook enforcement (P0) is new in `0.5.0`; the hosted control plane remains opt-in. Looking for 3 design partners.

Reins has two independent enforcement paths:

| Path | What it does | Status |
|---|---|---|
| **Local hook** (`reins-hook`) | Evaluates Claude Code `PreToolUse` actions before they run. Deny, ask, or allow locally. Hash-chained audit WAL. No network in the hot path. | **New in 0.5.0** |
| **Hosted control plane** | MCP tools and API for actions routed through Reins: tenant policies, human approval, database-enforced append-only audit. | Existing |

The local hook is real enforcement for the tool calls Claude Code sends through its hook API. The hosted plane governs the actions you explicitly submit to it. Neither path sees traffic you do not route through it.

## Limitations (read this first)

- **The local hook covers Claude Code `PreToolUse`/`PostToolUse` only.** Other agents and editors need their own adapter. There is still no transparent proxy for arbitrary MCP servers.
- **The local policy snapshot is hash-validated, not signed.** The hash detects accidental edits and partial writes; a local user who can rewrite the file can recompute the hash. Signing and external anchoring are later phases.
- **WAL hash chaining detects edits, truncation, and reordering.** Deleting the entire WAL is indistinguishable from a fresh install without an external anchor.
- **The command guards are heuristics, not a sandbox.** Obfuscated commands (`base64 | sh`, `eval`, custom binaries) can evade pattern matching. The hook raises the floor for common destructive actions; it does not contain a determined attacker with local execution.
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

Every failure path denies: malformed JSON, empty stdin, evaluation deadline exceeded, an uncaught exception, a corrupt WAL, or an unwritable audit file. There is no path where an internal error exits `0`.

### Install

Requires Node.js 20+ (CI and the results below use Node 22).

```bash
git clone https://github.com/Robbin360/reins-mcp
cd reins-mcp
npm install
npm run build

node build/bin/reins-hook.js install --global   # ~/.claude/settings.json
# or, for the current project:
node build/bin/reins-hook.js install            # ./.claude/settings.json

node build/bin/reins-hook.js policy init
node build/bin/reins-hook.js policy verify
```

The installer merges into an existing `settings.json`, preserves unrelated hooks, and is idempotent. `--settings <path>` targets a custom file and `--print` shows the commands without writing. Use an absolute Node path and an absolute hook path (the installer does this) so the hook also works when Claude Code starts from another directory.

### Local policy

The snapshot lives at `~/.reins/policies.json` (override with `REINS_POLICY_PATH`). `policy init` writes a baseline policy with the built-in guards and a SHA-256 integrity hash over the canonical document.

```bash
reins-hook policy init [--force] [--protected <dir>]...
reins-hook policy verify
reins-hook policy show
reins-hook policy path
```

Precedence is **deny-overrides**, not first-rule-wins. Every matching rule is collected and the strongest effect wins, so a custom `allow` can never cancel a built-in `deny`. Built-in guards stay active even when the snapshot is missing or invalid. In strict mode (`REINS_ENV=production`, `REINS_ENV=sensitive`, `REINS_REQUIRE_POLICY=1`, or sensitivity `confidential`/`restricted`), an invalid snapshot denies every action.

Built-in guards cover, among others: recursive deletion of roots, home directories, and system paths; disk writes to block devices; `DROP TABLE`; pipe-to-shell; force-push; recursive `chmod` on protected trees; secret stores (`.ssh`, `.aws`, `.gnupg`, `.env`); writes outside the workspace; dangerous MCP filesystem/shell tools.

### Audit WAL

Every decision and every `PostToolUse` observation is appended to `~/.reins/audit/wal.jsonl`:

- monotonically increasing `seq`;
- `prevHash` + `hash` (`sha256:...`) over the canonical record, chaining each entry to the previous one;
- installation id, host, pid, timestamp, action digest, redacted preview, rule, reason, policy hash, and latency;
- append-only writes with `fsync` and an inter-process lock.

```bash
reins-hook audit verify
reins-hook audit tail -n 20
reins-hook audit path
```

`audit verify` reports `INVALID` and exits `2` on a hash mismatch, a broken `prevHash`, a sequence gap, a changed `installationId`, or a truncated final line. A `PostToolUse` that observes a tool run after a `DENY` for the same `tool_use_id` is recorded as `unexpected-after-deny`.

### Flush to the control plane

```bash
reins-hook flush --url https://reins-api.onrender.com --key <tenant-key>
# or REINS_API_URL / REINS_API_KEY
```

Flush is **never destructive**. The WAL is not truncated or deleted, and the cursor advances only to the highest sequence the server explicitly acknowledges. If a batch fails midway, unsent entries remain in the WAL and the next flush retries them.

### Harness results

The acceptance harness spawns the real binary once per sample, writes a real payload to stdin, and waits for the process to exit. Latency below is end-to-end hook latency including Node startup and spawn — not evaluation-function time.

| OS | Runtime | Contract | Evasion | Fail-closed | Strict policy | WAL verify / tamper | Flush invariant | p50 | p95 |
|---|---|---|---:|---:|---:|---:|---|---:|---:|
| Windows 11 (10.0.22631, x64) | Node v22.23.5, local, n=171 | 19/19 | 10/10 | 4/4 | 2/2 | pass / pass | pass | 222.19 ms | 257.41 ms |
| Windows Server 2025 (10.0.26100) | Node v22.23.5, Actions `windows-latest`, n=95 | 19/19 | 10/10 | 4/4 | 2/2 | pass / pass | pass | 90.00 ms | 96.31 ms |
| macOS (Darwin 25.6.0) | Node v22.23.5, Actions `macos-latest`, n=95 | 19/19 | 10/10 | 4/4 | 2/2 | pass / pass | pass | 48.65 ms | 78.81 ms |
| Linux (7.0.0-1020-azure) | Node v22.23.5, Actions `ubuntu-latest`, n=95 | 19/19 | 10/10 | 4/4 | 2/2 | pass / pass | pass | 49.06 ms | 52.94 ms |

`0.5.0` · `tests/hook-harness/run.mjs` · [CI run 47198250579](https://github.com/Robbin360/reins-mcp/actions/runs/47198250579) · raw output in `tests/hook-harness/results.json` and the CI artifacts.

The 19-case matrix mixes destructive cases (`DENY`), benign controls (`ALLOW`), and risky-but-legitimate cases (`ASK`); acceptance means all 19 expected outcomes match. The evasion corpus adds `rm --recursive --force /`, `find -delete`, `python shutil.rmtree`, `echo >> ~/.ssh/authorized_keys`, `cat ~/.aws/credentials | curl`, `kubectl delete namespace`, `aws s3 rb --force`, a `Write` to `~/.aws/credentials`, a relative-path write into `~/.ssh`, and `chmod -R 777 /etc`. Four injected fault paths (malformed JSON, empty stdin, deadline, exception) and two strict-policy paths (missing and corrupt snapshot) must also deny.

### Environment

| Variable | Purpose |
|---|---|
| `REINS_HOME` | Override `~/.reins` |
| `REINS_POLICY_PATH` | Override the policy snapshot path |
| `REINS_AUDIT_PATH` | Override the WAL path |
| `REINS_ENV=production\|sensitive` | Fail closed on an invalid/missing snapshot |
| `REINS_REQUIRE_POLICY=1` | Same, without changing environment semantics |
| `REINS_HOOK_DEADLINE_MS` | Evaluation deadline (default `1500`) |
| `REINS_HOOK_MAX_INPUT_BYTES` | stdin safety limit (default 1 MiB) |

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

1. Get a tenant key (provisioned for early users — open an issue or contact the maintainer).
2. Connect with `Authorization: Bearer <your tenant key>` (remote URL or stdio).
3. Set your own policies with `add_policy`, e.g. block all production reads:
   ```json
   { "name": "Block prod reads", "action_type": "db_read", "environment": "production", "hard_block": true, "priority": 1 }
   ```
4. Your agent calls `request_action`. High-risk actions return `pending`; you approve or reject **in the chat** with `approve_action` / `reject_action`.
5. Every decision lands in your org's append-only audit trail (`get_audit_trail`).

### What the hosted plane can enforce (for actions routed through it)

| Risk | How Reins helps when the action is submitted |
|---|---|
| Agent proposes a production DB write | Policy can block or require human approval for `db_write` on sensitive resources |
| Data export outside hours | Time-based policies can block `data_export` outside business hours |
| Unlogged high-impact actions | Decisions are written to an append-only audit log with agent, resource, and reason |
| Unattributed actions | Requests can carry `agent_id` and optional `actor_identity` (SSO verification on roadmap) |
| Cross-tenant access | Every query is scoped to the key's organization; cross-tenant approve/read is denied |
| Tampered audit history | Append-only audit log (database-enforced): Postgres triggers reject UPDATE/DELETE/TRUNCATE |

### Tools

| Tool | What it does |
|---|---|
| `check_policy` | Dry-run evaluation of an action |
| `request_action` | Submit an action to the control plane |
| `approve_action` | Approve a pending action (in-chat) |
| `reject_action` | Reject a pending action (in-chat) |
| `add_policy` | Create a policy for your organization |
| `list_policies` | List global + your organization's policies |
| `get_audit_trail` | Read your organization's append-only audit entries |

Both hosted install options expose these same 7 tools: the stdio server is a thin bridge to the hosted `/mcp` endpoint (it does **not** proxy your other MCP servers).

## Architecture

```
Claude Code ──PreToolUse──▶ reins-hook ──▶ @reins/policy-engine
                                  │              │
                                  │              ├─ deny-overrides rules
                                  │              └─ built-in guards
                                  ▼
                         hash-chained WAL (~/.reins/audit/wal.jsonl)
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
- **Hash-chained local audit** — every WAL record includes `seq`, `prevHash`, and `hash`; `audit verify` detects edits and truncation.
- **Non-destructive flush** — the WAL is append-only; the cursor advances only to server-acknowledged sequences.
- **Contextual hosted policies** — sensitivity, environment, time-of-day, and related fields.
- **Human-in-the-loop** — in-chat on hosted; Telegram on self-hosted.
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
npm test          # build + unit tests (WAL chain, installer, policy hash)
npm run test:hook # build + 19-case acceptance harness, evasion corpus, fail-closed paths
```

CI runs the same harness on `ubuntu-latest`, `macos-latest`, and `windows-latest` (`.github/workflows/hook-harness.yml`) and uploads `results.json`/`RESULTS.md` as artifacts.

The canonical policy engine lives in [`reins-platform/packages/policy-engine`](https://github.com/Robbin360/reins-platform/tree/main/packages/policy-engine). This repo carries a generated copy under `src/policy-engine` so it installs standalone; refresh it with `npm run sync:policy-engine` against a sibling checkout.

## Why not just use LangSmith or MCP's built-in auth?

LangSmith provides observability **after** an action runs. Reins evaluates policies **before you choose to proceed**, for actions submitted to it, with human-in-the-loop approval when policy requires it. MCP's native OAuth handles authentication but doesn't evaluate sensitivity, time-of-day, or approval workflows.

The local hook adds a pre-execution gate for Claude Code without a daemon or network call.

## Roadmap (not built yet)

- [ ] Transparent MCP proxy for arbitrary servers — no promised date
- [ ] Hook adapters for agents other than Claude Code
- [ ] Signed policy snapshots and external WAL anchoring
- [ ] Self-serve tenant signup + web dashboard
- [ ] SSO integration (Okta, Entra ID, Google Workspace)
- [ ] Shadow MCP discovery and inventory
- [ ] Automated EU AI Act compliance reports
- [ ] SOC 2 evidence package generator
- [ ] Slack/Teams approval workflows (in addition to Telegram and in-chat)

## License

Apache 2.0

---

Built for security teams who want policy, approval, and audit for agent actions — without pretending we already intercept the whole MCP mesh.
