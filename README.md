# Reins — Policy, Approval & Audit Control Plane for Agent Actions

> Early beta, pre-PMF. Enforcement is opt-in — see Limitations. Looking for 3 design partners.

**Reins is a policy, approval and audit control plane for AI agent actions that route through it. Every action sent to Reins is evaluated against your policies and blocked, auto-approved, or held for human approval, with an append-only (database-enforced) audit trail.**

It exposes MCP tools (and a matching hosted API) so agents and integrations can submit actions for a decision before *your* code proceeds. It does **not** automatically see or block calls to other MCP servers.

## Limitations (read this first)

- **Enforcement is opt-in.** The agent or your integration must call Reins. Calls to other MCP servers are **not** intercepted or visible to Reins.
- **No transparent MCP proxy yet** (next roadmap milestone). Until then, route the capabilities you want governed through Reins.
- **No SSO/SCIM**, no web dashboard, and no self-serve signup yet. Tenant keys are provisioned for early users (open an issue or contact the maintainer).
- **No automated test suite / CI** for the product surface yet.
- **Hosted demo** runs on a free tier: the first request after inactivity may take ~50 seconds to wake up.
- **Not affiliated** with [reins.sh](https://www.reins.sh) (pegasi-ai/reins) or [Rein Security](https://reinsec.io).

## The Problem

Your agents are connecting to your production databases, payment APIs, and infrastructure. But:

- **Ungoverned tool paths:** High-impact actions often have no policy check or human gate before they run
- **Identity gaps:** Agents operate with static API keys, not corporate SSO identities
- **Blast radius unknowns:** A single misconfigured agent can delete production data in seconds
- **Compliance blind spots:** Auditors need evidence of decisions, but logs are scattered or mutable

Reins addresses the slice of that problem for **actions you explicitly send through it** — policy evaluation, human approval, and an append-only audit trail.

## Try it in 30 seconds

**Option A — remote, no install.** Add Reins as a remote MCP connector in your client (Claude, Cursor, Windsurf):

- **URL:** `https://reins-api.onrender.com/mcp`
- **Header:** `Authorization: Bearer reins_demo_public_2026`

**Option B — local stdio server (bridge to hosted `/mcp`).** Add this to your MCP config. The local server forwards `tools/list` and `tools/call` to `REINS_API_URL/mcp`, so it exposes exactly the same **7 tools** as the remote connector:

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

Watch Reins evaluate it and return the verdict. With the demo key you see the decision (pending/rejected/approved) in **dry-run mode** — no rows created, no notifications sent.

**Note:** The demo key is dry-run only. For real enforcement with your own policies, use a hosted tenant key (below) or self-host. Cold starts on the free-tier host are possible.

## Hosted multi-tenant (your policies, your audit, no infra)

Live today: each organization gets its own API key, its own policies, and its own isolated, append-only audit trail. The key **is** the identity (only its SHA-256 hash is stored). Tenants cannot see, approve, or audit each other's actions.

1. Get a tenant key (provisioned for early users — open an issue or contact the maintainer). We are looking for **3 design partners**.
2. Connect with `Authorization: Bearer <your tenant key>` (remote URL or stdio).
3. Set your own policies with `add_policy`, e.g. block all production reads:
   ```json
   { "name": "Block prod reads", "action_type": "db_read", "environment": "production", "hard_block": true, "priority": 1 }
   ```
4. Your agent (or integration) calls `request_action`. High-risk actions return `pending`; you approve or reject **in the chat** with `approve_action` / `reject_action`. No Telegram, no terminal.
5. Every decision for actions submitted this way lands in your org's append-only audit trail (`get_audit_trail`).

## What Reins can enforce (for actions routed through it)

| Risk | How Reins helps when the action is submitted |
|---|---|
| Agent proposes a production DB write | Policy can block or require human approval for `db_write` on sensitive resources |
| Data export outside hours | Time-based policies can block `data_export` outside business hours |
| Unlogged high-impact actions | Decisions are written to an append-only audit log with agent, resource, and reason |
| Unattributed actions | Requests can carry `agent_id` and optional `actor_identity` (SSO verification on roadmap) |
| Cross-tenant access | Every query is scoped to the key's organization; cross-tenant approve/read is denied |
| Tampered audit history | Append-only audit log (database-enforced): Postgres triggers reject UPDATE/DELETE/TRUNCATE |

Reins does **not** invent visibility into MCP servers you never route through it. Shadow MCP inventory is on the roadmap, not available today.

## Policy examples

Reins policies are **contextual** — same action, different context, different decision:

| Action | Resource | Environment | Time | Decision |
|---|---|---|---|---|
| `db_write` | `production_db` | production | 10 AM | Pending (human approval required) |
| `db_write` | `staging_db` | staging | 10 AM | Auto-approved |
| `data_export` | `customer_pii` | production | 2 AM | Blocked (outside hours) |
| `api_call` | `stripe_charge` | production | 10 AM | Pending (restricted resource) |

## Tools

| Tool | What it does |
|---|---|
| `check_policy` | Dry-run evaluation of an action |
| `request_action` | Submit an action to the control plane |
| `approve_action` | Approve a pending action (in-chat) |
| `reject_action` | Reject a pending action (in-chat) |
| `add_policy` | Create a policy for your organization |
| `list_policies` | List global + your organization's policies |
| `get_audit_trail` | Read your organization's append-only audit entries |

Both install options expose these same 7 tools: the stdio server is a thin bridge to the hosted `/mcp` endpoint (it does **not** proxy your other MCP servers).

## Architecture

```
AI Agent → MCP (remote /mcp or local stdio) → Reins control plane
                          ↓
                [Policy Engine]
                [Tenant Isolation]
                          ↓
        Block / Auto-approve / Hold for human (in-chat or Telegram)
                          ↓
                [Append-Only Audit Log (per tenant)]

Only actions explicitly submitted to Reins enter this path.
```

## Security model

- **Contextual policies** — sensitivity, environment, time-of-day, and related fields.
- **Human-in-the-loop** — in-chat on hosted; Telegram on self-hosted.
- **Append-only audit** — database triggers reject UPDATE/DELETE/TRUNCATE.
- **Tenant isolation** — all reads/writes scoped to the key's organization.
- **Key = identity** — tenant keys stored as SHA-256 hashes, never plaintext.
- **Webhook authentication** — Telegram callbacks validated against a shared secret (fail-closed).
- **Demo isolation** — the public demo key creates no rows and sends nothing.
- **Tenant lifecycle** — organizations are tombstoned (`deleted_at`), never deleted; their append-only audit trail is retained.

Version `0.5.0` is read from `package.json` by the local server, `/health` and the hosted MCP server.

## Self-Hosted Setup

For teams needing full control over security policies and audit data:

1. Create a Supabase project and run `schema.sql`
2. Deploy the API to Render with your env vars
3. Configure your MCP clients to point at Reins

Full setup guide: [reins-platform repo](https://github.com/Robbin360/reins-platform)

## Why not just use LangSmith or MCP's built-in auth?

LangSmith provides observability **after** an action runs. Reins evaluates policies **before you choose to proceed**, for actions submitted to it, with human-in-the-loop approval when policy requires it. MCP's native OAuth handles authentication but doesn't evaluate sensitivity, time-of-day, or approval workflows.

Reins is a **control plane** for the actions you route through it — not a silent interceptor of every tool call.

## Roadmap (not built yet)

- [ ] **Next milestone:** transparent MCP proxy (structural enforcement) — no promised date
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
