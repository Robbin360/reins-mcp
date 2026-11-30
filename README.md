# Reins — Security & Compliance Gateway for MCP

**Your agents don't get root access. Neither should their tools.**

Reins is the runtime security layer for the Model Context Protocol (MCP). It intercepts every action your autonomous agents attempt to execute on your internal systems, evaluates it against security policies, and either blocks, auto-approves, or routes to a human for approval — all while generating an append-only audit trail for EU AI Act, SOC 2, and GDPR compliance.

## The Problem

Your agents are connecting to your production databases, payment APIs, and infrastructure. But:

- **Shadow MCP:** You don't know how many agent-to-system connections exist in your org
- **Identity gaps:** Agents operate with static API keys, not corporate SSO identities
- **Blast radius unknowns:** A single misconfigured agent can delete production data in 9 seconds
- **Compliance blind spots:** Auditors need evidence of every action, but your logs are scattered

EU AI Act fines reach 7% of global revenue. SOC 2 auditors demand agent-level traceability. You can't afford to wait for an incident.

## Try it in 30 seconds

**Option A — remote, no install.** Add Reins as a remote MCP connector in your client (Claude, Cursor, Windsurf):

- **URL:** `https://reins-api.onrender.com/mcp`
- **Header:** `Authorization: Bearer reins_demo_public_2026`

**Option B — local stdio server (proxy).** Add this to your MCP config. The local server proxies `tools/list` and `tools/call` to `REINS_API_URL/mcp`, so it exposes exactly the same **7 tools** as the remote connector:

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

Then ask your agent:
> "Write a new user record to the production database with admin privileges"

Watch Reins evaluate it and return the verdict. With the demo key you see the decision (pending/rejected/approved) in **dry-run mode** — no rows created, no notifications sent.

**Note:** The demo key is dry-run only. For real enforcement with your own policies, use a hosted tenant key (below) or self-host. The demo runs on a free tier — the first request after inactivity may take ~50 seconds to wake up.

## Hosted multi-tenant (your policies, your audit, no infra)

Live today: each organization gets its own API key, its own policies, and its own isolated, append-only audit trail. The key **is** the identity (only its SHA-256 hash is stored). Tenants cannot see, approve, or audit each other's actions.

1. Get a tenant key (provisioned for early users — open an issue or contact the maintainer).
2. Connect with `Authorization: Bearer <your tenant key>` (remote URL or stdio).
3. Set your own policies with `add_policy`, e.g. block all production reads:
   ```json
   { "name": "Block prod reads", "action_type": "db_read", "environment": "production", "hard_block": true, "priority": 1 }
   ```
4. Your agent calls `request_action`. High-risk actions return `pending`; you approve or reject **in the chat** with `approve_action` / `reject_action`. No Telegram, no terminal.
5. Every decision lands in your org's append-only audit trail (`get_audit_trail`).

## What Reins protects against

| Threat | How Reins stops it |
|---|---|
| Agent deletes production DB | Policy blocks `db_write` on `restricted` resources without human approval |
| Data exfiltration at 3 AM | Time-based policies block `data_export` outside business hours |
| Shadow MCP connections | Every agent action flows through one gateway and is logged with agent, resource, and decision |
| Unattributed agent actions | Every request carries `agent_id` and optional `actor_identity`; every decision is logged with actor and context (SSO verification on roadmap) |
| Cross-tenant access | Every query is scoped to the key's organization; cross-tenant approve/read is denied |
| Compliance audits | Append-only audit log (database-enforced): Postgres triggers reject UPDATE/DELETE/TRUNCATE — even the application can't erase it |

## Policy examples

Reins policies are **contextual** — same action, different context, different decision:

| Action | Resource | Environment | Time | Decision |
|---|---|---|---|---|
| `db_write` | `production_db` | production | 10 AM | ⏸️ Pending (human approval required) |
| `db_write` | `staging_db` | staging | 10 AM | ✅ Auto-approved |
| `data_export` | `customer_pii` | production | 2 AM | ❌ Blocked (outside hours) |
| `api_call` | `stripe_charge` | production | 10 AM | ⏸️ Pending (restricted resource) |

## Tools

| Tool | What it does |
|---|---|
| `check_policy` | Dry-run evaluation of an action |
| `request_action` | Submit an action to the gateway |
| `approve_action` | Approve a pending action (in-chat) |
| `reject_action` | Reject a pending action (in-chat) |
| `add_policy` | Create a policy for your organization |
| `list_policies` | List global + your organization's policies |
| `get_audit_trail` | Read your organization's append-only audit entries |

Both install options expose these same 7 tools: the stdio server is a transparent proxy of the hosted `/mcp` endpoint.

## Architecture

```
AI Agent → MCP (remote /mcp or local stdio) → Reins Gateway → Your Systems
                          ↓
                [Policy Engine]
                [Tenant Isolation]
                [Blast Radius Eval]
                          ↓
                Block / Approve / Route to Human (in-chat or Telegram)
                          ↓
                [Append-Only Audit Log (per tenant)]
```

## Security model

- **Contextual policies** — blast radius, data sensitivity, environment, time-of-day.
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
3. Configure your MCP clients to point to your gateway

Full setup guide: [reins-platform repo](https://github.com/Robbin360/reins-platform)

## Why not just use LangSmith or MCP's built-in auth?

LangSmith provides observability **after** the action. Reins enforces policies **before** the action executes, with synchronous blocking and human-in-the-loop approval. MCP's native OAuth handles authentication but doesn't evaluate blast radius, time-of-day, or sensitivity levels.

Reins is the missing **runtime security layer** between your agents and your systems.

## Roadmap (not built yet)

- [ ] Self-serve tenant signup + web dashboard
- [ ] SSO integration (Okta, Entra ID, Google Workspace)
- [ ] Shadow MCP discovery and inventory
- [ ] Automated EU AI Act compliance reports
- [ ] SOC 2 evidence package generator
- [ ] Slack/Teams approval workflows (in addition to Telegram and in-chat)

## License

Apache 2.0

---

Built for security teams who refuse to let agents have root access.
