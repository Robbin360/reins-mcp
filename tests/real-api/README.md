# Real API backlog verification

This is a deployment test, not a mock and not part of CI. It creates 520 local
WAL entries, flushes them to the configured tenant, replays the first 100 to
verify idempotent deduplication, and submits a conflicting hash to require HTTP
409.

Prerequisites on the real API:

1. Apply `schema.sql` so `idx_audit_hook_installation_seq` exists.
2. Set `REINS_AUDIT_SIGNING_PRIVATE_KEY` to the Ed25519 private key matching the
   pinned `reins-audit-root-2026-12` public key.
3. Keep `REINS_AUDIT_CHECKPOINT_KEY_ID=reins-audit-root-2026-12`.
4. Use a tenant API key. The public dry-run demo key is intentionally rejected.

Run:

```bash
REINS_API_URL=https://reins-api.onrender.com \
REINS_API_KEY=<tenant-key> \
node tests/real-api/backlog.mjs
```

The script writes `real-api-results.json` into a temporary directory and never
prints the API key or checkpoint private key.
