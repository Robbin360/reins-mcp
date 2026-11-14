import { z } from 'zod';
import { ReinsClient } from '../client/governance-client.js';

export const getAuditTrailSchema = {
  limit: z.number().min(1).max(200).optional().describe('Number of entries to return (default: 20)'),
};

export async function handleGetAuditTrail(args: { limit?: number }) {
  const client = new ReinsClient({
    apiUrl: process.env.REINS_API_URL,
    apiKey: process.env.REINS_API_KEY,
  });

  const entries = await client.getAuditTrail(args.limit ?? 20);

  // null = error o sin acceso (403 con demo key, backend caído, o sin configurar).
  // [] = acceso OK pero sin entradas. Son casos distintos y se dicen distinto.
  if (entries === null || entries === undefined) {
    return {
      content: [{
        type: 'text' as const,
        text: 'Audit trail unavailable. If you are using the public demo key, this is expected: the demo runs in dry-run mode and the audit trail requires a self-hosted deployment (see Self-Hosted Setup in the README). If you are self-hosting, verify REINS_API_URL is reachable and your API key has audit access.',
      }],
    };
  }

  if (entries.length === 0) {
    return { content: [{ type: 'text' as const, text: 'No audit entries found' }] };
  }

  const lines = entries.map((e: any) =>
    `[${e.created_at}] ${e.event_type} | actor:${e.actor ?? e.actor_id ?? 'unknown'} | entity:${e.entity_type}/${e.entity_id} | ${JSON.stringify(e.metadata ?? {})}`
  );
  return { content: [{ type: 'text' as const, text: `Audit trail (${entries.length} entries):\n${lines.join('\n')}` }] };
}
