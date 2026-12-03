import { hashObject } from '../policy-engine/index.js';
import type { ActionEnvelope } from '../policy-engine/index.js';

const MAX_PREVIEW = 240;

export function digestAction(envelope: ActionEnvelope): string {
  return hashObject({
    tool: envelope.tool.name,
    kind: envelope.tool.kind,
    verb: envelope.action.verb,
    command: envelope.action.command ?? null,
    path: envelope.action.path ?? null,
    cwd: envelope.action.cwd ?? null,
  });
}

export function digestValue(value: unknown): string {
  return hashObject(value);
}

export function redactPreview(value: string | undefined): string {
  if (!value) return '';
  return value
    .replace(/(authorization\s*:\s*bearer\s+)[^\s"']+/gi, '$1[REDACTED]')
    .replace(/\b(api[_-]?key|token|secret|password|passwd|authorization)\s*[:=]\s*["']?[^\s"',;]+/gi, '$1=[REDACTED]')
    .replace(/\b(aws_access_key_id|aws_secret_access_key|aws_session_token)\s*=\s*["']?[^\s"',;]+/gi, '$1=[REDACTED]')
    .replace(/(--(?:token|password|secret|api-key)\s+)[^\s"']+/gi, '$1[REDACTED]')
    .replace(/\b[A-Za-z0-9+/_=-]{48,}\b/g, '[REDACTED]')
    .slice(0, MAX_PREVIEW);
}
